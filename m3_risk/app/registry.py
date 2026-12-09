"""Image-Referenzen und Digest-Abfrage bei einer OCI-/Docker-Registry (Distribution API v2).

Der Digest zeigt, ob sich ein Tag seit dem letzten Scan geaendert hat. Abgefragt wird nur das Manifest
(HEAD), das Image selbst wird dafuer nicht geladen.
"""
from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass

import httpx

DOCKER_HUB = "docker.io"

_REGISTRY_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?$")
_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_REPOSITORY_RE = re.compile(rf"^{_COMPONENT}(?:/{_COMPONENT})*$")
_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
_DIGEST_RE = re.compile(r"^sha(256|512):[0-9a-f]+$")

MANIFEST_TYPES = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])


class ImageRefError(ValueError):
    pass


class RegistryError(RuntimeError):
    pass


@dataclass(frozen=True)
class ImageRef:
    registry: str
    repository: str
    tag: str | None
    digest: str | None

    def __str__(self) -> str:
        base = f"{self.registry}/{self.repository}"
        if self.digest:
            return f"{base}@{self.digest}"
        return f"{base}:{self.tag}"

    @property
    def api_host(self) -> str:
        return "registry-1.docker.io" if self.registry == DOCKER_HUB else self.registry

    @property
    def auth_authority(self) -> str:
        """Registry-Name, wie Syft (go-containerregistry) ihn fuer die Zugangsdaten vergleicht."""
        return "index.docker.io" if self.registry == DOCKER_HUB else self.registry

    def pinned(self, digest: str) -> str:
        return f"{self.registry}/{self.repository}@{digest}"


def parse_image_ref(text: str, registry: str | None = None) -> ImageRef:
    """'nginx:1.27', 'ghcr.io/team/app:1.4', 'host:5000/app@sha256:...' -> ImageRef.

    registry: optional getrennt angegeben; dann darf das Image selbst keine Registry enthalten.
    """
    value = (text or "").strip()
    if not value or any(c.isspace() for c in value) or "://" in value:
        raise ImageRefError("Image ungueltig (erwartet z. B. ghcr.io/team/app:1.4)")
    digest = None
    if "@" in value:
        value, digest = value.split("@", 1)
        if not _DIGEST_RE.match(digest):
            raise ImageRefError("Digest ungueltig (erwartet sha256:...)")
    tag = None
    slash = value.rfind("/")
    colon = value.rfind(":")
    if colon > slash:
        value, tag = value[:colon], value[colon + 1:]
        if not _TAG_RE.match(tag):
            raise ImageRefError(f"Tag '{tag}' ungueltig")
    parts = value.split("/")
    own_registry = None
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        own_registry = parts.pop(0)
    reg = (registry or "").strip().rstrip("/")
    if reg and own_registry:
        raise ImageRefError("Registry steht schon im Image, bitte nur an einer Stelle angeben")
    reg = (reg or own_registry or DOCKER_HUB).lower()
    if reg in ("index.docker.io", "registry-1.docker.io"):
        reg = DOCKER_HUB
    if not _REGISTRY_RE.match(reg):
        raise ImageRefError(f"Registry '{reg}' ungueltig")
    repository = "/".join(parts)
    if reg == DOCKER_HUB and len(parts) == 1:
        repository = f"library/{repository}"
    if not _REPOSITORY_RE.match(repository):
        raise ImageRefError(f"Repository '{repository}' ungueltig (nur Kleinbuchstaben, Ziffern, . _ - /)")
    if tag is None and digest is None:
        tag = "latest"
    return ImageRef(reg, repository, tag, digest)


def _challenge(header: str) -> tuple[str, dict[str, str]]:
    scheme, _, rest = header.strip().partition(" ")
    return scheme.lower(), dict(re.findall(r'(\w+)="([^"]*)"', rest))


def _auth_headers(client: httpx.Client, header: str, ref: ImageRef,
                  username: str | None, password: str | None) -> dict[str, str]:
    scheme, params = _challenge(header)
    basic = httpx.BasicAuth(username, password or "") if username else None
    if scheme == "basic":
        if basic is None:
            raise RegistryError("Registry verlangt Benutzername und Passwort")
        token = base64.b64encode(f"{username}:{password or ''}".encode()).decode()
        return {"Authorization": f"Basic {token}"}
    if scheme != "bearer" or not params.get("realm"):
        raise RegistryError(f"Unbekanntes Anmeldeverfahren der Registry: {scheme or 'leer'}")
    query = {"scope": params.get("scope") or f"repository:{ref.repository}:pull"}
    if params.get("service"):
        query["service"] = params["service"]
    response = client.get(params["realm"], params=query, auth=basic)
    if response.status_code in (401, 403):
        raise RegistryError("Anmeldung bei der Registry abgelehnt (Benutzername/Passwort pruefen)")
    if not response.is_success:
        raise RegistryError(f"Token-Abruf bei der Registry fehlgeschlagen (HTTP {response.status_code})")
    body = response.json()
    token = body.get("token") or body.get("access_token")
    if not token:
        raise RegistryError("Registry hat kein Token geliefert")
    return {"Authorization": f"Bearer {token}"}


def resolve_digest(ref: ImageRef, username: str | None = None, password: str | None = None, *,
                   timeout: float = 30, transport: httpx.BaseTransport | None = None) -> str:
    """Aktueller Digest des Tags. Ist das Image schon per Digest angegeben, ist das der Digest."""
    if ref.digest:
        return ref.digest
    url = f"https://{ref.api_host}/v2/{ref.repository}/manifests/{ref.tag}"
    headers = {"Accept": MANIFEST_TYPES}
    try:
        with httpx.Client(timeout=timeout, transport=transport, follow_redirects=True) as client:
            response = client.head(url, headers=headers)
            if response.status_code == 401 and response.headers.get("www-authenticate"):
                headers |= _auth_headers(client, response.headers["www-authenticate"], ref, username, password)
                response = client.head(url, headers=headers)
            if response.is_success and not response.headers.get("docker-content-digest"):
                # Manche Registries liefern den Digest nur beim GET; dann aus dem Manifest selbst berechnen
                response = client.get(url, headers=headers)
                if response.is_success:
                    return response.headers.get("docker-content-digest") or \
                        "sha256:" + hashlib.sha256(response.content).hexdigest()
    except httpx.HTTPError as exc:
        raise RegistryError(f"Registry {ref.api_host} nicht erreichbar: {exc.__class__.__name__}") from exc
    if response.status_code in (401, 403):
        raise RegistryError("Kein Zugriff auf das Image (privat? Benutzername/Passwort pruefen)")
    if response.status_code == 404:
        raise RegistryError("Image oder Tag in der Registry nicht gefunden")
    if not response.is_success:
        raise RegistryError(f"Registry antwortet mit HTTP {response.status_code}")
    return response.headers["docker-content-digest"]
