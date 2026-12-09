"""Beobachtete Container-Images: Image-Namen, Digest-Abfrage, Verschluesselung, Syft-Aufruf, Scan-Lauf.

Registry (httpx.MockTransport) und Syft (Skript bzw. monkeypatch) sind simuliert.
Der Teil mit Datenbank laeuft nur mit M3_TEST_DATABASE_URL und leert alle Tabellen in m3 (wie test_sbom_integration.py).
"""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import httpx
import psycopg
import pytest
from psycopg.rows import dict_row

from app import config, images, registry, secretbox

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "sbom_small.cdx.json"
DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64


# ---------------------------------------------------------------- Image-Namen

@pytest.mark.parametrize("text, registry_arg, expected", [
    ("nginx", None, "docker.io/library/nginx:latest"),
    ("nginx:1.27", None, "docker.io/library/nginx:1.27"),
    ("n8nio/n8n:1.70.0", None, "docker.io/n8nio/n8n:1.70.0"),
    ("ghcr.io/team/app:1.4", None, "ghcr.io/team/app:1.4"),
    ("team/app:1.4", "ghcr.io", "ghcr.io/team/app:1.4"),
    ("team/app", "registry.firma.de:5000/", "registry.firma.de:5000/team/app:latest"),
    ("localhost/app:dev", None, "localhost/app:dev"),
    ("index.docker.io/library/redis:7", None, "docker.io/library/redis:7"),
    (f"ghcr.io/team/app@{DIGEST_A}", None, f"ghcr.io/team/app@{DIGEST_A}"),
    (f"ghcr.io/team/app:1.4@{DIGEST_A}", None, f"ghcr.io/team/app@{DIGEST_A}"),
])
def test_parse_image_ref(text, registry_arg, expected):
    assert str(registry.parse_image_ref(text, registry_arg)) == expected


@pytest.mark.parametrize("text, registry_arg", [
    ("", None), ("Team/App:1", None), ("app:1 2", None), ("https://ghcr.io/app", None),
    ("ghcr.io/team/app:1.4", "ghcr.io"), ("app@sha256:xyz", None), ("app:-bad", None), ("app", "bad host"),
])
def test_parse_image_ref_rejects(text, registry_arg):
    with pytest.raises(registry.ImageRefError):
        registry.parse_image_ref(text, registry_arg)


def test_docker_hub_hosts():
    ref = registry.parse_image_ref("nginx:1.27")
    assert ref.api_host == "registry-1.docker.io"
    assert ref.auth_authority == "index.docker.io"
    assert ref.pinned(DIGEST_A) == f"docker.io/library/nginx@{DIGEST_A}"


# ---------------------------------------------------------------- Digest

def _bearer_registry(expect_user: str | None):
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.host == "auth.example.invalid":
            if expect_user and not request.headers.get("authorization", "").startswith("Basic "):
                return httpx.Response(401)
            assert request.url.params["scope"] == "repository:team/app:pull"
            assert request.url.params["service"] == "reg"
            return httpx.Response(200, json={"token": "tok"})
        if request.headers.get("authorization") != "Bearer tok":
            return httpx.Response(401, headers={"www-authenticate":
                                                'Bearer realm="https://auth.example.invalid/token",service="reg",'
                                                'scope="repository:team/app:pull"'})
        assert "application/vnd.oci.image.index.v1+json" in request.headers["accept"]
        return httpx.Response(200, headers={"docker-content-digest": DIGEST_A})
    return handler, seen


def test_resolve_digest_with_token():
    handler, seen = _bearer_registry(expect_user="bot")
    ref = registry.parse_image_ref("reg.example.invalid/team/app:1.4")
    assert registry.resolve_digest(ref, "bot", "secret", transport=httpx.MockTransport(handler)) == DIGEST_A
    assert seen[0].method == "HEAD" and seen[0].url.path == "/v2/team/app/manifests/1.4"
    assert any(r.url.host == "auth.example.invalid" for r in seen)


def test_resolve_digest_rejected_credentials():
    def handler(request):
        if request.url.host == "auth.example.invalid":
            return httpx.Response(401)
        return httpx.Response(401, headers={"www-authenticate": 'Bearer realm="https://auth.example.invalid/t"'})
    ref = registry.parse_image_ref("reg.example.invalid/team/app:1.4")
    with pytest.raises(registry.RegistryError, match="abgelehnt"):
        registry.resolve_digest(ref, "bot", "wrong", transport=httpx.MockTransport(handler))


def test_resolve_digest_basic_and_get_fallback():
    def handler(request):
        if not request.headers.get("authorization", "").startswith("Basic "):
            return httpx.Response(401, headers={"www-authenticate": 'Basic realm="reg"'})
        if request.method == "HEAD":
            return httpx.Response(200)                  # kein Digest im Header
        return httpx.Response(200, content=b'{"schemaVersion":2}')
    ref = registry.parse_image_ref("reg.example.invalid/app:1")
    digest = registry.resolve_digest(ref, "u", "p", transport=httpx.MockTransport(handler))
    assert digest.startswith("sha256:") and len(digest) == 71


def test_resolve_digest_not_found_and_unreachable():
    ref = registry.parse_image_ref("reg.example.invalid/app:1")
    with pytest.raises(registry.RegistryError, match="nicht gefunden"):
        registry.resolve_digest(ref, transport=httpx.MockTransport(lambda r: httpx.Response(404)))

    def down(request):
        raise httpx.ConnectError("down")
    with pytest.raises(registry.RegistryError, match="nicht erreichbar"):
        registry.resolve_digest(ref, transport=httpx.MockTransport(down))


def test_resolve_digest_pinned_needs_no_request():
    ref = registry.parse_image_ref(f"reg.example.invalid/app@{DIGEST_B}")
    assert registry.resolve_digest(ref, transport=httpx.MockTransport(lambda r: pytest.fail("kein Aufruf"))) == DIGEST_B


# ---------------------------------------------------------------- Verschluesselung

def test_secretbox(monkeypatch):
    monkeypatch.setattr(config, "CREDENTIALS_KEY", "")
    assert not secretbox.available()
    with pytest.raises(secretbox.CredentialsError):
        secretbox.encrypt("x")
    monkeypatch.setattr(config, "CREDENTIALS_KEY", "k" * 40)
    token = secretbox.encrypt("geheim")
    assert "geheim" not in token and secretbox.decrypt(token) == "geheim"
    monkeypatch.setattr(config, "CREDENTIALS_KEY", "z" * 40)
    with pytest.raises(secretbox.CredentialsError, match="neu eingeben"):
        secretbox.decrypt(token)


# ---------------------------------------------------------------- Syft-Aufruf

FAKE_SYFT = f"""#!{sys.executable}
import json, os, sys
out = [a for a in sys.argv if a.startswith("cyclonedx-json=")][0].split("=", 1)[1]
if sys.argv[1:3] != ["scan", "registry:reg.example.invalid/app@{DIGEST_A}"]:
    print("falsche Argumente", sys.argv, file=sys.stderr); sys.exit(2)
if os.environ.get("SYFT_REGISTRY_AUTH_PASSWORD") == "fail-secret":
    print("UNAUTHORIZED for fail-secret", file=sys.stderr); sys.exit(1)
assert "DATABASE_URL" not in os.environ
env = {{k: v for k, v in os.environ.items() if k.startswith("SYFT_REGISTRY_AUTH")}}
json.dump({{"bomFormat": "CycloneDX", "env": env}}, open(out, "w"))
"""


@pytest.fixture
def fake_syft(tmp_path, monkeypatch):
    path = tmp_path / "syft"
    path.write_text(FAKE_SYFT)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setattr(config, "SYFT_BIN", str(path))
    monkeypatch.setenv("DATABASE_URL", "postgresql://geheim")
    return path


def test_run_syft_passes_credentials_only_to_syft(fake_syft):
    import json
    data = json.loads(images.run_syft(f"reg.example.invalid/app@{DIGEST_A}", "reg.example.invalid", "bot", "pw"))
    assert data["env"] == {"SYFT_REGISTRY_AUTH_AUTHORITY": "reg.example.invalid",
                           "SYFT_REGISTRY_AUTH_USERNAME": "bot", "SYFT_REGISTRY_AUTH_PASSWORD": "pw"}
    public = json.loads(images.run_syft(f"reg.example.invalid/app@{DIGEST_A}", "reg.example.invalid", None, None))
    assert public["env"] == {}


def test_run_syft_error_hides_password(fake_syft):
    with pytest.raises(images.ScanError) as exc:
        images.run_syft(f"reg.example.invalid/app@{DIGEST_A}", "reg.example.invalid", "bot", "fail-secret")
    assert "UNAUTHORIZED" in str(exc.value) and "fail-secret" not in str(exc.value)


def test_run_syft_missing_binary(monkeypatch):
    monkeypatch.setattr(config, "SYFT_BIN", "/nonexistent/syft")
    with pytest.raises(images.ScanError, match="nicht gefunden"):
        images.run_syft("x", "x", None, None)


# ---------------------------------------------------------------- Scan-Lauf mit Datenbank

DB_URL = os.getenv("M3_TEST_DATABASE_URL")
needs_db = pytest.mark.skipif(not DB_URL, reason="M3_TEST_DATABASE_URL nicht gesetzt")
KEY = "test-key"
H = {"X-API-Key": KEY}
CSV = ("asset_key,name,asset_type,criticality,internet_exposed,product\n"
       "host-01,Container-Host,container_host,4,true,Docker Engine\n")
TRUNCATE = """TRUNCATE m3.image_sources, m3.evidence, m3.recommendations, m3.risk_assessments, m3.suppressions,
              m3.matches, m3.processing, m3.sbom_components, m3.assets RESTART IDENTITY CASCADE"""


class FakeWorld:
    def __init__(self):
        self.digest = DIGEST_A
        self.syft_calls: list[tuple] = []
        self.registry_error: str | None = None

    def resolve(self, ref, username=None, password=None, **_):
        if self.registry_error:
            raise registry.RegistryError(self.registry_error)
        return self.digest

    def syft(self, target, authority, username, password):
        self.syft_calls.append((target, authority, username, password))
        return FIXTURE.read_bytes()


@pytest.fixture
def world(monkeypatch):
    w = FakeWorld()
    monkeypatch.setattr(registry, "resolve_digest", w.resolve)
    monkeypatch.setattr(images, "run_syft", w.syft)
    return w


@pytest.fixture(scope="module")
def db():
    conn = psycopg.connect(DB_URL, row_factory=dict_row, autocommit=True)
    conn.execute(TRUNCATE)
    yield conn
    conn.execute(TRUNCATE)
    conn.close()


@pytest.fixture(scope="module")
def client(db):
    config.DATABASE_URL = DB_URL
    config.INTERNAL_API_KEY = KEY
    config.LLM_ENABLED = False
    config.CREDENTIALS_KEY = "k" * 40
    from fastapi.testclient import TestClient
    from app import main
    main.SCANNER.kick = lambda: True          # Tests rufen run_pending selbst auf, kein Hintergrund-Thread
    c = TestClient(main.app)
    assert c.post("/import/assets", headers=H, files={"file": ("i.csv", CSV.encode(), "text/csv")}).status_code == 200
    return c


def _scan():
    from app import main
    return main.SCANNER.run_pending()


@needs_db
def test_image_lifecycle(client, db, world):
    body = {"asset_key": "host-01", "image": "team/app:1.4", "registry": "reg.example.invalid",
            "registry_username": "bot", "registry_password": "pw-123", "created_by": "admin"}
    r = client.post("/images", headers=H, json=body)
    assert r.status_code == 201, r.text
    item = r.json()
    assert item["image_ref"] == "reg.example.invalid/team/app:1.4" and item["has_password"]
    assert "registry_password" not in item and "registry_password_enc" not in item
    stored = db.execute("SELECT registry_password_enc FROM m3.image_sources WHERE id = %s", (item["id"],)).fetchone()
    assert "pw-123" not in stored["registry_password_enc"]
    assert client.post("/images", headers=H, json=body).status_code == 409
    assert client.post("/images", headers=H, json={**body, "asset_key": "nope"}).status_code == 404
    assert client.post("/images", headers=H, json={**body, "registry_username": None}).status_code == 422

    # Erster Scan: Syft auf den Digest, Pakete unter dem Image
    assert _scan() == {"checked": 1, "scanned": 1, "unchanged": 0, "failed": 0, "deferred": 0}
    assert world.syft_calls == [(f"reg.example.invalid/team/app@{DIGEST_A}", "reg.example.invalid", "bot", "pw-123")]
    item = client.get("/images", headers=H).json()["items"][0]
    assert item["status"] == "ok" and item["last_digest"] == DIGEST_A and item["active_packages"] > 0
    assert item["last_result"]["packages"] == item["active_packages"]

    # Nicht faellig: nichts passiert. Faellig, gleicher Digest: kein Syft
    assert _scan()["checked"] == 0
    db.execute("UPDATE m3.image_sources SET last_checked_at = now() - interval '25 hours'")
    assert _scan()["unchanged"] == 1 and len(world.syft_calls) == 1

    # "Jetzt scannen" scannt auch bei gleichem Digest
    assert client.post(f"/images/{item['id']}/scan", headers=H).status_code == 202
    assert _scan()["scanned"] == 1 and len(world.syft_calls) == 2

    # Registry-Fehler landet im Status, naechster Versuch erst nach dem Intervall
    world.registry_error = "Kein Zugriff auf das Image"
    db.execute("UPDATE m3.image_sources SET last_checked_at = now() - interval '25 hours'")
    assert _scan()["failed"] == 1
    item = client.get("/images", headers=H).json()["items"][0]
    assert item["status"] == "error" and "Kein Zugriff" in item["last_error"]
    assert _scan()["checked"] == 0
    world.registry_error = None

    # Pausiert: kein Scan, "Jetzt scannen" abgelehnt
    assert client.patch(f"/images/{item['id']}", headers=H, json={"is_enabled": False}).json()["is_enabled"] is False
    assert client.post(f"/images/{item['id']}/scan", headers=H).status_code == 409
    db.execute("UPDATE m3.image_sources SET last_checked_at = NULL")
    assert _scan()["checked"] == 0

    # Zugangsdaten entfernen
    r = client.patch(f"/images/{item['id']}", headers=H, json={"clear_credentials": True, "is_enabled": True})
    assert r.json()["registry_username"] is None and not r.json()["has_password"]

    # Entfernen deaktiviert die Pakete des Images
    r = client.delete(f"/images/{item['id']}", headers=H)
    assert r.status_code == 200 and r.json()["components_deactivated"] > 0
    left = db.execute("SELECT count(*) AS n FROM m3.sbom_components WHERE image_ref = %s AND is_active",
                      ("reg.example.invalid/team/app:1.4",)).fetchone()["n"]
    assert left == 0
    assert client.delete(f"/images/{item['id']}", headers=H).status_code == 404


@needs_db
def test_password_needs_key(client, monkeypatch):
    monkeypatch.setattr(config, "CREDENTIALS_KEY", "")
    r = client.post("/images", headers=H, json={"asset_key": "host-01", "image": "private/app:1",
                                                "registry_username": "u", "registry_password": "p", "created_by": "a"})
    assert r.status_code == 422 and "M3_CREDENTIALS_KEY" in r.json()["detail"]
    assert client.get("/images", headers=H).json()["credentials_supported"] is False
