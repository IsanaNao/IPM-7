"""Beobachtete Container-Images: SBOM automatisch mit Syft erzeugen und importieren (README Abschnitt 6a).

Ablauf je faelligem Image:
  1. Digest des Tags bei der Registry abfragen (nur Manifest, kein Download).
  2. Digest unveraendert seit dem letzten erfolgreichen Scan -> fertig ("unchanged").
  3. Sonst Syft auf genau diesen Digest, CycloneDX einlesen, Schnappschuss wie POST /import/sbom schreiben.
Syft laeuft ohne Datenbank-Sperre; nur das Schreiben wartet auf /run und Importe.
Jedes Image wird je Lauf hoechstens einmal versucht, Fehler stehen in status/last_error.
"""
from __future__ import annotations

import hashlib
import logging
import os
import subprocess
import tempfile
import threading
import time
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any, Callable

import psycopg
from fastapi import HTTPException
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from . import config, registry, secretbox
from .sbom import SbomError, apply_sbom, parse_cyclonedx

log = logging.getLogger("m3.images")

ExclusiveDb = Callable[[], AbstractContextManager[psycopg.Connection]]

PASSTHROUGH_ENV = ("PATH", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
                   "SSL_CERT_FILE", "SSL_CERT_DIR")
MAX_ERROR_CHARS = 500


class ScanError(RuntimeError):
    pass


class ScanDeferred(RuntimeError):
    """Schreiben war wegen eines anderen Laufs nicht moeglich; beim naechsten Takt erneut versuchen."""


LIST_SQL = """
SELECT s.id, a.asset_key, a.name AS asset_name, a.is_active AS asset_is_active, s.image_ref,
       s.registry_username, s.registry_password_enc IS NOT NULL AS has_password,
       s.scan_interval_hours, s.is_enabled, s.scan_requested, s.status, s.last_error, s.last_digest,
       s.last_result, s.last_checked_at, s.last_scanned_at, s.created_by, s.created_at,
       (SELECT count(*) FROM m3.sbom_components c
         WHERE c.origin = 'sbom' AND c.asset_id = s.asset_id AND c.image_ref = s.image_ref
           AND c.parent_component_id IS NOT NULL AND c.is_active) AS active_packages
  FROM m3.image_sources s
  JOIN m3.assets a ON a.id = s.asset_id
"""


def list_sources(conn: psycopg.Connection, source_id: int | None = None) -> list[dict[str, Any]]:
    if source_id is None:
        return conn.execute(LIST_SQL + " ORDER BY a.asset_key, s.image_ref").fetchall()
    return conn.execute(LIST_SQL + " WHERE s.id = %s", (source_id,)).fetchall()


def _clip(text: str, secret: str | None = None) -> str:
    if secret:
        text = text.replace(secret, "***")
    text = text.strip()
    return text if len(text) <= MAX_ERROR_CHARS else "…" + text[-MAX_ERROR_CHARS:]


def run_syft(target: str, authority: str, username: str | None, password: str | None) -> bytes:
    """Syft gegen die Registry (kein Docker-Daemon). Zugangsdaten nur als Umgebung dieses einen Prozesses."""
    with tempfile.TemporaryDirectory(prefix="m3-syft-") as tmp:
        out = Path(tmp) / "sbom.cdx.json"
        # Eigene, knappe Umgebung: DATABASE_URL und Schluessel von M3 gehen Syft nichts an
        env = {k: os.environ[k] for k in PASSTHROUGH_ENV if k in os.environ}
        env |= {"HOME": tmp, "TMPDIR": tmp, "SYFT_CHECK_FOR_APP_UPDATE": "false"}
        if username:
            env |= {"SYFT_REGISTRY_AUTH_AUTHORITY": authority, "SYFT_REGISTRY_AUTH_USERNAME": username,
                    "SYFT_REGISTRY_AUTH_PASSWORD": password or ""}
        try:
            proc = subprocess.run([config.SYFT_BIN, "scan", f"registry:{target}", "-q",
                                   "-o", f"cyclonedx-json={out}"],
                                  env=env, capture_output=True, text=True, timeout=config.SYFT_TIMEOUT)
        except FileNotFoundError as exc:
            raise ScanError(f"Syft nicht gefunden ({config.SYFT_BIN}). Ist es im M3-Image installiert?") from exc
        except subprocess.TimeoutExpired as exc:
            raise ScanError(f"Syft nach {config.SYFT_TIMEOUT} s abgebrochen (Image zu gross? M3_SYFT_TIMEOUT)") from exc
        if proc.returncode != 0:
            raise ScanError(_clip(f"Syft fehlgeschlagen (Code {proc.returncode}): {proc.stderr or proc.stdout}", password))
        if not out.exists():
            raise ScanError("Syft hat keine SBOM geschrieben")
        if out.stat().st_size > config.MAX_SBOM_BYTES:
            raise ScanError(f"SBOM groesser als {config.MAX_SBOM_BYTES // (1024 * 1024)} MB (M3_MAX_SBOM_BYTES)")
        return out.read_bytes()


class Scanner:
    """Ein Hintergrund-Thread je M3-Prozess; zusaetzlich Advisory-Lock gegen parallele Laeufe."""

    def __init__(self, exclusive_db: ExclusiveDb):
        self._exclusive_db = exclusive_db
        self._busy = threading.Lock()
        self._again = threading.Event()

    def kick(self) -> bool:
        """Startet einen Lauf im Hintergrund. False = laeuft schon (der Lauf prueft danach noch einmal)."""
        self._again.set()
        if not self._busy.acquire(blocking=False):
            return False
        threading.Thread(target=self._thread, name="m3-image-scan", daemon=True).start()
        return True

    def _thread(self) -> None:
        try:
            while self._again.is_set():
                self._again.clear()
                self.run_pending()
        except Exception:
            log.exception("Scan-Lauf der Container-Images abgebrochen")
        finally:
            self._busy.release()

    def run_pending(self) -> dict[str, int]:
        """Scannt alle faelligen Images nacheinander. Auch direkt aufrufbar (Tests)."""
        stats = {"checked": 0, "scanned": 0, "unchanged": 0, "failed": 0, "deferred": 0}
        with psycopg.connect(config.DATABASE_URL, row_factory=dict_row, autocommit=True) as conn:
            if not conn.execute("SELECT pg_try_advisory_lock(%s) AS ok", (config.IMAGE_SCAN_LOCK_ID,)).fetchone()["ok"]:
                return stats
            try:
                # Wer die Sperre hat, ist allein: 'scanning' stammt dann aus einem abgebrochenen Lauf (Neustart)
                conn.execute("UPDATE m3.image_sources SET status = 'error', "
                             "last_error = 'Scan abgebrochen (M3 neu gestartet)' WHERE status = 'scanning'")
                tried: list[int] = []
                while (row := self._next_due(conn, tried)) is not None:
                    tried.append(row["id"])
                    stats["checked"] += 1
                    stats[self._scan_one(conn, row)] += 1
            finally:
                conn.execute("SELECT pg_advisory_unlock(%s)", (config.IMAGE_SCAN_LOCK_ID,))
        return stats

    @staticmethod
    def _next_due(conn: psycopg.Connection, tried: list[int]) -> dict[str, Any] | None:
        return conn.execute("""
            SELECT s.id, s.asset_id, s.image_ref, s.registry_username, s.registry_password_enc,
                   s.scan_requested, s.status, s.last_digest
              FROM m3.image_sources s JOIN m3.assets a ON a.id = s.asset_id
             WHERE s.is_enabled AND a.is_active AND NOT (s.id = ANY(%s))
               AND (s.scan_requested OR s.last_checked_at IS NULL
                    OR s.last_checked_at < now() - make_interval(hours => s.scan_interval_hours))
             ORDER BY s.scan_requested DESC, s.last_checked_at NULLS FIRST, s.id
             LIMIT 1""", (tried,)).fetchone()

    def _scan_one(self, conn: psycopg.Connection, row: dict[str, Any]) -> str:
        sid = row["id"]
        conn.execute("UPDATE m3.image_sources SET status = 'scanning', scan_requested = false WHERE id = %s", (sid,))
        try:
            outcome, digest, result = self._scan(row)
        except ScanDeferred as exc:
            conn.execute("UPDATE m3.image_sources SET status = 'error', last_error = %s, scan_requested = true "
                         "WHERE id = %s", (str(exc), sid))
            return "deferred"
        except (ScanError, registry.RegistryError, registry.ImageRefError, secretbox.CredentialsError,
                SbomError) as exc:
            log.warning("Image %s: %s", sid, exc)
            conn.execute("UPDATE m3.image_sources SET status = 'error', last_error = %s, last_checked_at = now() "
                         "WHERE id = %s", (_clip(str(exc)), sid))
            return "failed"
        except Exception:
            log.exception("Image %s: unerwarteter Fehler", sid)
            conn.execute("UPDATE m3.image_sources SET status = 'error', last_error = 'Interner Fehler, Details im Log', "
                         "last_checked_at = now() WHERE id = %s", (sid,))
            return "failed"
        if outcome == "unchanged":
            conn.execute("UPDATE m3.image_sources SET status = 'unchanged', last_error = NULL, last_checked_at = now() "
                         "WHERE id = %s", (sid,))
            return "unchanged"
        conn.execute("""UPDATE m3.image_sources SET status = 'ok', last_error = NULL, last_digest = %s,
                               last_result = %s, last_checked_at = now(), last_scanned_at = now()
                         WHERE id = %s""", (digest, Jsonb(result), sid))
        return "scanned"

    def _scan(self, row: dict[str, Any]) -> tuple[str, str | None, dict[str, Any] | None]:
        ref = registry.parse_image_ref(row["image_ref"])
        username = row["registry_username"]
        password = secretbox.decrypt(row["registry_password_enc"]) if row["registry_password_enc"] else None
        digest = registry.resolve_digest(ref, username, password, timeout=config.REGISTRY_TIMEOUT)
        if (digest == row["last_digest"] and not row["scan_requested"]
                and row["status"] in ("ok", "unchanged")):
            return "unchanged", digest, None
        data = run_syft(ref.pinned(digest), ref.auth_authority, username, password)
        parsed = parse_cyclonedx(data)
        result = self._apply(row, parsed, hashlib.sha256(data).hexdigest())
        if result is None:
            return "unchanged", digest, None          # waehrenddessen geloescht oder deaktiviert
        return "scanned", digest, {"digest": digest, **result}

    def _apply(self, row: dict[str, Any], parsed, sha256: str) -> dict[str, Any] | None:
        deadline = time.monotonic() + config.IMAGE_APPLY_WAIT_SECONDS
        while True:
            try:
                with self._exclusive_db() as conn, conn.transaction():
                    still = conn.execute(
                        """SELECT 1 FROM m3.image_sources s JOIN m3.assets a ON a.id = s.asset_id
                            WHERE s.id = %s AND s.is_enabled AND a.is_active FOR UPDATE OF s""",
                        (row["id"],)).fetchone()
                    if still is None:
                        return None
                    return apply_sbom(conn, row["asset_id"], row["image_ref"], parsed, sha256)
            except HTTPException as exc:
                if exc.status_code != 409:
                    raise
                if time.monotonic() >= deadline:
                    raise ScanDeferred("M3 war mit einem anderen Lauf beschaeftigt, neuer Versuch beim naechsten Takt")
                time.sleep(10)
