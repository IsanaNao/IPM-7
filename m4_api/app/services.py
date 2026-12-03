"""Aufrufe an andere Dienste im internen Docker-Netz: M3 (Import, Fehlalarme) und n8n (manueller Lauf).

Interne Inventardaten gehen nur an M3, nie nach aussen. Fehler der Gegenstelle werden als HTTPException
mit verstaendlicher Meldung weitergegeben, Details landen nur im Log.
"""
from __future__ import annotations

import logging

import httpx
from fastapi import HTTPException

from . import config

log = logging.getLogger("m4")

# Tests setzen hier einen httpx.MockTransport ein.
TRANSPORT: httpx.BaseTransport | None = None


def _client(base_url: str, timeout: float) -> httpx.Client:
    return httpx.Client(base_url=base_url, timeout=timeout, transport=TRANSPORT)


def m3(method: str, path: str, *, timeout: float = 120, **kwargs) -> httpx.Response:
    """Ruft M3 mit dem internen API-Schluessel auf. Antworten mit Fehlercode gibt der Aufrufer weiter."""
    try:
        with _client(config.M3_URL, timeout) as client:
            return client.request(method, path, headers={"X-API-Key": config.INTERNAL_API_KEY}, **kwargs)
    except httpx.TimeoutException:
        raise HTTPException(status_code=504, detail="M3 antwortet nicht rechtzeitig, bitte spaeter erneut versuchen")
    except httpx.HTTPError as exc:
        log.error("M3 nicht erreichbar: %s", exc)
        raise HTTPException(status_code=502, detail="M3 ist nicht erreichbar")


def m3_json(response: httpx.Response) -> dict | list:
    """Gibt den JSON-Inhalt einer M3-Antwort zurueck oder reicht den Fehler mit Statuscode weiter."""
    try:
        body = response.json()
    except ValueError:
        body = None
    if response.is_success:
        return body
    if response.status_code == 401:
        # Falscher interner Schluessel ist ein Konfigurationsfehler von M4, kein Fehler der Anwenderin
        log.error("M3 lehnt den INTERNAL_API_KEY von M4 ab")
        raise HTTPException(status_code=502, detail="M4 ist bei M3 nicht berechtigt (INTERNAL_API_KEY pruefen)")
    message = body.get("detail") if isinstance(body, dict) else None
    if not isinstance(message, str):
        message = f"M3 meldet Fehler {response.status_code}"
    if response.status_code >= 500:
        raise HTTPException(status_code=502, detail=message)
    # 404, 409, 413, 415, 422 unveraendert weitergeben. Beim CSV-Import kommt eine Fehlerliste je Zeile mit.
    if isinstance(body, dict) and body.get("errors"):
        raise HTTPException(status_code=response.status_code, detail={"message": message, "errors": body["errors"]})
    raise HTTPException(status_code=response.status_code, detail=message)


def trigger_run(source_ids: list[int]) -> dict:
    """Stoesst in n8n einen Lauf an (M1 -> M2 -> M3). n8n antwortet sofort, der Lauf geht im Hintergrund weiter.

    source_ids: diese Quellen ruft M1 sofort ab, unabhaengig von ihrem Intervall (sonst waere bei einem manuellen
    Lauf fast nie eine Quelle faellig, weil n8n die faelligen ohnehin jede Minute abruft).
    """
    try:
        # Volle URL statt base_url: httpx haengt an base_url einen Schraegstrich an, n8n kennt /run-now/ nicht.
        with httpx.Client(timeout=15, transport=TRANSPORT) as client:
            response = client.post(config.N8N_RUN_NOW_URL, headers={"X-Webhook-Secret": config.WEBHOOK_SECRET},
                                   json={"source_ids": source_ids})
    except httpx.HTTPError as exc:
        log.error("n8n nicht erreichbar: %s", exc)
        raise HTTPException(status_code=502, detail="n8n ist nicht erreichbar, der Lauf wurde nicht gestartet")
    if response.status_code == 404:
        raise HTTPException(status_code=502, detail="Der Workflow fuer manuelle Laeufe ist in n8n nicht aktiv")
    if not response.is_success:
        log.error("n8n /run-now antwortet %s: %s", response.status_code, response.text[:300])
        raise HTTPException(status_code=502, detail=f"n8n hat den Lauf abgelehnt (HTTP {response.status_code})")
    try:
        return response.json()
    except ValueError:
        return {}
