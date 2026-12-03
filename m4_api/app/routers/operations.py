"""Inventar-Upload und Fehlalarme (weitergereicht an M3) sowie manueller Lauf (Webhook an n8n).

M4 kennt die Logik von M3 nicht: Dateien gehen unveraendert weiter, die Antwort von M3 kommt zurueck.
Ins Audit-Log kommen nur Dateiname, Groesse und die Zaehler aus der Antwort, keine Inventardaten.
"""
from __future__ import annotations

import psycopg
from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from pydantic import BaseModel, Field

from .. import audit, config, services
from ..db import get_conn
from ..deps import require_role

router = APIRouter(prefix="/api", tags=["operations"])


def _read_upload(file: UploadFile, limit: int) -> bytes:
    data = file.file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(status_code=413, detail=f"Datei groesser als {limit // (1024 * 1024)} MB")
    if not data:
        raise HTTPException(status_code=422, detail="Die Datei ist leer")
    return data


def _counts(result: dict) -> dict:
    """Nur Zahlen aus der M3-Antwort ins Audit-Log, keine Namen oder Versionen."""
    return {k: v for k, v in result.items() if isinstance(v, (int, float)) and not isinstance(v, bool)}


# ---------------------------------------------------------------- Inventar-Upload

@router.post("/inventory/assets")
def upload_assets(request: Request, file: UploadFile = File(...), admin: dict = Depends(require_role("admin")),
                  conn: psycopg.Connection = Depends(get_conn)) -> dict:
    """Inventar als CSV (vollstaendiger Schnappschuss, Format: m3_risk/README.md Abschnitt 6)."""
    data = _read_upload(file, config.MAX_CSV_BYTES)
    response = services.m3("POST", "/import/assets",
                           files={"file": (file.filename or "inventar.csv", data, file.content_type or "text/csv")})
    result = services.m3_json(response)
    with conn.transaction():
        audit.write(conn, request, admin, "import", "inventory", "assets",
                    {"file": file.filename, "bytes": len(data), **_counts(result)})
    return result


@router.post("/inventory/sbom")
def upload_sbom(request: Request,
                asset_key: str = Query(min_length=1, max_length=200),
                image_ref: str | None = Query(default=None, max_length=500),
                file: UploadFile = File(...), admin: dict = Depends(require_role("admin")),
                conn: psycopg.Connection = Depends(get_conn)) -> dict:
    """CycloneDX-JSON (z. B. syft <image> -o cyclonedx-json) fuer ein Asset."""
    data = _read_upload(file, config.MAX_SBOM_BYTES)
    params = {"asset_key": asset_key}
    if image_ref:
        params["image_ref"] = image_ref
    response = services.m3("POST", "/import/sbom", params=params, timeout=300,
                           files={"file": (file.filename or "sbom.json", data, file.content_type or "application/json")})
    result = services.m3_json(response)
    with conn.transaction():
        audit.write(conn, request, admin, "import", "inventory", f"sbom:{asset_key}",
                    {"file": file.filename, "bytes": len(data), "image_ref": image_ref, **_counts(result)})
    return result


# ---------------------------------------------------------------- Fehlalarme

class SuppressionCreate(BaseModel):
    match_id: int
    reason: str = Field(min_length=3, max_length=1000)


@router.get("/suppressions")
def list_suppressions(_: dict = Depends(require_role("analyst"))) -> list:
    return services.m3_json(services.m3("GET", "/suppressions"))


@router.post("/suppressions", status_code=201)
def create_suppression(body: SuppressionCreate, request: Request, user: dict = Depends(require_role("analyst")),
                       conn: psycopg.Connection = Depends(get_conn)) -> dict:
    """Markiert den Treffer als Fehlalarm. M3 schliesst ihn sofort und ueberspringt ihn kuenftig."""
    finding = conn.execute(
        "SELECT component_id, cve_id, raw_item_id FROM m3.findings_history WHERE match_id = %s", (body.match_id,)
    ).fetchone()
    if finding is None:
        raise HTTPException(status_code=404, detail="Treffer nicht gefunden")
    # Gleiche Regel wie m3.matches.match_key
    match_key = finding["cve_id"] or f"raw:{finding['raw_item_id']}"
    result = services.m3_json(services.m3("POST", "/suppressions", json={
        "component_id": finding["component_id"], "match_key": match_key,
        "reason": body.reason, "created_by": user["username"],
    }))
    with conn.transaction():
        audit.write(conn, request, user, "suppress", "finding", body.match_id,
                    {"match_key": match_key, "reason": body.reason, **_counts(result)})
    return result


@router.delete("/suppressions/{suppression_id}")
def lift_suppression(suppression_id: int, request: Request, user: dict = Depends(require_role("analyst")),
                     conn: psycopg.Connection = Depends(get_conn)) -> dict:
    """Hebt die Markierung auf. Der naechste Lauf von M3 gleicht wieder ab."""
    result = services.m3_json(services.m3("DELETE", f"/suppressions/{suppression_id}"))
    with conn.transaction():
        audit.write(conn, request, user, "unsuppress", "suppression", suppression_id)
    return result


# ---------------------------------------------------------------- Manueller Lauf

@router.post("/run-now", status_code=202)
def run_now(request: Request, user: dict = Depends(require_role("analyst")),
            conn: psycopg.Connection = Depends(get_conn)) -> dict:
    """Startet sofort einen Durchlauf in n8n: alle aktiven Quellen abrufen, uebersetzen, analysieren, abgleichen."""
    source_ids = [r["id"] for r in conn.execute("SELECT id FROM public.sources WHERE status = 'active' ORDER BY id")]
    result = services.trigger_run(source_ids)
    with conn.transaction():
        audit.write(conn, request, user, "run_now", "pipeline", details={"sources": len(source_ids)})
    return {"started": True, "sources": len(source_ids), **(result if isinstance(result, dict) else {})}
