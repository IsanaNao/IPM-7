"""Automatische Regeln fuer den Bearbeitungsstatus von Meldungen (m4.status_rules).

Eine Regel setzt den Zielstatus bei allen Meldungen, auf die alle gesetzten Bedingungen zutreffen. Standardmaessig
nur bei Status "new", damit von Hand bearbeitete Meldungen unberuehrt bleiben. Vorschau und Anwenden nutzen dieselbe
Abfrage. n8n ruft alle 15 Minuten POST /status-rules/run auf (interner Schluessel) und M4 wendet dann die Regeln an,
deren Zeitplan (schedule) faellig ist. "Jetzt anwenden" (POST /api/status-rules/run) fuehrt alle aktiven aus.
Das Alter zaehlt standardmaessig ab dem fruehesten belegten Datum des Sachverhalts (m4.report_dates: Meldung, CVE,
CISA KEV, fruehere Meldungen im Cluster, Ereignisbeginn), wahlweise nur ab der Meldung; nie ab dem Abruf.
"""
from __future__ import annotations

from typing import Literal

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator, model_validator

from .. import audit
from ..db import get_conn
from ..deps import require_internal_key, require_role

router = APIRouter(tags=["status-rules"])

TrustLabel = Literal["CONFIRMED", "UNCONFIRMED", "CONTRADICTORY"]
Category = Literal["VULNERABILITY", "ATTACK", "OUTAGE", "REGULATION", "GEOPOLITICS", "OTHER"]
ADVISORY_LOCK_ID = 42004005
RULE_COLUMNS = """id, name, is_active, from_status, target_status, min_age_amount, min_age_unit, age_basis, max_trust, trust_labels,
                  categories, affected, schedule, last_run_at, last_run_count, created_at, updated_at"""
CONDITIONS = ("min_age_amount", "max_trust", "trust_labels", "categories", "affected")
AgeUnit = Literal["days", "weeks", "months", "years"]
AgeBasis = Literal["first_known", "report"]
Schedule = Literal["always", "hourly", "daily", "weekly", "monthly"]
# Faellig, wenn der letzte Lauf so lange her ist (always: bei jedem Lauf von n8n, alle 15 Minuten).
# Etwas Spielraum, damit ein taeglicher Lauf nicht wegen weniger Sekunden um 15 Minuten rutscht.
SCHEDULE_INTERVAL = {"always": None, "hourly": "55 minutes", "daily": "23 hours 50 minutes",
                     "weekly": "6 days 23 hours 50 minutes", "monthly": "1 month -10 minutes"}


class RuleIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    is_active: bool = True
    from_status: Literal["new", "open"] = "new"
    target_status: Literal["in_progress", "done", "irrelevant"]
    min_age_amount: int | None = Field(default=None, gt=0, le=3650)
    min_age_unit: AgeUnit = "days"
    age_basis: AgeBasis = "first_known"
    max_trust: float | None = Field(default=None, gt=0, le=1)
    trust_labels: list[TrustLabel] | None = None
    categories: list[Category] | None = None
    affected: bool | None = None
    schedule: Schedule = "daily"

    @field_validator("trust_labels", "categories")
    @classmethod
    def _empty_is_none(cls, v: list | None) -> list | None:
        return sorted(set(v)) if v else None

    @model_validator(mode="after")
    def _needs_condition(self):
        if all(getattr(self, c) is None for c in CONDITIONS):
            raise ValueError("Mindestens eine Bedingung setzen, sonst wuerde die Regel alle Meldungen treffen")
        return self


class RuleUpdate(BaseModel):
    """Teilaenderung; fehlende Felder bleiben, null leert eine Bedingung."""
    name: str | None = Field(default=None, min_length=1, max_length=200)
    is_active: bool | None = None
    from_status: Literal["new", "open"] | None = None
    target_status: Literal["in_progress", "done", "irrelevant"] | None = None
    min_age_amount: int | None = Field(default=None, gt=0, le=3650)
    min_age_unit: AgeUnit | None = None
    age_basis: AgeBasis | None = None
    max_trust: float | None = Field(default=None, gt=0, le=1)
    trust_labels: list[TrustLabel] | None = None
    categories: list[Category] | None = None
    affected: bool | None = None
    schedule: Schedule | None = None


def _matching_query(rule: dict) -> tuple[str, dict]:
    """SELECT der Meldungen, die die Regel jetzt aendern wuerde."""
    where = ["coalesce(st.status, 'new') <> %(target)s"]
    params: dict = {"target": rule["target_status"]}
    if rule["from_status"] == "open":
        where.append("coalesce(st.status, 'new') IN ('new', 'in_progress')")
    else:
        where.append("coalesce(st.status, 'new') = 'new'")
    if rule.get("min_age_amount"):
        # first_known: fruehestes belegtes Datum (Meldung, CVE, KEV, fruehere Meldungen, Ereignisbeginn; m4.report_dates).
        # report: nur die Veroeffentlichung dieser Meldung. Der Abrufzeitpunkt zaehlt nie;
        # ohne bekanntes Datum trifft die Bedingung nicht zu.
        column = "rd.published_at" if rule.get("age_basis") == "report" else "rd.first_known_at"
        unit = rule.get("min_age_unit") or "days"
        amount = int(rule["min_age_amount"])
        days, months = {"days": (amount, 0), "weeks": (amount * 7, 0), "months": (0, amount), "years": (0, amount * 12)}[unit]
        where.append(f"{column} < now() - make_interval(months => %(age_months)s, days => %(age_days)s)")
        params.update(age_days=days, age_months=months)
    if rule.get("max_trust") is not None:
        # Noch nicht bewertete Meldungen (kein Trust-Score) treffen nicht zu
        where.append("ts.trust_score < %(max_trust)s")
        params["max_trust"] = float(rule["max_trust"])
    if rule.get("trust_labels"):
        where.append("ts.trust_label = ANY(%(labels)s)")
        params["labels"] = list(rule["trust_labels"])
    if rule.get("categories"):
        where.append("sm.category = ANY(%(categories)s)")
        params["categories"] = list(rule["categories"])
    if rule.get("affected") is not None:
        exists = "EXISTS (SELECT 1 FROM m3.findings_current f WHERE f.raw_item_id = r.id)"
        where.append(exists if rule["affected"] else f"NOT {exists}")
    sql = f"""SELECT r.id, coalesce(r.title_de, r.title) AS title, r.published_at, r.fetched_at,
                     rd.first_known_at, rd.first_known_source,
                     coalesce(st.status, 'new') AS status, ts.trust_score, ts.trust_label, sm.category
                FROM public.raw_items r
                LEFT JOIN m2.summaries sm    ON sm.raw_item_id = r.id
                LEFT JOIN m2.trust_scores ts ON ts.raw_item_id = r.id
                LEFT JOIN m4.item_status st  ON st.raw_item_id = r.id
                JOIN m4.report_dates rd      ON rd.raw_item_id = r.id
               WHERE {" AND ".join(where)}"""
    return sql, params


def apply_rule(conn: psycopg.Connection, rule: dict) -> list[int]:
    """Setzt den Zielstatus. Eine vorhandene Notiz bleibt erhalten, der Hinweis auf die Regel kommt dazu."""
    sql, params = _matching_query(rule)
    params["note"] = f"Automatisch: Regel „{rule['name']}“"
    rows = conn.execute(
        f"""INSERT INTO m4.item_status (raw_item_id, status, note, updated_by)
            SELECT m.id, %(target)s, %(note)s, NULL FROM ({sql}) m
            ON CONFLICT (raw_item_id) DO UPDATE
               SET status = EXCLUDED.status, updated_by = NULL,
                   note = concat_ws(E'\\n', m4.item_status.note, EXCLUDED.note)
            RETURNING raw_item_id""", params).fetchall()
    return [r["raw_item_id"] for r in rows]


def run_all(conn: psycopg.Connection, request: Request | None, user: dict | None, only_due: bool = False) -> dict:
    """Wendet die aktiven Regeln nacheinander an (nach id). Nur ein Lauf gleichzeitig.

    only_due: nur Regeln, deren Zeitplan faellig ist (Aufruf durch n8n). "Jetzt anwenden" fuehrt alle aus.
    """
    results = []
    with conn.transaction():
        if not conn.execute("SELECT pg_try_advisory_xact_lock(%s) AS ok", (ADVISORY_LOCK_ID,)).fetchone()["ok"]:
            raise HTTPException(status_code=409, detail="Die Regeln werden gerade schon angewendet")
        due = ""
        if only_due:
            cases = " ".join(f"WHEN '{k}' THEN interval '{v}'" for k, v in SCHEDULE_INTERVAL.items() if v)
            due = f"AND (last_run_at IS NULL OR schedule = 'always' OR last_run_at <= now() - CASE schedule {cases} END)"
        for rule in conn.execute(f"SELECT {RULE_COLUMNS} FROM m4.status_rules WHERE is_active {due} ORDER BY id").fetchall():
            ids = apply_rule(conn, rule)
            conn.execute("UPDATE m4.status_rules SET last_run_at = now(), last_run_count = %s WHERE id = %s",
                         (len(ids), rule["id"]))
            if ids:
                audit.write(conn, request, user, "update", "status_rule", rule["id"],
                            {"applied": len(ids), "target_status": rule["target_status"], "raw_item_ids": ids[:100]},
                            username=None if user else "Regel")
            results.append({"rule_id": rule["id"], "name": rule["name"], "applied": len(ids)})
    return {"rules": results, "applied": sum(r["applied"] for r in results)}


# ---------------------------------------------------------------- Verwaltung (Admin)

def _get(conn: psycopg.Connection, rule_id: int) -> dict:
    row = conn.execute(f"SELECT {RULE_COLUMNS} FROM m4.status_rules WHERE id = %s", (rule_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Regel nicht gefunden")
    return row


def _jsonable(rule: dict) -> dict:
    return {k: float(v) if k == "max_trust" and v is not None else v for k, v in rule.items()}


@router.get("/api/status-rules")
def list_rules(_: dict = Depends(require_role("admin")), conn: psycopg.Connection = Depends(get_conn)) -> list[dict]:
    return conn.execute(f"SELECT {RULE_COLUMNS} FROM m4.status_rules ORDER BY id").fetchall()


@router.post("/api/status-rules/preview")
def preview(body: RuleIn, _: dict = Depends(require_role("admin")), conn: psycopg.Connection = Depends(get_conn)) -> dict:
    """Welche Meldungen die (noch nicht gespeicherte) Regel jetzt aendern wuerde."""
    sql, params = _matching_query(body.model_dump())
    total = conn.execute(f"SELECT count(*) AS n FROM ({sql}) m", params).fetchone()["n"]
    sample = conn.execute(f"{sql} ORDER BY rd.first_known_at DESC NULLS LAST LIMIT 8", params).fetchall()
    return {"count": total, "sample": sample}


@router.post("/api/status-rules", status_code=201)
def create_rule(body: RuleIn, request: Request, admin: dict = Depends(require_role("admin")),
                conn: psycopg.Connection = Depends(get_conn)) -> dict:
    values = body.model_dump()
    with conn.transaction():
        rid = conn.execute(
            f"""INSERT INTO m4.status_rules ({', '.join(values)}, created_by)
                VALUES ({', '.join(f'%({k})s' for k in values)}, %(created_by)s) RETURNING id""",
            {**values, "created_by": admin["id"]}).fetchone()["id"]
        audit.write(conn, request, admin, "create", "status_rule", rid, values)
    return _get(conn, rid)


@router.patch("/api/status-rules/{rule_id}")
def update_rule(rule_id: int, body: RuleUpdate, request: Request, admin: dict = Depends(require_role("admin")),
                conn: psycopg.Connection = Depends(get_conn)) -> dict:
    changes = body.model_dump(exclude_unset=True)
    for required in ("name", "is_active", "from_status", "target_status", "min_age_unit", "age_basis", "schedule"):
        if changes.get(required, 0) is None:
            del changes[required]
    for key in ("trust_labels", "categories"):
        if key in changes:
            changes[key] = sorted(set(changes[key])) if changes[key] else None
    with conn.transaction():
        old = conn.execute(f"SELECT {RULE_COLUMNS} FROM m4.status_rules WHERE id = %s FOR UPDATE", (rule_id,)).fetchone()
        if old is None:
            raise HTTPException(status_code=404, detail="Regel nicht gefunden")
        merged = {**old, **changes}
        if all(merged[c] is None for c in CONDITIONS):
            raise HTTPException(status_code=422, detail="Mindestens eine Bedingung muss gesetzt bleiben")
        details = audit.diff(_jsonable(old), _jsonable(changes))
        if details:
            conn.execute(f"UPDATE m4.status_rules SET {', '.join(f'{c} = %s' for c in details)} WHERE id = %s",
                         [changes[c] for c in details] + [rule_id])
            audit.write(conn, request, admin, "update", "status_rule", rule_id, details)
    return _get(conn, rule_id)


@router.delete("/api/status-rules/{rule_id}", status_code=204)
def delete_rule(rule_id: int, request: Request, admin: dict = Depends(require_role("admin")),
                conn: psycopg.Connection = Depends(get_conn)) -> None:
    with conn.transaction():
        row = conn.execute("DELETE FROM m4.status_rules WHERE id = %s RETURNING name, target_status", (rule_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Regel nicht gefunden")
        audit.write(conn, request, admin, "delete", "status_rule", rule_id, row)


@router.post("/api/status-rules/run")
def run_now(request: Request, admin: dict = Depends(require_role("admin")),
            conn: psycopg.Connection = Depends(get_conn)) -> dict:
    return run_all(conn, request, admin)


@router.post("/status-rules/run", dependencies=[Depends(require_internal_key)])
def run_internal(conn: psycopg.Connection = Depends(get_conn)) -> dict:
    """Fuer n8n (alle 15 Minuten). Wendet nur Regeln an, deren Zeitplan faellig ist. Ohne Anmeldung, mit X-API-Key."""
    return run_all(conn, None, None, only_due=True)
