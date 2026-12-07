"""Lagebericht fuer Management und Geschaeftsfuehrung: Kennzahlen eines Zeitraums und ein Memo.

Alles regelbasiert aus den Daten (kein LLM): offene Treffer nach Stufe, Fristen, erledigte Treffer, neue Meldungen,
wichtigste Risiken mit dem Empfehlungstext von M3 fuer das Management. Das Memo kommt als Markdown, die Oberflaeche
zeigt es an, druckt es oder laedt es herunter. Auf Wunsch geht es an die aktiven Empfaenger der Zielgruppen
Management und Geschaeftsfuehrung (gleiche Kanaele wie /notify).

"Neue Meldungen" zaehlen ab fetched_at (wann Argos sie erfasst hat), nicht ab der Veroeffentlichung.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query, Request

from .. import audit, config, notify, senders
from ..db import get_conn
from ..deps import current_user, require_role
from .findings import STATUS_EXPR, STATUS_JOIN, TODO_EXPR
from .reports import RISK_LEVELS

router = APIRouter(prefix="/api/management-report", tags=["management"])

TOP_RISKS = 10
TOP_ASSETS = 5
CATEGORY_TEXT = {"VULNERABILITY": "Schwachstellen", "ATTACK": "Angriffe", "OUTAGE": "Stoerungen",
                 "REGULATION": "Regulatorik", "GEOPOLITICS": "Geopolitik", "OTHER": "Sonstiges"}


def collect(conn: psycopg.Connection, days: int) -> dict:
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=days)
    params = {"start": start, "levels": list(RISK_LEVELS)}

    open_by_level = {level: 0 for level in RISK_LEVELS}
    for row in conn.execute(f"""SELECT f.risk_level, count(*) AS n FROM m3.findings_current f {STATUS_JOIN}
                                 WHERE {TODO_EXPR} GROUP BY f.risk_level"""):
        open_by_level[row["risk_level"]] = row["n"]

    findings = conn.execute(
        f"""SELECT count(*) FILTER (WHERE {TODO_EXPR})                                      AS open,
                   count(*) FILTER (WHERE {TODO_EXPR} AND f.deadline_at < now())             AS overdue,
                   count(*) FILTER (WHERE {TODO_EXPR} AND f.deadline_at >= now()
                                      AND f.deadline_at < now() + interval '7 days')         AS due_7d,
                   count(DISTINCT f.asset_id) FILTER (WHERE {TODO_EXPR})                    AS affected_assets,
                   count(DISTINCT f.asset_id) FILTER (WHERE {TODO_EXPR} AND f.internet_exposed) AS exposed_assets,
                   count(*) FILTER (WHERE {TODO_EXPR} AND f.assessed_at >= %(start)s)        AS new_or_reassessed,
                   count(*) FILTER (WHERE {STATUS_EXPR} = 'in_progress')                     AS in_progress
              FROM m3.findings_current f {STATUS_JOIN}""", params).fetchone()

    resolved = {r["reason"]: r["n"] for r in conn.execute(
        """SELECT resolved_reason AS reason, count(*) AS n FROM m3.findings_history
            WHERE status = 'resolved' AND resolved_at >= %(start)s GROUP BY resolved_reason""", params)}
    worked_off = conn.execute(
        """SELECT count(*) AS n FROM m4.item_status
            WHERE status IN ('done', 'irrelevant') AND updated_at >= %(start)s""", params).fetchone()["n"]

    reports = conn.execute(
        """SELECT count(*)                                                   AS new,
                  count(*) FILTER (WHERE ts.trust_label = 'CONFIRMED')       AS confirmed,
                  count(*) FILTER (WHERE ts.trust_label = 'CONTRADICTORY')   AS contradictory,
                  count(*) FILTER (WHERE EXISTS (SELECT 1 FROM m3.findings_history h
                                                  WHERE h.raw_item_id = r.id)) AS affecting_us
             FROM public.raw_items r
             LEFT JOIN m2.trust_scores ts ON ts.raw_item_id = r.id
            WHERE r.fetched_at >= %(start)s""", params).fetchone()
    by_category = {r["category"]: r["n"] for r in conn.execute(
        """SELECT sm.category, count(*) AS n FROM public.raw_items r
             JOIN m2.summaries sm ON sm.raw_item_id = r.id
            WHERE r.fetched_at >= %(start)s GROUP BY sm.category ORDER BY n DESC""", params)}

    top_risks = conn.execute(
        f"""SELECT f.match_id, f.raw_item_id, f.cve_id, f.title, f.asset_name, f.asset_key, f.component_name,
                   f.component_version, f.risk_level, f.risk_score, f.action_code, f.deadline_at,
                   f.recommendations ->> 'management' AS management_text, {STATUS_EXPR} AS work_status
              FROM m3.findings_current f {STATUS_JOIN}
             WHERE {TODO_EXPR}
             ORDER BY f.risk_score DESC, f.deadline_at ASC NULLS LAST
             LIMIT {TOP_RISKS}""").fetchall()
    top_assets = conn.execute(
        f"""SELECT f.asset_id, f.asset_name, f.asset_key, f.criticality, f.internet_exposed, count(*) AS findings,
                   (%(levels)s::text[])[min(array_position(%(levels)s::text[], f.risk_level))] AS highest_risk_level
              FROM m3.findings_current f {STATUS_JOIN}
             WHERE {TODO_EXPR}
             GROUP BY f.asset_id, f.asset_name, f.asset_key, f.criticality, f.internet_exposed
             ORDER BY min(array_position(%(levels)s::text[], f.risk_level)), count(*) DESC, f.criticality DESC
             LIMIT {TOP_ASSETS}""", params).fetchall()
    notifications = {r["status"]: r["n"] for r in conn.execute(
        """SELECT status, count(*) AS n FROM m4.notification_log
            WHERE coalesce(sent_at, created_at) >= %(start)s GROUP BY status""", params)}

    data = {
        "days": days, "period_start": start, "period_end": now,
        "open_by_level": open_by_level, "findings": findings, "resolved": resolved,
        "resolved_total": sum(resolved.values()), "worked_off": worked_off,
        "reports": reports, "reports_by_category": by_category,
        "top_risks": top_risks, "top_assets": top_assets, "notifications": notifications,
    }
    data["memo_markdown"] = memo(data)
    return data


def _date(value: datetime | None) -> str:
    if value is None:
        return "keine Frist"
    return value.astimezone(ZoneInfo(config.NOTIFY_TIMEZONE)).strftime("%d.%m.%Y")


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def assessment(data: dict) -> tuple[str, str]:
    """Gesamteinschaetzung (Stufe, Satz), regelbasiert."""
    levels, f = data["open_by_level"], data["findings"]
    if levels["critical"] or (f["overdue"] and levels["high"]):
        return "angespannt", "Die Lage ist angespannt: es gibt kritische oder ueberfaellige hohe Risiken, die sofort Ressourcen brauchen."
    if levels["high"] or f["overdue"]:
        return "erhoeht", "Die Lage ist erhoeht: hohe Risiken oder ueberschrittene Fristen muessen zeitnah abgearbeitet werden."
    if f["open"]:
        return "stabil", "Die Lage ist stabil: offene Punkte sind mittel oder niedrig und koennen im normalen Betrieb erledigt werden."
    return "ruhig", "Die Lage ist ruhig: es gibt keine offenen Treffer im Inventar."


def memo(data: dict) -> str:
    levels, f, r = data["open_by_level"], data["findings"], data["reports"]
    _, overall = assessment(data)
    lines = [
        "# Lagebericht IT-Sicherheit",
        "",
        f"Zeitraum: {_date(data['period_start'])} bis {_date(data['period_end'])} ({data['days']} Tage)",
        "",
        "## Kurzfassung",
        "",
        overall,
        "",
        f"- Offene Treffer: **{f['open']}** (kritisch {levels['critical']}, hoch {levels['high']}, "
        f"mittel {levels['medium']}, niedrig {levels['low'] + levels['info']}) auf "
        f"{_plural(f['affected_assets'], 'System', 'Systemen')}, davon "
        f"{_plural(f['exposed_assets'], 'System', 'Systeme')} aus dem Internet erreichbar",
        f"- Fristen: **{f['overdue']} ueberschritten**, {f['due_7d']} enden in den naechsten 7 Tagen, "
        f"{f['in_progress']} in Bearbeitung",
        f"- Im Zeitraum erledigt: {data['resolved_total']} Treffer automatisch geschlossen "
        f"(z. B. durch Updates), {data['worked_off']} von Hand als erledigt oder nicht relevant markiert",
        f"- Neue Meldungen: {r['new']}, davon {r['affecting_us']} mit Bezug zum eigenen Inventar, "
        f"{r['confirmed']} bestaetigt, {r['contradictory']} widerspruechlich",
    ]
    if data["reports_by_category"]:
        lines.append("- Themen: " + ", ".join(
            f"{CATEGORY_TEXT.get(c, c)} {n}" for c, n in data["reports_by_category"].items()))

    if data["top_risks"]:
        lines += ["", "## Wichtigste Risiken", ""]
        for i, t in enumerate(data["top_risks"][:5], 1):
            what = t["cve_id"] or t["title"]
            lines.append(f"{i}. **{notify.LEVEL_TEXT[t['risk_level']]}** - {what} auf {t['asset_name']} "
                         f"({' '.join(x for x in (t['component_name'], t['component_version']) if x)}), "
                         f"Massnahme: {notify.ACTION_TEXT.get(t['action_code'], t['action_code'])}, "
                         f"Frist {_date(t['deadline_at'])}")
            if t["management_text"]:
                lines.append(f"   {t['management_text']}")
    if data["top_assets"]:
        lines += ["", "## Am staerksten betroffene Systeme", ""]
        for a in data["top_assets"]:
            lines.append(f"- {a['asset_name']} ({a['asset_key']}): {_plural(a['findings'], 'Treffer', 'Treffer')}, "
                         f"hoechste Stufe {notify.LEVEL_TEXT[a['highest_risk_level']]}, Kritikalitaet {a['criticality']}/5"
                         f"{', aus dem Internet erreichbar' if a['internet_exposed'] else ''}")

    lines += ["", "## Entscheidungsbedarf", ""]
    decisions = []
    if f["overdue"]:
        decisions.append(f"{_plural(f['overdue'], 'Frist ist', 'Fristen sind')} ueberschritten: Wartungsfenster "
                         "freigeben oder Ausnahme mit Begruendung dokumentieren.")
    if levels["critical"]:
        decisions.append("Kritische Treffer: Notfall-Patch ausserhalb des regulaeren Wartungsfensters freigeben.")
    if f["exposed_assets"] and (levels["critical"] or levels["high"]):
        decisions.append("Aus dem Internet erreichbare Systeme mit hohem Risiko: Zugang bis zum Patch einschraenken pruefen.")
    lines += [f"- {d}" for d in decisions] or ["- Kein Entscheidungsbedarf, die Abarbeitung laeuft im Regelbetrieb."]
    lines += ["", f"Details und Belege: {config.PUBLIC_URL}/findings", "",
              "_Automatisch erstellt von Argos AI aus den Daten im System. Bewertungen sind regelbasiert und "
              "nachrechenbar, Empfehlungstexte stammen von M3._"]
    return "\n".join(lines)


@router.get("")
def management_report(days: int = Query(default=7, ge=1, le=365),
                      _: dict = Depends(current_user), conn: psycopg.Connection = Depends(get_conn)) -> dict:
    data = collect(conn, days)
    data["assessment"] = assessment(data)[0]
    return data


@router.post("/send")
def send_report(request: Request, days: int = Query(default=7, ge=1, le=365),
                admin: dict = Depends(require_role("admin")), conn: psycopg.Connection = Depends(get_conn)) -> dict:
    """Schickt das Memo an alle aktiven Empfaenger der Zielgruppen Management und Geschaeftsfuehrung."""
    recipients = conn.execute(
        """SELECT r.*, g.audience FROM m4.recipients r JOIN m4.recipient_groups g ON g.id = r.group_id
            WHERE r.is_active AND g.audience IN ('management', 'executive') ORDER BY r.id""").fetchall()
    if not recipients:
        raise HTTPException(status_code=409, detail="Keine aktiven Empfaenger fuer Management oder Geschaeftsfuehrung")
    data = collect(conn, days)
    top = next((level for level in RISK_LEVELS if data["open_by_level"][level]), "info")
    message = senders.Message(
        subject=f"Argos AI: Lagebericht ({data['days']} Tage) - Lage {assessment(data)[0]}",
        text=data["memo_markdown"], level=top, link=f"{config.PUBLIC_URL}/management-report?days={days}",
        kind="report", facts={"days": days, "open": data["findings"]["open"], "overdue": data["findings"]["overdue"]},
    )
    results = []
    for recipient in recipients:
        try:
            senders.send(recipient, message)
            results.append({"recipient_id": recipient["id"], "name": recipient["name"], "ok": True})
        except senders.SendError as exc:
            results.append({"recipient_id": recipient["id"], "name": recipient["name"], "ok": False, "error": str(exc)})
    with conn.transaction():
        audit.write(conn, request, admin, "send_report", "management_report", details={
            "days": days, "sent": sum(r["ok"] for r in results), "failed": sum(not r["ok"] for r in results)})
    return {"sent": sum(r["ok"] for r in results), "results": results}
