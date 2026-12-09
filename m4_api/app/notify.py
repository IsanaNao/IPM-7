"""Versand der Benachrichtigungen (/notify, n8n alle 5 Minuten).

Ein Lauf hat drei Schritte:
1. Vormerken (m4.notification_log, status queued): je aktivem Empfaenger alle offenen Treffer ab seiner Stufe, die noch
   nicht oder nur mit niedrigerer Stufe gemeldet wurden (Eskalation). Sofort nur, wenn immediate_notify wahr ist
   (Inventarfunde unter high ohne KEV erscheinen nur in Uebersicht und Bericht). Als erledigt oder nicht relevant
   bearbeitete Treffer werden nicht gemeldet. Entwarnung (kind resolved) fuer erledigte Treffer, die vorher gemeldet
   wurden, wenn der Empfaenger das will. scheduled_for: sofort oder naechster Tages-/Wochentermin.
2. Aufraeumen: Vorgemerktes, das sich erledigt hat (Treffer geschlossen, Empfaenger deaktiviert, hoehere Stufe
   vorgemerkt), wird skipped.
3. Senden: faellige Eintraege und faellige Wiederholungen je Empfaenger. Sofort-Empfaenger bekommen eine Nachricht je
   Treffer, bei mehr als NOTIFY_BUNDLE_OVER auf einmal eine gebuendelte; daily/weekly immer eine Sammelnachricht.
   Fehlschlag: failed mit Wiederholung (5 Minuten, verdoppelt) bis NOTIFY_MAX_ATTEMPTS.

Genau einmal: UNIQUE (risk_assessment_id, recipient_id, channel, kind) in der Datenbank und die Eskalationspruefung hier.
Gesendet wird ausserhalb einer Transaktion; ein zweiter Lauf gleichzeitig bekommt 409 (Advisory-Lock).
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

import psycopg

from . import config, senders

log = logging.getLogger("m4")

ADVISORY_LOCK_ID = 42004006
RISK_LEVELS = ("critical", "high", "medium", "low", "info")
MAX_DIGEST_LINES = 30
RETRY_BASE_MINUTES = 5

LEVEL_TEXT = {"critical": "Kritisch", "high": "Hoch", "medium": "Mittel", "low": "Niedrig", "info": "Info"}
ACTION_TEXT = {
    "patch_immediately": "Sofort patchen",
    "patch_urgently": "Dringend patchen",
    "patch_scheduled": "Patch einplanen",
    "patch_next_cycle": "Im naechsten Wartungszyklus patchen",
    "monitor": "Beobachten",
    "review_vendor_dependency": "Herstellerabhaengigkeit pruefen",
}
RESOLVED_TEXT = {
    "version_not_affected": "Version nicht mehr betroffen (aktualisiert)",
    "component_removed": "Software entfernt",
    "asset_deactivated": "System ausser Betrieb",
    "advisory_changed": "Meldung bzw. Schwachstellendaten geaendert",
    "suppressed": "als Fehlalarm markiert",
}

# Bearbeitungsstatus wie in routers/findings.py: eigener Status (Inventarfund) oder der Status der Meldung
STATUS_JOIN = """
  LEFT JOIN m4.item_status sm ON sm.match_id = f.match_id
  LEFT JOIN m4.item_status sr ON sr.raw_item_id = f.raw_item_id
"""
TODO_EXPR = "coalesce(sm.status, sr.status, 'new') IN ('new', 'in_progress')"


class AlreadyRunning(Exception):
    pass


# ---------------------------------------------------------------- Zeitplan

def next_slot(timing: str, now: datetime) -> datetime:
    """Faelligkeit eines neuen Eintrags: sofort oder naechster Termin der Sammelnachricht (lokale Zeit)."""
    if timing == "immediate":
        return now
    tz = ZoneInfo(config.NOTIFY_TIMEZONE)
    local = now.astimezone(tz)
    slot = datetime.combine(local.date(), time(config.DIGEST_HOUR), tz)
    if timing == "weekly":
        slot += timedelta(days=(config.DIGEST_WEEKDAY - local.weekday()) % 7)
    if slot <= local:
        slot += timedelta(days=7 if timing == "weekly" else 1)
    return slot.astimezone(timezone.utc)


def retry_delay(attempts: int) -> timedelta:
    return timedelta(minutes=RETRY_BASE_MINUTES * 2 ** max(0, attempts - 1))


# ---------------------------------------------------------------- Texte

def _deadline(value: datetime | None) -> str:
    if value is None:
        return "keine Frist"
    return value.astimezone(ZoneInfo(config.NOTIFY_TIMEZONE)).strftime("%d.%m.%Y %H:%M")


def _what(f: dict) -> str:
    return f["cve_id"] or f["title"]


def _component(f: dict) -> str:
    return " ".join(x for x in (f["component_name"], f["component_version"]) if x)


def finding_link(match_id: int) -> str:
    return f"{config.PUBLIC_URL}/findings/{match_id}"


def alert_message(f: dict, audience: str, previous_level: str | None) -> senders.Message:
    level = LEVEL_TEXT.get(f["risk_level"], f["risk_level"])
    lines = []
    if previous_level:
        lines.append(f"Risiko gestiegen: vorher {LEVEL_TEXT.get(previous_level, previous_level)}, jetzt {level}.")
    lines += [
        f"Betroffen: {f['asset_name']} ({f['asset_key']}), {_component(f)}",
        f"Risiko: {level} ({f['risk_score']}/100)",
        f"Massnahme: {ACTION_TEXT.get(f['action_code'], f['action_code'])}, Frist: {_deadline(f['deadline_at'])}",
    ]
    if f["raw_item_id"] is not None:
        lines.append(f"Meldung: {f['title']}")
    recommendation = (f.get("recommendations") or {}).get(audience)
    if recommendation:
        lines += ["", recommendation]
    checks = [c.get("text") for c in f.get("manual_checks") or [] if c.get("text")]
    if checks:
        lines += ["", "Manuell pruefen:"] + [f"- {c}" for c in checks]
    return senders.Message(
        subject=f"Argos AI: {level} - {_what(f)} auf {f['asset_name']}",
        text="\n".join(lines), level=f["risk_level"], link=finding_link(f["match_id"]), kind="alert",
        facts=_facts(f),
    )


def resolved_message(f: dict) -> senders.Message:
    reason = RESOLVED_TEXT.get(f["resolved_reason"], f["resolved_reason"] or "erledigt")
    return senders.Message(
        subject=f"Argos AI: Entwarnung - {_what(f)} auf {f['asset_name']}",
        text=(f"Der gemeldete Treffer ist erledigt: {reason}.\n"
              f"Betroffen war: {f['asset_name']} ({f['asset_key']}), {_component(f)}"),
        level="info", link=finding_link(f["match_id"]), kind="resolved", facts=_facts(f),
    )


def _facts(f: dict) -> dict:
    return {"match_id": f["match_id"], "cve_id": f["cve_id"], "asset_key": f["asset_key"],
            "component": _component(f), "risk_level": f["risk_level"],
            "risk_score": None if f["risk_score"] is None else float(f["risk_score"]),
            "deadline_at": f["deadline_at"].isoformat() if f["deadline_at"] else None,
            "status": f["status"], "resolved_reason": f["resolved_reason"]}


def digest_message(entries: list[dict], timing: str) -> senders.Message:
    """Eine Nachricht fuer mehrere Eintraege (Sammelnachricht oder gebuendelte Sofortmeldung)."""
    alerts = sorted((e for e in entries if e["kind"] == "alert"),
                    key=lambda e: (RISK_LEVELS.index(e["finding"]["risk_level"]), -e["finding"]["risk_score"]))
    resolved = [e for e in entries if e["kind"] == "resolved"]
    title = {"daily": "Tagesuebersicht", "weekly": "Wochenuebersicht"}.get(timing, "Neue Treffer")
    parts = []
    if alerts:
        counts = {}
        for e in alerts:
            counts[e["finding"]["risk_level"]] = counts.get(e["finding"]["risk_level"], 0) + 1
        summary = ", ".join(f"{n} {LEVEL_TEXT[level]}" for level, n in sorted(counts.items(), key=lambda x: RISK_LEVELS.index(x[0])))
        parts.append(f"{len(alerts)} Treffer ({summary}):")
        for e in alerts[:MAX_DIGEST_LINES]:
            f = e["finding"]
            parts.append(f"- [{LEVEL_TEXT[f['risk_level']]}] {_what(f)}: {f['asset_name']} / {_component(f)}, "
                         f"Frist {_deadline(f['deadline_at'])} - {finding_link(f['match_id'])}")
        if len(alerts) > MAX_DIGEST_LINES:
            parts.append(f"... und {len(alerts) - MAX_DIGEST_LINES} weitere")
    if resolved:
        parts += ["", f"{len(resolved)} Entwarnung(en):"]
        for e in resolved[:MAX_DIGEST_LINES]:
            f = e["finding"]
            parts.append(f"- {_what(f)}: {f['asset_name']} ({RESOLVED_TEXT.get(f['resolved_reason'], 'erledigt')})")
        if len(resolved) > MAX_DIGEST_LINES:
            parts.append(f"... und {len(resolved) - MAX_DIGEST_LINES} weitere")
    top = alerts[0]["finding"]["risk_level"] if alerts else "info"
    subject = f"Argos AI: {title}"
    if alerts:
        subject += f" - {len(alerts)} Treffer, hoechste Stufe {LEVEL_TEXT[top]}"
    else:
        subject += f" - {len(resolved)} Entwarnung(en)"
    return senders.Message(
        subject=subject, text="\n".join(parts).strip(), level=top, link=f"{config.PUBLIC_URL}/findings",
        kind="digest", facts={"alerts": len(alerts), "resolved": len(resolved),
                              "match_ids": [e["match_id"] for e in entries][:200]},
    )


# ---------------------------------------------------------------- 1. Vormerken

# Zustaendigkeit des Empfaengers (r) fuer das System des Treffers (f, a = m3.assets_overview).
# Alle scope_*-Spalten leer = alle Systeme. Gleiche Regel wie routers.notifications.recipients_for.
# coalesce: Ein System ohne Team (owner_team NULL) liefert sonst NULL statt false,
# und "NOT NULL" wuerde einen nicht mehr zustaendigen Empfaenger nie aussortieren.
SCOPE_MATCH = """coalesce(num_nonnulls(r.scope_asset_keys, r.scope_asset_types, r.scope_owner_teams) = 0
       OR f.asset_key = ANY (r.scope_asset_keys)
       OR a.asset_type = ANY (r.scope_asset_types)
       OR a.owner_team = ANY (r.scope_owner_teams), false)"""

ENQUEUE_ALERTS = f"""
INSERT INTO m4.notification_log (kind, match_id, risk_assessment_id, raw_item_id, risk_level,
                                 recipient_id, channel, status, scheduled_for)
SELECT 'alert', f.match_id, f.risk_assessment_id, f.raw_item_id, f.risk_level, r.id, r.channel, 'queued', %(slot)s
  FROM m3.findings_current f {STATUS_JOIN}
  JOIN m3.assets_overview a ON a.asset_id = f.asset_id
  JOIN m4.recipients r ON r.id = %(recipient_id)s
 WHERE f.immediate_notify
   AND {TODO_EXPR}
   AND m4.risk_rank(f.risk_level) >= m4.risk_rank(r.min_risk_level)
   AND {SCOPE_MATCH}
   AND NOT EXISTS (SELECT 1 FROM m4.notification_log l
                    WHERE l.match_id = f.match_id AND l.recipient_id = r.id AND l.channel = r.channel
                      AND l.kind = 'alert' AND l.status <> 'skipped'
                      AND l.risk_rank >= m4.risk_rank(f.risk_level))
ON CONFLICT DO NOTHING
"""

ENQUEUE_RESOLVED = """
INSERT INTO m4.notification_log (kind, match_id, risk_assessment_id, raw_item_id, risk_level,
                                 recipient_id, channel, status, scheduled_for)
SELECT 'resolved', f.match_id, f.risk_assessment_id, f.raw_item_id, f.risk_level, r.id, r.channel, 'queued', %(slot)s
  FROM m3.findings_history f
  JOIN m4.recipients r ON r.id = %(recipient_id)s
 WHERE f.status = 'resolved'
   AND f.resolved_at > now() - make_interval(days => %(max_age)s)
   AND EXISTS (SELECT 1 FROM m4.notification_log l
                WHERE l.match_id = f.match_id AND l.recipient_id = r.id AND l.channel = r.channel
                  AND l.kind = 'alert' AND l.status = 'sent')
ON CONFLICT DO NOTHING
"""


def enqueue(conn: psycopg.Connection, now: datetime) -> int:
    queued = 0
    recipients = conn.execute(
        "SELECT id, timing, notify_resolved FROM m4.recipients WHERE is_active ORDER BY id").fetchall()
    for r in recipients:
        params = {"recipient_id": r["id"], "slot": next_slot(r["timing"], now),
                  "max_age": config.NOTIFY_RESOLVED_MAX_AGE_DAYS}
        queued += conn.execute(ENQUEUE_ALERTS, params).rowcount
        if r["notify_resolved"]:
            queued += conn.execute(ENQUEUE_RESOLVED, params).rowcount
    return queued


# ---------------------------------------------------------------- 2. Aufraeumen

CLEANUP = (
    ("Empfaenger geloescht",
     """UPDATE m4.notification_log l SET status = 'skipped', error_message = %(reason)s, next_attempt_at = NULL
         WHERE l.recipient_id IS NULL AND l.status IN ('queued', 'failed')"""),
    ("Empfaenger nicht mehr zustaendig",
     f"""UPDATE m4.notification_log l SET status = 'skipped', error_message = %(reason)s, next_attempt_at = NULL
          FROM m4.recipients r, m3.findings_history f JOIN m3.assets_overview a ON a.asset_id = f.asset_id
         WHERE r.id = l.recipient_id AND f.match_id = l.match_id AND l.kind = 'alert'
           AND l.status IN ('queued', 'failed') AND NOT {SCOPE_MATCH}"""),
    ("Empfaenger deaktiviert",
     """UPDATE m4.notification_log l SET status = 'skipped', error_message = %(reason)s, next_attempt_at = NULL
          FROM m4.recipients r
         WHERE r.id = l.recipient_id AND l.status IN ('queued', 'failed') AND NOT r.is_active"""),
    ("Kanal des Empfaengers geaendert",
     """UPDATE m4.notification_log l SET status = 'skipped', error_message = %(reason)s, next_attempt_at = NULL
          FROM m4.recipients r
         WHERE r.id = l.recipient_id AND l.status IN ('queued', 'failed') AND r.channel <> l.channel"""),
    ("Treffer inzwischen erledigt",
     f"""UPDATE m4.notification_log l SET status = 'skipped', error_message = %(reason)s, next_attempt_at = NULL
          WHERE l.kind = 'alert' AND l.status IN ('queued', 'failed')
            AND NOT EXISTS (SELECT 1 FROM m3.findings_current f {STATUS_JOIN}
                             WHERE f.match_id = l.match_id AND {TODO_EXPR})"""),
    ("Durch neuere Bewertung ersetzt",
     """UPDATE m4.notification_log l SET status = 'skipped', error_message = %(reason)s, next_attempt_at = NULL
          WHERE l.status IN ('queued', 'failed')
            AND EXISTS (SELECT 1 FROM m4.notification_log n
                         WHERE n.match_id = l.match_id AND n.recipient_id = l.recipient_id AND n.channel = l.channel
                           AND n.kind = l.kind AND n.id > l.id AND n.status IN ('queued', 'failed'))"""),
)


def cleanup(conn: psycopg.Connection) -> int:
    return sum(conn.execute(sql, {"reason": reason}).rowcount for reason, sql in CLEANUP)


# ---------------------------------------------------------------- 3. Senden

DUE = """
SELECT l.id, l.kind, l.match_id, l.recipient_id, l.attempts, l.risk_level AS logged_level
  FROM m4.notification_log l
 WHERE (l.status = 'queued' AND l.scheduled_for <= %(now)s)
    OR (l.status = 'failed' AND l.next_attempt_at <= %(now)s)
 ORDER BY l.recipient_id, l.id
"""


def _previous_levels(conn: psycopg.Connection, ids: list[int]) -> dict[int, str]:
    """Zuletzt gesendete, niedrigere Stufe je Eintrag (fuer den Hinweis 'Risiko gestiegen')."""
    rows = conn.execute(
        """SELECT l.id, (SELECT p.risk_level FROM m4.notification_log p
                          WHERE p.match_id = l.match_id AND p.recipient_id = l.recipient_id AND p.channel = l.channel
                            AND p.kind = 'alert' AND p.status = 'sent' AND p.id <> l.id
                          ORDER BY p.risk_rank DESC LIMIT 1) AS previous
             FROM m4.notification_log l WHERE l.id = ANY(%s)""", (ids,)).fetchall()
    return {r["id"]: r["previous"] for r in rows if r["previous"]}


def _mark(conn: psycopg.Connection, ids: list[int], error: str | None, digest_id: uuid.UUID | None) -> None:
    if error is None:
        conn.execute(
            """UPDATE m4.notification_log
                  SET status = 'sent', sent_at = now(), attempts = attempts + 1, next_attempt_at = NULL,
                      error_message = NULL, digest_id = %s
                WHERE id = ANY(%s)""", (digest_id, ids))
        return
    for row in conn.execute("SELECT id, attempts FROM m4.notification_log WHERE id = ANY(%s)", (ids,)).fetchall():
        attempts = row["attempts"] + 1
        retry = datetime.now(timezone.utc) + retry_delay(attempts) if attempts < config.NOTIFY_MAX_ATTEMPTS else None
        conn.execute(
            """UPDATE m4.notification_log SET status = 'failed', attempts = %s, next_attempt_at = %s, error_message = %s
                WHERE id = %s""", (attempts, retry, error[:500], row["id"]))


def _deliver(recipient: dict, message: senders.Message) -> str | None:
    try:
        senders.send(recipient, message)
        return None
    except senders.SendError as exc:
        return str(exc)
    except Exception:
        # Unerwarteter Fehler eines Kanals: nicht den ganzen Lauf abbrechen, Details nur ins Log
        log.exception("Versand an Empfaenger %s fehlgeschlagen", recipient["id"])
        return "Unerwarteter Fehler beim Versand, Details im Log von M4"


def send_due(conn: psycopg.Connection, now: datetime) -> dict:
    stats = {"sent": 0, "failed": 0, "messages": 0}
    due = conn.execute(DUE, {"now": now}).fetchall()
    if not due:
        return stats
    findings = {f["match_id"]: f for f in conn.execute(
        "SELECT * FROM m3.findings_history WHERE match_id = ANY(%s)",
        (sorted({d["match_id"] for d in due}),)).fetchall()}
    recipients = {r["id"]: r for r in conn.execute(
        """SELECT r.*, g.audience FROM m4.recipients r JOIN m4.recipient_groups g ON g.id = r.group_id
            WHERE r.id = ANY(%s)""", (sorted({d["recipient_id"] for d in due}),)).fetchall()}
    previous = _previous_levels(conn, [d["id"] for d in due if d["kind"] == "alert"])

    by_recipient: dict[int, list[dict]] = {}
    for d in due:
        finding = findings.get(d["match_id"])
        if finding is None:
            conn.execute("""UPDATE m4.notification_log SET status = 'skipped', next_attempt_at = NULL,
                                   error_message = 'Treffer nicht mehr vorhanden' WHERE id = %s""", (d["id"],))
            continue
        by_recipient.setdefault(d["recipient_id"], []).append({**d, "finding": finding})

    for recipient_id, entries in by_recipient.items():
        recipient = recipients[recipient_id]
        if recipient["timing"] == "immediate" and len(entries) <= config.NOTIFY_BUNDLE_OVER:
            batches = [([e["id"]], None, alert_message(e["finding"], recipient["audience"], previous.get(e["id"]))
                        if e["kind"] == "alert" else resolved_message(e["finding"])) for e in entries]
        else:
            batches = [([e["id"] for e in entries], uuid.uuid4(), digest_message(entries, recipient["timing"]))]
        for ids, digest_id, message in batches:
            error = _deliver(recipient, message)
            _mark(conn, ids, error, digest_id)
            stats["messages"] += 1
            stats["failed" if error else "sent"] += len(ids)
            if error:
                log.warning("Benachrichtigung an Empfaenger %s fehlgeschlagen: %s", recipient_id, error)
    return stats


def run(conn: psycopg.Connection) -> dict:
    """Ein Lauf: vormerken, aufraeumen, senden. conn muss autocommit sein (Lock gilt fuer die Sitzung)."""
    if not conn.execute("SELECT pg_try_advisory_lock(%s) AS ok", (ADVISORY_LOCK_ID,)).fetchone()["ok"]:
        raise AlreadyRunning()
    try:
        now = datetime.now(timezone.utc)
        with conn.transaction():
            queued = enqueue(conn, now)
            skipped = cleanup(conn)
        stats = send_due(conn, now)
    finally:
        conn.execute("SELECT pg_advisory_unlock(%s)", (ADVISORY_LOCK_ID,))
    result = {"queued": queued, "skipped": skipped, **stats}
    if stats["messages"] or queued:
        log.info("Benachrichtigungen: %s", result)
    return result
