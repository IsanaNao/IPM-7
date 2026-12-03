"""Benachrichtigungen einstellen (nur Admin): Empfaenger mit eigener Regel.

Ein Empfaenger = ein Kanal (E-Mail, Telegram oder Webhook fuer Discord, Teams, Slack, ...). Er bekommt Meldungen
ab min_risk_level, sofort oder gesammelt (timing), auf Wunsch auch Entwarnungen. Die Zielgruppe (audience) bestimmt
nur, welchen Empfehlungstext von M3 er bekommt; dafuer gibt es drei feste Gruppen in m4.recipient_groups.

Webhook-URLs enthalten meist einen geheimen Schluessel: sie werden nur maskiert ausgegeben und nie ins Audit-Log
geschrieben. Empfaenger werden nicht geloescht (notification_log verweist darauf), nur deaktiviert.
"""
from __future__ import annotations

import re
from typing import Literal
from urllib.parse import urlsplit

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, model_validator

from .. import audit, senders
from ..db import get_conn
from ..deps import require_role

router = APIRouter(prefix="/api", tags=["notifications"])

Audience = Literal["it_security", "management", "executive"]
Channel = Literal["email", "telegram", "webhook"]
Timing = Literal["immediate", "daily", "weekly"]
RiskLevel = Literal["critical", "high", "medium", "low", "info"]
WebhookFormat = Literal["teams", "discord", "slack", "mattermost", "generic"]

ADDRESS_COLUMN = {"email": "email", "telegram": "telegram_chat_id", "webhook": "webhook_url"}
ADDRESS_RULES = {
    "email": (re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$"), "keine gueltige E-Mail-Adresse"),
    "telegram": (re.compile(r"^-?\d{1,20}$|^@[A-Za-z0-9_]{5,32}$"), "Telegram-Chat-ID: Zahl (z. B. -1001234567890) oder @kanalname"),
    "webhook": (re.compile(r"^https://[^\s/]+/\S*$"), "Webhook-URL muss mit https:// beginnen"),
}

COLUMNS = """r.id, r.name, g.audience, r.channel, r.email, r.telegram_chat_id, r.webhook_url, r.webhook_format,
             r.min_risk_level, r.timing, r.notify_resolved, r.is_active, r.created_at, r.updated_at"""
SELECT = f"SELECT {COLUMNS} FROM m4.recipients r JOIN m4.recipient_groups g ON g.id = r.group_id"


def mask_webhook(url: str | None) -> str | None:
    """https://discord.com/api/webhooks/123/geheim -> https://discord.com/…"""
    if not url:
        return None
    return f"https://{urlsplit(url).hostname or ''}/…"


def _out(row: dict) -> dict:
    out = {k: v for k, v in row.items() if k not in ADDRESS_COLUMN.values()}
    address = row[ADDRESS_COLUMN[row["channel"]]]
    out["address"] = mask_webhook(address) if row["channel"] == "webhook" else address
    return out


def _check_address(channel: str, address: str) -> None:
    pattern, message = ADDRESS_RULES[channel]
    if not pattern.match(address):
        raise HTTPException(status_code=422, detail=message)


def _group_id(conn: psycopg.Connection, audience: str) -> int:
    row = conn.execute("SELECT id FROM m4.recipient_groups WHERE audience = %s ORDER BY id LIMIT 1", (audience,)).fetchone()
    if row is None:
        raise HTTPException(status_code=422, detail="Zielgruppe existiert nicht")
    return row["id"]


def _audit_values(values: dict) -> dict:
    """Webhook-URLs nie ins Audit-Log."""
    out = dict(values)
    if values.get("channel") == "webhook" and "address" in out:
        out["address"] = mask_webhook(out["address"])
    return out


class RecipientIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    audience: Audience = "it_security"
    channel: Channel
    address: str = Field(min_length=1, max_length=2000)
    webhook_format: WebhookFormat = "generic"
    min_risk_level: RiskLevel = "high"
    timing: Timing = "immediate"
    notify_resolved: bool = False


class RecipientUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    audience: Audience | None = None
    channel: Channel | None = None
    address: str | None = Field(default=None, min_length=1, max_length=2000)
    webhook_format: WebhookFormat | None = None
    min_risk_level: RiskLevel | None = None
    timing: Timing | None = None
    notify_resolved: bool | None = None
    is_active: bool | None = None

    @model_validator(mode="after")
    def _channel_needs_address(self):
        # Die gespeicherte Adresse gehoert zum alten Kanal (und eine Webhook-URL kommt nie zurueck)
        if self.channel is not None and self.address is None:
            raise ValueError("Beim Wechsel des Kanals bitte auch die neue Adresse angeben")
        return self


@router.get("/recipients")
def list_recipients(_: dict = Depends(require_role("admin")), conn: psycopg.Connection = Depends(get_conn)) -> list[dict]:
    rows = conn.execute(
        SELECT + """ ORDER BY r.is_active DESC, array_position(ARRAY['critical','high','medium','low','info'], r.min_risk_level) DESC,
                              r.name""").fetchall()
    return [_out(r) for r in rows]


@router.post("/recipients", status_code=201)
def create_recipient(body: RecipientIn, request: Request, admin: dict = Depends(require_role("admin")),
                     conn: psycopg.Connection = Depends(get_conn)) -> dict:
    _check_address(body.channel, body.address)
    with conn.transaction():
        values = {
            "group_id": _group_id(conn, body.audience), "name": body.name, "channel": body.channel,
            ADDRESS_COLUMN[body.channel]: body.address,
            "webhook_format": body.webhook_format if body.channel == "webhook" else "generic",
            "min_risk_level": body.min_risk_level, "timing": body.timing, "notify_resolved": body.notify_resolved,
        }
        rid = conn.execute(
            f"INSERT INTO m4.recipients ({', '.join(values)}) VALUES ({', '.join(['%s'] * len(values))}) RETURNING id",
            list(values.values())).fetchone()["id"]
        audit.write(conn, request, admin, "create", "recipient", rid, _audit_values(body.model_dump()))
        row = conn.execute(SELECT + " WHERE r.id = %s", (rid,)).fetchone()
    return _out(row)


@router.patch("/recipients/{recipient_id}")
def update_recipient(recipient_id: int, body: RecipientUpdate, request: Request,
                     admin: dict = Depends(require_role("admin")), conn: psycopg.Connection = Depends(get_conn)) -> dict:
    changes = body.model_dump(exclude_none=True)
    with conn.transaction():
        old = conn.execute(SELECT + " WHERE r.id = %s FOR UPDATE OF r", (recipient_id,)).fetchone()
        if old is None:
            raise HTTPException(status_code=404, detail="Empfaenger nicht gefunden")
        channel = changes.get("channel", old["channel"])
        updates: dict = {}
        for key in ("name", "min_risk_level", "timing", "notify_resolved", "is_active"):
            if key in changes and changes[key] != old[key]:
                updates[key] = changes[key]
        if "audience" in changes and changes["audience"] != old["audience"]:
            updates["group_id"] = _group_id(conn, changes["audience"])
        if "address" in changes:
            _check_address(channel, changes["address"])
            if channel != old["channel"] or changes["address"] != old[ADDRESS_COLUMN[channel]]:
                # Genau eine Adressspalte ist belegt: die zum (neuen) Kanal
                updates.update({col: None for col in ADDRESS_COLUMN.values()})
                updates[ADDRESS_COLUMN[channel]] = changes["address"]
                updates["channel"] = channel
        if channel == "webhook" and "webhook_format" in changes and changes["webhook_format"] != old["webhook_format"]:
            updates["webhook_format"] = changes["webhook_format"]
        if not updates:
            return _out(old)
        conn.execute(f"UPDATE m4.recipients SET {', '.join(f'{c} = %s' for c in updates)} WHERE id = %s",
                     [*updates.values(), recipient_id])

        details = audit.diff(old, {k: v for k, v in changes.items() if k not in ("address",)})
        if any(col in updates for col in ADDRESS_COLUMN.values()):
            # Adresse: Webhook-URL nie im Klartext, E-Mail und Telegram-ID duerfen rein
            new_address = changes["address"]
            details["address"] = {"old": _out(old)["address"],
                                  "new": mask_webhook(new_address) if channel == "webhook" else new_address}
        audit.write(conn, request, admin, "update", "recipient", recipient_id, details)
        row = conn.execute(SELECT + " WHERE r.id = %s", (recipient_id,)).fetchone()
    return _out(row)


TIMING_TEXT = {"immediate": "sofort", "daily": "taeglich gesammelt", "weekly": "woechentlich gesammelt"}
LEVEL_TEXT = {"critical": "nur Kritisch", "high": "ab Hoch", "medium": "ab Mittel", "low": "ab Niedrig", "info": "alle Stufen"}


@router.post("/recipients/{recipient_id}/test")
def send_test(recipient_id: int, request: Request, admin: dict = Depends(require_role("admin")),
              conn: psycopg.Connection = Depends(get_conn)) -> dict:
    """Schickt eine Testnachricht an den Empfaenger. Enthaelt keine Inventar- oder Meldungsdaten."""
    row = conn.execute(SELECT + " WHERE r.id = %s", (recipient_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Empfaenger nicht gefunden")
    message = senders.Message(
        subject="Argos AI: Testnachricht",
        text=(f"Diese Testnachricht bestaetigt, dass Benachrichtigungen an \"{row['name']}\" ankommen.\n"
              f"Eingestellt: {LEVEL_TEXT[row['min_risk_level']]}, {TIMING_TEXT[row['timing']]}"
              f"{', mit Entwarnung' if row['notify_resolved'] else ''}.\n"
              f"Ausgeloest von {admin['username']}."),
        level=row["min_risk_level"], kind="test",
    )
    try:
        senders.send(row, message)
        error = None
    except senders.SendError as exc:
        error = str(exc)
    with conn.transaction():
        audit.write(conn, request, admin, "test_notification", "recipient", recipient_id,
                    {"ok": error is None, **({"error": error} if error else {})})
    if error:
        raise HTTPException(status_code=502, detail=error)
    return {"ok": True, "detail": f"Testnachricht an {row['name']} verschickt"}
