"""Versand von Benachrichtigungen: E-Mail (SMTP), Telegram (Bot-API), Webhooks (Discord, Teams, Slack, Mattermost, allgemein).

Wird von der Testnachricht und spaeter von /notify genutzt. Fehler kommen als SendError mit einer Meldung, die man
anzeigen und speichern darf: niemals mit Webhook-URL oder Bot-Token (beide stehen in der Adresse des Aufrufs).
"""
from __future__ import annotations

import logging
import smtplib
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.message import EmailMessage

import httpx

from . import config, services

log = logging.getLogger("m4")

TIMEOUT = 15

# Farben je Risikostufe (Discord-Embeds, Teams), wie in der Oberflaeche
LEVEL_COLOR = {"critical": 0xB42318, "high": 0xC4500A, "medium": 0x8A6500, "low": 0x1F5FBF, "info": 0x5E6A7B}


class SendError(Exception):
    """Versand fehlgeschlagen. str(exc) ist frei von Geheimnissen."""


@dataclass
class Message:
    subject: str
    text: str
    level: str | None = None          # Risikostufe, steuert die Farbe
    link: str | None = None           # z. B. Link in die Weboberflaeche
    kind: str = "alert"               # alert, resolved, test
    facts: dict = field(default_factory=dict)


def send(recipient: dict, message: Message) -> None:
    """recipient: Zeile aus m4.recipients mit echter Adresse (nicht die maskierte API-Ausgabe)."""
    channel = recipient["channel"]
    if channel == "email":
        _send_email(recipient["email"], message)
    elif channel == "telegram":
        _send_telegram(recipient["telegram_chat_id"], message)
    elif channel == "webhook":
        _send_webhook(recipient["webhook_url"], recipient["webhook_format"], message)
    else:
        raise SendError(f"Unbekannter Kanal: {channel}")


# ---------------------------------------------------------------- E-Mail

def _send_email(address: str, message: Message) -> None:
    if not config.SMTP_HOST or not config.SMTP_FROM:
        raise SendError("E-Mail ist nicht eingerichtet: SMTP_HOST und SMTP_FROM in der .env setzen")
    mail = EmailMessage()
    mail["Subject"] = message.subject
    mail["From"] = config.SMTP_FROM
    mail["To"] = address
    body = message.text + (f"\n\nDetails: {message.link}" if message.link else "")
    mail.set_content(body + "\n\n-- \nArgos AI, automatische Nachricht")
    try:
        with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=TIMEOUT) as smtp:
            if config.SMTP_STARTTLS:
                smtp.starttls(context=ssl.create_default_context())
            if config.SMTP_USER:
                smtp.login(config.SMTP_USER, config.SMTP_PASSWORD)
            smtp.send_message(mail)
    except smtplib.SMTPAuthenticationError:
        raise SendError("SMTP-Anmeldung fehlgeschlagen: SMTP_USER und SMTP_PASSWORD pruefen")
    except smtplib.SMTPRecipientsRefused:
        raise SendError("Der Mailserver lehnt die Empfaengeradresse ab")
    except (smtplib.SMTPException, OSError) as exc:
        log.warning("SMTP-Fehler: %s", exc)
        raise SendError(f"Mailserver {config.SMTP_HOST}:{config.SMTP_PORT} nicht erreichbar oder Fehler: {type(exc).__name__}")


# ---------------------------------------------------------------- Telegram

def _send_telegram(chat_id: str, message: Message) -> None:
    if not config.TELEGRAM_BOT_TOKEN:
        raise SendError("Telegram ist nicht eingerichtet: TELEGRAM_BOT_TOKEN in der .env setzen")
    text = f"{message.subject}\n\n{message.text}" + (f"\n\n{message.link}" if message.link else "")
    url = f"https://api.telegram.org/bot{config.TELEGRAM_BOT_TOKEN}/sendMessage"
    try:
        with httpx.Client(timeout=TIMEOUT, transport=services.TRANSPORT) as client:
            response = client.post(url, json={"chat_id": chat_id, "text": text[:4000], "disable_web_page_preview": True})
    except httpx.HTTPError as exc:
        raise SendError(f"Telegram nicht erreichbar ({type(exc).__name__})")
    if not response.is_success:
        try:
            description = response.json().get("description", "")
        except ValueError:
            description = ""
        hints = {401: "Bot-Token ungueltig", 400: "Chat-ID falsch oder Bot nicht im Chat", 403: "Bot wurde blockiert oder nicht hinzugefuegt"}
        raise SendError(f"Telegram meldet {response.status_code}: {hints.get(response.status_code, description[:200])}")


# ---------------------------------------------------------------- Webhooks

def _webhook_payload(fmt: str, message: Message) -> dict:
    link = f"\n{message.link}" if message.link else ""
    if fmt == "discord":
        return {"username": "Argos AI", "embeds": [{
            "title": message.subject[:256], "description": (message.text + link)[:4000],
            "color": LEVEL_COLOR.get(message.level or "", 0x1D4ED8),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }]}
    if fmt == "slack":
        return {"text": f"*{message.subject}*\n{message.text}{link}"}
    if fmt == "mattermost":
        return {"username": "Argos AI", "text": f"#### {message.subject}\n{message.text}{link}"}
    if fmt == "teams":
        # Adaptive Card fuer Teams-Workflows ("Post to a channel when a webhook request is received")
        body = [{"type": "TextBlock", "text": message.subject, "weight": "Bolder", "size": "Medium", "wrap": True},
                {"type": "TextBlock", "text": message.text, "wrap": True}]
        actions = [{"type": "Action.OpenUrl", "title": "In Argos oeffnen", "url": message.link}] if message.link else []
        return {"type": "message", "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                        "version": "1.4", "body": body, "actions": actions}}]}
    # Allgemein: strukturiertes JSON fuer eigene Auswertungen
    return {"source": "argos-ai", "kind": message.kind, "title": message.subject, "text": message.text,
            "risk_level": message.level, "link": message.link, "facts": message.facts,
            "sent_at": datetime.now(timezone.utc).isoformat()}


def _send_webhook(url: str, fmt: str, message: Message) -> None:
    try:
        with httpx.Client(timeout=TIMEOUT, transport=services.TRANSPORT, follow_redirects=False) as client:
            response = client.post(url, json=_webhook_payload(fmt, message))
    except httpx.HTTPError as exc:
        # Die URL ist geheim: nur der Rechnername in der Meldung
        host = httpx.URL(url).host
        raise SendError(f"Webhook bei {host} nicht erreichbar ({type(exc).__name__})")
    if response.is_success:
        return
    hints = {401: "nicht berechtigt", 403: "nicht berechtigt", 404: "Webhook existiert nicht (geloescht oder URL falsch)",
             400: "Format abgelehnt (passt die Art des Empfaengers?)", 429: "zu viele Nachrichten, spaeter erneut"}
    raise SendError(f"Webhook bei {httpx.URL(url).host} antwortet {response.status_code}: "
                    f"{hints.get(response.status_code, 'Fehler')}")
