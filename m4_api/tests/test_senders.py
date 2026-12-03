"""Versand ohne Netz: Formate je Kanal, Fehlermeldungen ohne Geheimnisse."""
import json
import smtplib

import httpx
import pytest

from app import config, senders, services

MSG = senders.Message(subject="Argos AI: Testnachricht", text="Hallo", level="critical", link="https://argos.example.invalid/x")
SECRET_URL = "https://discord.com/api/webhooks/123/streng-geheim"


@pytest.fixture
def capture(monkeypatch):
    seen = {}

    def install(status=200, body=None):
        def handler(request: httpx.Request) -> httpx.Response:
            seen["url"] = str(request.url)
            seen["json"] = json.loads(request.content)
            return httpx.Response(status, json=body or {})
        monkeypatch.setattr(services, "TRANSPORT", httpx.MockTransport(handler))
        return seen
    return install


def webhook(fmt):
    return {"channel": "webhook", "webhook_url": SECRET_URL, "webhook_format": fmt}


@pytest.mark.parametrize("fmt, check", [
    ("discord", lambda p: p["embeds"][0]["title"] == MSG.subject and p["embeds"][0]["color"] == 0xB42318),
    ("slack", lambda p: p["text"].startswith("*Argos AI: Testnachricht*")),
    ("mattermost", lambda p: "#### Argos AI" in p["text"]),
    ("teams", lambda p: p["attachments"][0]["contentType"] == "application/vnd.microsoft.card.adaptive"),
    ("generic", lambda p: p["source"] == "argos-ai" and p["risk_level"] == "critical"),
])
def test_webhook_formats(capture, fmt, check):
    seen = capture(204 if fmt == "discord" else 200)
    senders.send(webhook(fmt), MSG)
    assert seen["url"] == SECRET_URL and check(seen["json"])


def test_webhook_error_hides_url(capture):
    capture(404)
    with pytest.raises(senders.SendError) as exc:
        senders.send(webhook("discord"), MSG)
    assert "discord.com" in str(exc.value) and "geheim" not in str(exc.value) and "404" in str(exc.value)


def test_webhook_unreachable_hides_url(monkeypatch):
    def fail(request):
        raise httpx.ConnectError("nope")
    monkeypatch.setattr(services, "TRANSPORT", httpx.MockTransport(fail))
    with pytest.raises(senders.SendError) as exc:
        senders.send(webhook("slack"), MSG)
    assert "geheim" not in str(exc.value)


def test_telegram(capture, monkeypatch):
    monkeypatch.setattr(config, "TELEGRAM_BOT_TOKEN", "123:geheimes-token")
    seen = capture()
    senders.send({"channel": "telegram", "telegram_chat_id": "-100123"}, MSG)
    assert seen["json"]["chat_id"] == "-100123" and seen["json"]["text"].startswith("Argos AI: Testnachricht")
    capture(400, {"ok": False, "description": "Bad Request: chat not found"})
    with pytest.raises(senders.SendError) as exc:
        senders.send({"channel": "telegram", "telegram_chat_id": "-1"}, MSG)
    assert "geheimes-token" not in str(exc.value) and "Chat-ID" in str(exc.value)


def test_telegram_not_configured(monkeypatch):
    monkeypatch.setattr(config, "TELEGRAM_BOT_TOKEN", "")
    with pytest.raises(senders.SendError, match="TELEGRAM_BOT_TOKEN"):
        senders.send({"channel": "telegram", "telegram_chat_id": "-1"}, MSG)


def test_email(monkeypatch):
    sent = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            sent["server"] = (host, port)
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def starttls(self, context): sent["tls"] = True
        def login(self, user, password): sent["login"] = user
        def send_message(self, mail): sent["mail"] = mail

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    for key, value in {"SMTP_HOST": "mail.example.invalid", "SMTP_PORT": 587, "SMTP_FROM": "argos@example.invalid",
                       "SMTP_USER": "argos", "SMTP_PASSWORD": "pw", "SMTP_STARTTLS": True}.items():
        monkeypatch.setattr(config, key, value)
    senders.send({"channel": "email", "email": "soc@example.invalid"}, MSG)
    assert sent["server"] == ("mail.example.invalid", 587) and sent["tls"] and sent["login"] == "argos"
    assert sent["mail"]["To"] == "soc@example.invalid" and sent["mail"]["Subject"] == MSG.subject
    assert MSG.link in sent["mail"].get_content()


def test_email_not_configured(monkeypatch):
    monkeypatch.setattr(config, "SMTP_HOST", "")
    with pytest.raises(senders.SendError, match="SMTP_HOST"):
        senders.send({"channel": "email", "email": "soc@example.invalid"}, MSG)
