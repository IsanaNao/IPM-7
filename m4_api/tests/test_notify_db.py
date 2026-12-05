"""Versand (/notify), Lagebericht und CPE-Suche gegen eine echte Datenbank (synthetische Daten, example.invalid).

Webhooks gehen an einen httpx.MockTransport, es wird nichts nach aussen geschickt.
Ohne M4_TEST_DATABASE_URL wird dieser Test uebersprungen.
"""
from __future__ import annotations

import json
import os
import random

import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.rows import dict_row

DB_URL = os.getenv("M4_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="M4_TEST_DATABASE_URL nicht gesetzt")

N = random.randint(10000, 99999)
CVE = f"CVE-2099-{N}5"
PASSWORD = "notify-test-password"
HOOK_HOST = f"hook-{N}.example.invalid"
KEY = {"X-API-Key": "dev-internal-key"}


@pytest.fixture(scope="module")
def data():
    from app import security
    conn = psycopg.connect(DB_URL, row_factory=dict_row, autocommit=True)

    def q(sql, *params):
        cur = conn.execute(sql, params)
        return cur.fetchone() if cur.description else None

    ids: dict = {"conn": conn, "q": q}
    q("INSERT INTO m4.users (username, password_hash, role) VALUES (%s, %s, 'admin')",
      f"m4notify-admin-{N}", security.hash_password(PASSWORD))
    ids["source"] = q("""INSERT INTO public.sources (name, url, connector, source_type)
                         VALUES (%s, 'https://example.invalid', 'rss', 'authority') RETURNING id""", f"m4-notify-{N}")["id"]
    ids["raw"] = q("""INSERT INTO public.raw_items (source_id, external_id, url, title, body, title_de, body_de,
                                                   translation_status, cve_ids, content_hash, published_at)
                      VALUES (%s, %s, 'https://example.invalid/n', %s, '', %s, '', 'not_needed', %s,
                              md5(%s) || md5('x'), now()) RETURNING id""",
                   ids["source"], f"notify-{N}", f"Notify-Test {N}", f"Notify-Test {N}", [CVE], str(N))["id"]
    q("INSERT INTO public.cve_facts (cve_id, cvss_score, cvss_version) VALUES (%s, 9.0, '3.1')", CVE)
    q("""INSERT INTO public.cve_affected (cve_id, data_source, cpe, vendor, product)
         VALUES (%s, 'nvd', %s, %s, %s)""",
      CVE, f"cpe:2.3:o:notifyvendor{N}:notifyos{N}:*:*:*:*:*:*:*:*", f"notifyvendor{N}", f"notifyos{N}")
    ids["asset"] = q("""INSERT INTO m3.assets (asset_key, name, asset_type, criticality, internet_exposed)
                        VALUES (%s, 'Notify-Firewall', 'firewall', 5, true) RETURNING id""", f"m4-notify-fw-{N}")["id"]
    ids["comp"] = q("""INSERT INTO m3.sbom_components (asset_id, origin, component_type, name, vendor, version,
                                                       vendor_norm, product_norm)
                       VALUES (%s, 'manual', 'firmware', 'NotifyOS', 'NotifyVendor', '1.0', 'notifyvendor', 'notifyos')
                       RETURNING id""", ids["asset"])["id"]
    ids["match"] = q("""INSERT INTO m3.matches (raw_item_id, component_id, cve_id, match_key, match_method, confidence,
                                               version_status, is_direct, dependency_path)
                        VALUES (%s, %s, %s, %s, 'cpe_version', 0.95, 'affected', true, ARRAY[%s::bigint]) RETURNING id""",
                     ids["raw"], ids["comp"], CVE, CVE, ids["comp"])["id"]
    add_assessment(q, ids["match"], "high", 70)
    group = q("SELECT id FROM m4.recipient_groups WHERE audience = 'management'")["id"]
    ids["recipient"] = q("""INSERT INTO m4.recipients (group_id, name, channel, webhook_url, webhook_format, min_risk_level)
                            VALUES (%s, %s, 'webhook', %s, 'generic', 'high') RETURNING id""",
                         group, f"notify-{N}", f"https://{HOOK_HOST}/secret-token")["id"]
    yield ids

    # Auch Eintraege anderer Empfaenger, die andere Tests in der Datenbank gelassen haben
    q("DELETE FROM m4.notification_log WHERE recipient_id = %s OR match_id = %s", ids["recipient"], ids["match"])
    q("DELETE FROM m4.recipients WHERE id = %s", ids["recipient"])
    q("DELETE FROM m3.recommendations WHERE risk_assessment_id IN (SELECT id FROM m3.risk_assessments WHERE match_id = %s)",
      ids["match"])
    q("DELETE FROM m3.risk_assessments WHERE match_id = %s", ids["match"])
    q("DELETE FROM m3.matches WHERE id = %s", ids["match"])
    q("DELETE FROM m3.sbom_components WHERE id = %s", ids["comp"])
    q("DELETE FROM m3.assets WHERE id = %s", ids["asset"])
    q("DELETE FROM public.raw_items WHERE id = %s", ids["raw"])
    q("DELETE FROM public.cve_facts WHERE cve_id = %s", CVE)       # cve_affected per CASCADE
    q("DELETE FROM public.sources WHERE id = %s", ids["source"])
    conn.close()


def add_assessment(q, match_id: int, level: str, score: int) -> int:
    q("UPDATE m3.risk_assessments SET is_current = false WHERE match_id = %s AND is_current", match_id)
    ra = q("""INSERT INTO m3.risk_assessments (match_id, scoring_branch, score, risk_level, action_code, deadline_at,
                  policy_version, asset_criticality, internet_exposed, match_confidence, category,
                  factor_breakdown, risk_fingerprint)
              VALUES (%s, 'cve', %s, %s, 'patch_urgently', now() + interval '7 days', 'test', 5, true, 0.95,
                      'VULNERABILITY', '{}', %s) RETURNING id""", match_id, score, level, f"fp-{level}")["id"]
    q("""INSERT INTO m3.recommendations (risk_assessment_id, audience, fact_package, text, llm_model, prompt_version,
                                         validation_status)
         VALUES (%s, 'management', '{}', 'Wartungsfenster freigeben.', 'template', 'v1', 'fallback_template')""", ra)
    return ra


@pytest.fixture(scope="module")
def hook():
    """Faengt Webhooks an HOOK_HOST ab. status = Antwortcode fuer die naechsten Aufrufe."""
    from app import services
    state = {"calls": [], "status": 200}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == HOOK_HOST:
            state["calls"].append(json.loads(request.content))
            return httpx.Response(state["status"])
        return httpx.Response(200)       # andere Empfaenger in der Testdatenbank

    old = services.TRANSPORT
    services.TRANSPORT = httpx.MockTransport(handler)
    yield state
    services.TRANSPORT = old


@pytest.fixture(scope="module")
def client(data, hook):
    from app.main import app
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="module")
def token(client):
    r = client.post("/api/auth/login", json={"username": f"m4notify-admin-{N}", "password": PASSWORD})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def ours(hook) -> list[dict]:
    return [c for c in hook["calls"] if c.get("facts", {}).get("cve_id") == CVE]


def log_rows(data) -> list[dict]:
    return data["conn"].execute(
        "SELECT kind, status, risk_level, attempts, next_attempt_at, error_message FROM m4.notification_log "
        "WHERE recipient_id = %s ORDER BY id", (data["recipient"],)).fetchall()


def test_notify_requires_internal_key(client):
    assert client.post("/notify").status_code == 401


def test_first_alert_is_sent_once(client, data, hook):
    r = client.post("/notify", headers=KEY)
    assert r.status_code == 200, r.text
    calls = ours(hook)
    assert len(calls) == 1 and calls[0]["kind"] == "alert" and calls[0]["risk_level"] == "high"
    assert "Wartungsfenster freigeben." in calls[0]["text"]          # Text der Zielgruppe management
    assert [row["status"] for row in log_rows(data)] == ["sent"]
    client.post("/notify", headers=KEY)
    assert len(ours(hook)) == 1                                       # genau einmal


def test_same_level_reassessment_is_not_sent_again(client, data, hook):
    add_assessment(data["q"], data["match"], "high", 72)
    client.post("/notify", headers=KEY)
    assert len(ours(hook)) == 1


def test_escalation_is_sent(client, data, hook):
    add_assessment(data["q"], data["match"], "critical", 90)
    client.post("/notify", headers=KEY)
    calls = ours(hook)
    assert len(calls) == 2 and calls[1]["risk_level"] == "critical"
    assert "Risiko gestiegen: vorher Hoch" in calls[1]["text"]


def test_failed_send_is_retried_later(client, data, hook):
    # Protokoll leeren: der Treffer gilt dann als noch nie gemeldet
    data["q"]("DELETE FROM m4.notification_log WHERE recipient_id = %s", data["recipient"])
    hook["status"] = 500
    client.post("/notify", headers=KEY)
    hook["status"] = 200
    [row] = log_rows(data)
    assert row["status"] == "failed" and row["attempts"] == 1 and row["next_attempt_at"] is not None
    assert HOOK_HOST in row["error_message"] and "secret-token" not in row["error_message"]
    client.post("/notify", headers=KEY)
    assert log_rows(data)[0]["status"] == "failed"                  # Wiederholung noch nicht faellig
    data["q"]("UPDATE m4.notification_log SET next_attempt_at = now() WHERE recipient_id = %s", data["recipient"])
    client.post("/notify", headers=KEY)
    [row] = log_rows(data)
    assert row["status"] == "sent" and row["attempts"] == 2 and row["error_message"] is None


def test_resolved_notice(client, data, hook):
    data["q"]("UPDATE m4.recipients SET notify_resolved = true WHERE id = %s", data["recipient"])
    data["q"]("""UPDATE m3.matches SET status = 'resolved', resolved_at = now(), resolved_reason = 'version_not_affected'
                  WHERE id = %s""", data["match"])
    before = len(ours(hook))
    client.post("/notify", headers=KEY)
    calls = ours(hook)
    assert len(calls) == before + 1 and calls[-1]["kind"] == "resolved"
    client.post("/notify", headers=KEY)
    assert len(ours(hook)) == before + 1


def test_notification_log_endpoint_hides_webhook_url(client, token, data):
    r = client.get("/api/notification-log", params={"recipient_id": data["recipient"]}, headers=token)
    assert r.status_code == 200 and r.json()["total"] == 2          # Alarm (nach Wiederholung) und Entwarnung
    assert "secret-token" not in r.text


def test_management_report(client, token):
    r = client.get("/api/management-report", params={"days": 30}, headers=token)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["memo_markdown"].startswith("# Lagebericht IT-Sicherheit")
    assert body["assessment"] in ("angespannt", "erhoeht", "stabil", "ruhig")
    assert body["reports"]["new"] >= 1


def test_reports_created_filter(client, token, data):
    from datetime import date, timedelta
    today = date.today()
    r = client.get("/api/reports", params={"q": f"Notify-Test {N}", "created_from": str(today - timedelta(days=1)),
                                           "created_to": str(today + timedelta(days=1)), "sort": "fetched"}, headers=token)
    assert r.status_code == 200 and [i["id"] for i in r.json()["items"]] == [data["raw"]]
    r = client.get("/api/reports", params={"q": f"Notify-Test {N}", "created_to": str(today - timedelta(days=2))},
                   headers=token)
    assert r.json()["items"] == []


def test_cpe_suggest(client, token):
    from app.routers import inventory
    inventory.refresh_cpe_products()
    r = client.get("/api/cpe/suggest", params={"q": f"notifyos{N}"}, headers=token)
    assert r.status_code == 200 and r.json()["ready"] is True
    assert r.json()["items"][0]["cpe23"] == f"cpe:2.3:o:notifyvendor{N}:notifyos{N}:*:*:*:*:*:*:*:*"
    r = client.get("/api/cpe/suggest", params={"q": f"notifyvendor{N} notifyos"}, headers=token)
    assert r.json()["items"][0]["product"] == f"notifyos{N}"


# ---------------------------------------------------------------- Zustaendigkeit und geloeschte Empfaenger

def reopen(data, level: str, score: int) -> None:
    """Treffer wieder oeffnen, neu bewerten und das Protokoll leeren: gilt als noch nie gemeldet."""
    data["q"]("""UPDATE m3.matches SET status = 'open', resolved_at = NULL, resolved_reason = NULL WHERE id = %s""",
              data["match"])
    add_assessment(data["q"], data["match"], level, score)
    data["q"]("DELETE FROM m4.notification_log WHERE match_id = %s", data["match"])


def test_scope_limits_who_is_notified(client, data, hook):
    reopen(data, "critical", 91)
    data["q"]("UPDATE m4.recipients SET notify_resolved = false, scope_asset_types = '{vpn_gateway}' WHERE id = %s",
              data["recipient"])
    before = len(ours(hook))
    client.post("/notify", headers=KEY)
    assert len(ours(hook)) == before and log_rows(data) == []        # Firewall gehoert nicht zu "VPN-Gateways"
    data["q"]("UPDATE m4.recipients SET scope_asset_types = '{firewall}' WHERE id = %s", data["recipient"])
    client.post("/notify", headers=KEY)
    assert len(ours(hook)) == before + 1 and [r["status"] for r in log_rows(data)] == ["sent"]
    # Einzelnes System (asset_key) statt Systemart
    data["q"]("DELETE FROM m4.notification_log WHERE match_id = %s", data["match"])
    data["q"]("UPDATE m4.recipients SET scope_asset_types = NULL, scope_asset_keys = %s WHERE id = %s",
              [f"m4-notify-fw-{N}"], data["recipient"])
    client.post("/notify", headers=KEY)
    assert len(ours(hook)) == before + 2


def test_queued_entry_skipped_when_no_longer_responsible(client, data, hook):
    reopen(data, "critical", 92)
    data["q"]("UPDATE m4.recipients SET timing = 'weekly', scope_asset_keys = NULL WHERE id = %s", data["recipient"])
    client.post("/notify", headers=KEY)
    assert [r["status"] for r in log_rows(data)] == ["queued"]        # Sammelnachricht wartet auf ihren Termin
    data["q"]("UPDATE m4.recipients SET scope_owner_teams = '{Anderes Team}' WHERE id = %s", data["recipient"])
    client.post("/notify", headers=KEY)
    [row] = log_rows(data)
    assert row["status"] == "skipped" and row["error_message"] == "Empfaenger nicht mehr zustaendig"
    data["q"]("UPDATE m4.recipients SET timing = 'immediate', scope_owner_teams = NULL WHERE id = %s", data["recipient"])


def test_queued_entry_of_deleted_recipient_is_skipped(client, token, data):
    group = data["q"]("SELECT id FROM m4.recipient_groups WHERE audience = 'it_security'")["id"]
    other = data["q"]("""INSERT INTO m4.recipients (group_id, name, channel, webhook_url, timing, min_risk_level)
                         VALUES (%s, %s, 'webhook', %s, 'weekly', 'low') RETURNING id""",
                      group, f"notify-weg-{N}", f"https://{HOOK_HOST}/other")["id"]
    client.post("/notify", headers=KEY)
    queued = data["q"]("SELECT id FROM m4.notification_log WHERE recipient_id = %s AND status = 'queued'", other)
    assert queued is not None
    assert client.delete(f"/api/recipients/{other}", headers=token).status_code == 204
    assert client.post("/notify", headers=KEY).status_code == 200    # kein Absturz durch recipient_id NULL
    row = data["q"]("SELECT status, error_message, recipient_id FROM m4.notification_log WHERE id = %s", queued["id"])
    assert row == {"status": "skipped", "error_message": "Empfaenger geloescht", "recipient_id": None}
    log = client.get("/api/notification-log", params={"status": "skipped"}, headers=token).json()["items"]
    assert any(i["recipient_name"] == "geloeschter Empfaenger" for i in log)   # bleibt im Protokoll sichtbar
