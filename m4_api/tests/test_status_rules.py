"""Automatische Regeln fuer den Bearbeitungsstatus gegen eine echte Datenbank (synthetische Daten, example.invalid).

Ohne M4_TEST_DATABASE_URL wird dieser Test uebersprungen.
"""
from __future__ import annotations

import os
import random

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.rows import dict_row

DB_URL = os.getenv("M4_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="M4_TEST_DATABASE_URL nicht gesetzt")

N = random.randint(10000, 99999)
PASSWORD = "rules-test-password"


@pytest.fixture(scope="module")
def data():
    from app import security
    conn = psycopg.connect(DB_URL, row_factory=dict_row, autocommit=True)
    conn.execute("DELETE FROM m4.status_rules")
    for role in ("admin", "viewer"):
        conn.execute("INSERT INTO m4.users (username, password_hash, role) VALUES (%s, %s, %s)",
                     (f"m4rules-{role}-{N}", security.hash_password(PASSWORD), role))
    src = conn.execute("""INSERT INTO public.sources (name, url, connector, source_type)
                          VALUES (%s, 'https://example.invalid', 'rss', 'press') RETURNING id""", (f"m4-rules-{N}",)).fetchone()["id"]
    ids = {}
    # (Schluessel, Alter in Tagen, Trust-Score, Label, Kategorie)
    for key, age, trust, label, category in [
        ("old_weak", 40, 0.30, "UNCONFIRMED", "ATTACK"),
        ("old_strong", 40, 0.90, "CONFIRMED", "VULNERABILITY"),
        ("new_weak", 2, 0.30, "UNCONFIRMED", "ATTACK"),
        ("old_contra", 40, 0.20, "CONTRADICTORY", "ATTACK"),
        ("old_manual", 40, 0.30, "UNCONFIRMED", "ATTACK"),
        ("old_unscored", 40, None, None, None),
    ]:
        rid = conn.execute(
            """INSERT INTO public.raw_items (source_id, external_id, url, title, body, title_de, body_de, translation_status,
                                             content_hash, published_at)
               VALUES (%s, %s, %s, %s, '', %s, '', 'not_needed', md5(%s) || md5(%s), now() - make_interval(days => %s))
               RETURNING id""",
            (src, key, f"https://example.invalid/{key}", f"Regeltest {key} {N}", f"Regeltest {key} {N}", key, str(N), age),
        ).fetchone()["id"]
        ids[key] = rid
        if trust is not None:
            conn.execute("INSERT INTO m2.summaries (raw_item_id, summary_text, category, model_name) VALUES (%s, 'x', %s, 't')",
                         (rid, category))
            conn.execute("""INSERT INTO m2.trust_scores (raw_item_id, trust_score, trust_label, source_type_score,
                                corroboration_score, primary_source_score, recency_score, contradiction_score,
                                score_breakdown, reasoning, scoring_version)
                            VALUES (%s, %s, %s, 0.5, 0.5, 0, 0.5, 1, '{}', 'x', 't')""", (rid, trust, label))
    # Von Hand bearbeitet: darf eine Regel mit from_status=new nicht anfassen
    conn.execute("INSERT INTO m4.item_status (raw_item_id, status, note) VALUES (%s, 'in_progress', 'Ticket 42')",
                 (ids["old_manual"],))
    yield ids
    raw = list(ids.values())
    conn.execute("DELETE FROM m4.status_rules")
    conn.execute("DELETE FROM m4.item_status WHERE raw_item_id = ANY(%s)", (raw,))
    conn.execute("DELETE FROM m2.trust_scores WHERE raw_item_id = ANY(%s)", (raw,))
    conn.execute("DELETE FROM m2.summaries WHERE raw_item_id = ANY(%s)", (raw,))
    conn.execute("DELETE FROM public.raw_items WHERE id = ANY(%s)", (raw,))
    conn.execute("DELETE FROM public.sources WHERE id = %s", (src,))
    conn.close()


@pytest.fixture(scope="module")
def db():
    conn = psycopg.connect(DB_URL, row_factory=dict_row, autocommit=True)
    yield conn
    conn.close()


@pytest.fixture(scope="module")
def client(data):
    from app.main import app
    with TestClient(app) as c:
        yield c


def headers(client, role):
    r = client.post("/api/auth/login", json={"username": f"m4rules-{role}-{N}", "password": PASSWORD})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="module")
def admin(client):
    return headers(client, "admin")


OLD_WEAK = {"name": "Alte unbestaetigte Meldungen", "target_status": "irrelevant", "min_age_days": 30, "max_trust": 0.5}


def status_of(db, raw_item_id):
    row = db.execute("SELECT status, note, updated_by FROM m4.item_status WHERE raw_item_id = %s", (raw_item_id,)).fetchone()
    return row or {"status": "new", "note": None, "updated_by": None}


def test_rules_admin_only(client):
    viewer = headers(client, "viewer")
    assert client.get("/api/status-rules", headers=viewer).status_code == 403
    assert client.post("/api/status-rules/run", headers=viewer).status_code == 403


def test_rule_needs_condition(client, admin):
    r = client.post("/api/status-rules", headers=admin, json={"name": "alles", "target_status": "done"})
    assert r.status_code == 422


def test_preview_matches_only_intended(client, admin, data):
    r = client.post("/api/status-rules/preview", headers=admin, json=OLD_WEAK).json()
    found = {s["id"] for s in r["sample"]} & set(data.values())
    # alt + schwach + Status neu: old_weak und old_contra; nicht neu, nicht stark, nicht von Hand bearbeitet, nicht unbewertet
    assert found == {data["old_weak"], data["old_contra"]}
    assert r["count"] >= 2


def test_create_and_apply(client, admin, data, db):
    rule = client.post("/api/status-rules", headers=admin, json=OLD_WEAK)
    assert rule.status_code == 201, rule.text
    r = client.post("/api/status-rules/run", headers=admin).json()
    assert r["applied"] >= 2
    weak = status_of(db, data["old_weak"])
    assert weak["status"] == "irrelevant" and weak["updated_by"] is None and "Alte unbestaetigte" in weak["note"]
    assert status_of(db, data["new_weak"])["status"] == "new"
    assert status_of(db, data["old_strong"])["status"] == "new"
    assert status_of(db, data["old_unscored"])["status"] == "new"
    manual = status_of(db, data["old_manual"])
    assert manual["status"] == "in_progress" and manual["note"] == "Ticket 42"      # Handarbeit bleibt
    entry = db.execute("SELECT * FROM m4.audit_log WHERE entity = 'status_rule' AND action = 'update' ORDER BY id DESC LIMIT 1").fetchone()
    assert data["old_weak"] in entry["details"]["raw_item_ids"]
    # Zweiter Lauf aendert nichts mehr
    assert client.post("/api/status-rules/run", headers=admin).json()["applied"] == 0
    listed = client.get("/api/status-rules", headers=admin).json()[0]
    assert listed["last_run_count"] == 0 and listed["last_run_at"] is not None


def test_open_rule_keeps_note(client, admin, data, db):
    """from_status=open erfasst auch 'in Bearbeitung'; die vorhandene Notiz bleibt erhalten."""
    rule = client.post("/api/status-rules", headers=admin, json={
        "name": "Widerspruechliche und Haengengebliebene", "target_status": "done", "from_status": "open",
        "min_age_days": 30, "trust_labels": ["UNCONFIRMED"], "categories": ["ATTACK"]}).json()
    client.post("/api/status-rules/run", headers=admin)
    manual = status_of(db, data["old_manual"])
    assert manual["status"] == "done" and manual["note"].startswith("Ticket 42") and "Haengengebliebene" in manual["note"]
    # Bedingung leeren geht, solange eine bleibt; alle leeren nicht
    r = client.patch(f"/api/status-rules/{rule['id']}", headers=admin, json={"categories": None})
    assert r.status_code == 200 and r.json()["categories"] is None
    r = client.patch(f"/api/status-rules/{rule['id']}", headers=admin,
                     json={"min_age_days": None, "trust_labels": None})
    assert r.status_code == 422
    assert client.delete(f"/api/status-rules/{rule['id']}", headers=admin).status_code == 204


def test_internal_run_for_n8n(client, data, db):
    db.execute("DELETE FROM m4.item_status WHERE raw_item_id = %s", (data["old_weak"],))
    assert client.post("/status-rules/run").status_code == 401
    r = client.post("/status-rules/run", headers={"X-API-Key": "dev-internal-key"})
    assert r.status_code == 200 and r.json()["applied"] >= 1
    assert status_of(db, data["old_weak"])["status"] == "irrelevant"
    entry = db.execute("SELECT username FROM m4.audit_log WHERE entity = 'status_rule' ORDER BY id DESC LIMIT 1").fetchone()
    assert entry["username"] == "Regel"
