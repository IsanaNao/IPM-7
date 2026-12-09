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
CVE_OLD = f"CVE-2099-{N}7"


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
    # (Schluessel, Alter ab Veroeffentlichung in Tagen, Trust-Score, Label, Kategorie)
    for key, age, trust, label, category in [
        ("old_weak", 40, 0.30, "UNCONFIRMED", "ATTACK"),
        ("old_strong", 40, 0.90, "CONFIRMED", "VULNERABILITY"),
        ("new_weak", 2, 0.30, "UNCONFIRMED", "ATTACK"),
        ("old_contra", 40, 0.20, "CONTRADICTORY", "ATTACK"),
        ("old_manual", 40, 0.30, "UNCONFIRMED", "ATTACK"),
        ("old_unscored", 40, None, None, None),
        # Ohne Veroeffentlichungsdatum, aber vor langer Zeit abgerufen: Alter darf nicht ab dem Abruf zaehlen
        ("no_date", None, 0.30, "UNCONFIRMED", "ATTACK"),
        # Neue Meldung ueber eine alte Luecke (CVE seit 2 Jahren oeffentlich, seit 1 Jahr in KEV)
        ("old_cve", 2, 0.30, "UNCONFIRMED", "ATTACK"),
    ]:
        rid = conn.execute(
            """INSERT INTO public.raw_items (source_id, external_id, url, title, body, title_de, body_de, translation_status,
                                             content_hash, published_at)
               VALUES (%s, %s, %s, %s, '', %s, '', 'not_needed', md5(%s) || md5(%s),
                       CASE WHEN %s::int IS NULL THEN NULL ELSE now() - make_interval(days => %s::int) END)
               RETURNING id""",
            (src, key, f"https://example.invalid/{key}", f"Regeltest {key} {N}", f"Regeltest {key} {N}", key, str(N), age, age),
        ).fetchone()["id"]
        if age is None:
            conn.execute("UPDATE public.raw_items SET fetched_at = now() - interval '400 days' WHERE id = %s", (rid,))
        ids[key] = rid
        if trust is not None:
            conn.execute("INSERT INTO m2.summaries (raw_item_id, summary_text, category, model_name) VALUES (%s, 'x', %s, 't')",
                         (rid, category))
            conn.execute("""INSERT INTO m2.trust_scores (raw_item_id, trust_score, trust_label, source_type_score,
                                corroboration_score, primary_source_score, recency_score, contradiction_score,
                                score_breakdown, reasoning, scoring_version)
                            VALUES (%s, %s, %s, 0.5, 0.5, 0, 0.5, 1, '{}', 'x', 't')""", (rid, trust, label))
    conn.execute("""INSERT INTO public.cve_facts (cve_id, published_at, kev_listed, kev_date_added)
                    VALUES (%s, now() - interval '2 years', true, current_date - 365)""", (CVE_OLD,))
    conn.execute("UPDATE public.raw_items SET cve_ids = %s WHERE id = %s", ([CVE_OLD], ids["old_cve"]))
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
    conn.execute("DELETE FROM public.cve_facts WHERE cve_id = %s", (CVE_OLD,))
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


OLD_WEAK = {"name": "Alte unbestaetigte Meldungen", "target_status": "irrelevant", "min_age_amount": 30,
            "min_age_unit": "days", "max_trust": 0.5, "schedule": "always"}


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
    # alt + schwach + Status neu: old_weak und old_contra; nicht neu, nicht stark, nicht von Hand bearbeitet,
    # nicht unbewertet und nicht ohne Veroeffentlichungsdatum (auch wenn vor 400 Tagen abgerufen).
    # old_cve ist erst 2 Tage alt (Standard: Veroeffentlichung der Meldung), obwohl die CVE schon 2 Jahre bekannt ist.
    assert found == {data["old_weak"], data["old_contra"]}
    assert r["count"] >= 2


@pytest.mark.parametrize("amount, unit, expected", [
    (5, "weeks", True), (1, "months", True), (2, "months", False), (1, "years", False), (39, "days", True), (41, "days", False),
])
def test_age_units(client, admin, data, amount, unit, expected):
    rule = {**OLD_WEAK, "min_age_amount": amount, "min_age_unit": unit}
    ids = {s["id"] for s in client.post("/api/status-rules/preview", headers=admin, json=rule).json()["sample"]}
    assert (data["old_weak"] in ids) is expected
    assert data["no_date"] not in ids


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
        "min_age_amount": 30, "trust_labels": ["UNCONFIRMED"], "categories": ["ATTACK"]}).json()
    client.post("/api/status-rules/run", headers=admin)
    manual = status_of(db, data["old_manual"])
    assert manual["status"] == "done" and manual["note"].startswith("Ticket 42") and "Haengengebliebene" in manual["note"]
    # Bedingung leeren geht, solange eine bleibt; alle leeren nicht
    r = client.patch(f"/api/status-rules/{rule['id']}", headers=admin, json={"categories": None})
    assert r.status_code == 200 and r.json()["categories"] is None
    r = client.patch(f"/api/status-rules/{rule['id']}", headers=admin,
                     json={"min_age_amount": None, "trust_labels": None})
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


def test_schedule_only_due_rules_run_from_n8n(client, admin, data, db):
    """n8n ruft alle 15 Minuten auf; eine taegliche Regel laeuft nur, wenn ihr letzter Lauf ~24 h her ist."""
    db.execute("DELETE FROM m4.status_rules")
    db.execute("DELETE FROM m4.item_status WHERE raw_item_id = ANY(%s)", ([data["old_weak"], data["old_contra"]],))
    rule = client.post("/api/status-rules", headers=admin, json={**OLD_WEAK, "schedule": "daily"}).json()
    assert rule["schedule"] == "daily"
    run = lambda: client.post("/status-rules/run", headers={"X-API-Key": "dev-internal-key"}).json()  # noqa: E731
    assert run()["applied"] >= 2                                     # noch nie gelaufen: faellig
    db.execute("DELETE FROM m4.item_status WHERE raw_item_id = %s", (data["old_weak"],))
    assert run()["rules"] == []                                      # gerade gelaufen: nicht faellig
    assert status_of(db, data["old_weak"])["status"] == "new"
    db.execute("UPDATE m4.status_rules SET last_run_at = now() - interval '25 hours' WHERE id = %s", (rule["id"],))
    assert run()["applied"] >= 1                                     # wieder faellig
    assert status_of(db, data["old_weak"])["status"] == "irrelevant"
    # "Jetzt anwenden" fuehrt auch nicht faellige Regeln aus
    db.execute("DELETE FROM m4.item_status WHERE raw_item_id = %s", (data["old_weak"],))
    assert client.post("/api/status-rules/run", headers=admin).json()["applied"] >= 1


def test_first_known_date_from_cve(client, admin, data, db):
    """Eine heutige Meldung ueber eine Luecke, die seit 2 Jahren oeffentlich ist, gilt mit first_known als alt."""
    db.execute("DELETE FROM m4.item_status WHERE raw_item_id = %s", (data["old_cve"],))   # fruehere Tests
    dates = db.execute("SELECT * FROM m4.report_dates WHERE raw_item_id = %s", (data["old_cve"],)).fetchone()
    assert dates["first_known_source"] == "cve" and dates["first_known_at"] < dates["published_at"]
    one_year = {**OLD_WEAK, "min_age_amount": 1, "min_age_unit": "years", "age_basis": "first_known"}
    ids = lambda rule: {x["id"] for x in client.post("/api/status-rules/preview", headers=admin, json=rule).json()["sample"]}  # noqa: E731
    assert data["old_cve"] in ids(one_year)
    assert data["old_cve"] not in ids({**one_year, "age_basis": "report"})       # nur Datum der Meldung: neu
    assert data["old_cve"] not in ids({k: v for k, v in one_year.items() if k != "age_basis"})   # Standard: Meldung
    sample = client.post("/api/status-rules/preview", headers=admin, json=one_year).json()["sample"]
    assert [x["first_known_source"] for x in sample if x["id"] == data["old_cve"]] == ["cve"]


def test_first_known_date_from_kev_and_cluster(data, db):
    """KEV-Aufnahme und fruehere Meldungen im selben Cluster zaehlen ebenfalls."""
    db.execute("UPDATE public.cve_facts SET published_at = NULL WHERE cve_id = %s", (CVE_OLD,))
    row = db.execute("SELECT first_known_source FROM m4.report_dates WHERE raw_item_id = %s", (data["old_cve"],)).fetchone()
    assert row["first_known_source"] == "kev"
    db.execute("UPDATE public.cve_facts SET kev_date_added = NULL WHERE cve_id = %s", (CVE_OLD,))
    cluster = db.execute("INSERT INTO m2.clusters (cluster_name) VALUES ('t') RETURNING id").fetchone()["id"]
    try:
        db.execute("INSERT INTO m2.cluster_members (cluster_id, raw_item_id) VALUES (%s, %s), (%s, %s)",
                   (cluster, data["old_cve"], cluster, data["old_strong"]))
        row = db.execute("SELECT first_known_source, first_known_at FROM m4.report_dates WHERE raw_item_id = %s",
                         (data["old_cve"],)).fetchone()
        assert row["first_known_source"] == "cluster"
    finally:
        db.execute("DELETE FROM m2.clusters WHERE id = %s", (cluster,))


@pytest.fixture()
def inventory(db):
    """Zwei Inventarfunde ohne Meldung: CVE seit 4 Jahren bekannt (KEV-Frist laengst vorbei) und eine neue CVE."""
    ids = {}
    asset = db.execute("""INSERT INTO m3.assets (asset_key, name, asset_type, criticality, internet_exposed)
                          VALUES (%s, 'Regel-Firewall', 'firewall', 5, true) RETURNING id""", (f"m4rules-fw-{N}",)).fetchone()["id"]
    comp = db.execute("""INSERT INTO m3.sbom_components (asset_id, origin, component_type, name, version, vendor_norm, product_norm)
                         VALUES (%s, 'manual', 'firmware', 'RuleOS', '1.0', 'rulevendor', 'ruleos') RETURNING id""", (asset,)).fetchone()["id"]
    for key, cve, age_days in [("inv_old", f"CVE-2099-{N}8", 1500), ("inv_new", f"CVE-2099-{N}9", 3)]:
        db.execute("""INSERT INTO public.cve_facts (cve_id, published_at) VALUES (%s, now() - make_interval(days => %s))""",
                   (cve, age_days))
        ids[key] = db.execute(
            """INSERT INTO m3.matches (raw_item_id, component_id, cve_id, match_key, match_method, confidence,
                                       version_status, is_direct, dependency_path)
               VALUES (NULL, %s, %s, %s, 'cpe_version', 0.95, 'affected', true, ARRAY[%s::bigint]) RETURNING id""",
            (comp, cve, cve, comp)).fetchone()["id"]
        db.execute("""INSERT INTO m3.risk_assessments (match_id, scoring_branch, score, risk_level, action_code, deadline_at,
                          policy_version, asset_criticality, internet_exposed, match_confidence, category,
                          factor_breakdown, risk_fingerprint)
                      VALUES (%s, 'cve', 90, 'critical', 'patch_immediately', '2022-04-15 23:59:59+00', 'test', 5, true,
                              0.95, 'VULNERABILITY', '{}', 'fp')""", (ids[key],))
    yield ids
    matches = list(ids.values())
    db.execute("DELETE FROM m4.item_status WHERE match_id = ANY(%s)", (matches,))
    db.execute("DELETE FROM m3.risk_assessments WHERE match_id = ANY(%s)", (matches,))
    db.execute("DELETE FROM m3.matches WHERE id = ANY(%s)", (matches,))
    db.execute("DELETE FROM m3.sbom_components WHERE id = %s", (comp,))
    db.execute("DELETE FROM m3.assets WHERE id = %s", (asset,))
    db.execute("DELETE FROM public.cve_facts WHERE cve_id = ANY(%s)", ([f"CVE-2099-{N}8", f"CVE-2099-{N}9"],))


OLD_30 = {"name": "Alt", "target_status": "irrelevant", "min_age_amount": 30, "min_age_unit": "days", "schedule": "always"}


def finding_status(db, match_id):
    row = db.execute("SELECT status, note FROM m4.item_status WHERE match_id = %s", (match_id,)).fetchone()
    return row or {"status": "new", "note": None}


def test_reports_rule_leaves_inventory_findings_alone(client, admin, inventory, db):
    db.execute("DELETE FROM m4.status_rules")
    preview = client.post("/api/status-rules/preview", headers=admin, json=OLD_30).json()
    assert preview["inventory_count"] == 0
    client.post("/api/status-rules", headers=admin, json=OLD_30)
    client.post("/api/status-rules/run", headers=admin)
    assert finding_status(db, inventory["inv_old"])["status"] == "new"
    db.execute("DELETE FROM m4.status_rules")


@pytest.mark.parametrize("extra, expected_old", [
    ({}, "irrelevant"),
    ({"max_trust": 0.5}, "new"),                 # kein Trust-Score: Bedingung trifft nie zu
    ({"affected": False}, "new"),                # Inventarfunde betreffen immer eigene Systeme
    ({"trust_labels": ["CONFIRMED", "UNCONFIRMED", "CONTRADICTORY"]}, "irrelevant"),   # gelten als bestaetigt
    ({"trust_labels": ["UNCONFIRMED"]}, "new"),
    ({"categories": ["ATTACK"]}, "new"),
    ({"categories": ["VULNERABILITY"]}, "irrelevant"),
])
def test_inventory_rule_by_cve_age(client, admin, inventory, db, extra, expected_old):
    db.execute("DELETE FROM m4.status_rules")
    rule = {**OLD_30, "applies_to": "inventory", **extra}
    preview = client.post("/api/status-rules/preview", headers=admin, json=rule).json()
    found = {f["match_id"] for f in preview["inventory_sample"]}
    assert (inventory["inv_old"] in found) == (expected_old == "irrelevant")
    assert inventory["inv_new"] not in found and preview["count"] == 0
    r = client.post("/api/status-rules", headers=admin, json=rule)
    assert r.status_code == 201 and r.json()["applies_to"] == "inventory"
    result = client.post("/api/status-rules/run", headers=admin).json()
    assert finding_status(db, inventory["inv_old"])["status"] == expected_old
    assert finding_status(db, inventory["inv_new"])["status"] == "new"
    if expected_old == "irrelevant":
        assert result["rules"][0]["applied_inventory"] >= 1 and "Regel" in finding_status(db, inventory["inv_old"])["note"]
        # Der Fund zaehlt nicht mehr zu den offenen Aufgaben
        open_ids = [f["match_id"] for f in client.get("/api/findings", headers=admin,
                                                       params={"status": "todo", "q": "Regel-Firewall"}).json()["items"]]
        assert inventory["inv_old"] not in open_ids
    db.execute("DELETE FROM m4.item_status WHERE match_id = ANY(%s)", (list(inventory.values()),))
    db.execute("DELETE FROM m4.status_rules")
