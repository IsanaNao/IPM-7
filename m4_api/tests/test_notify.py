"""Versand (/notify), Lagebericht und CPE-Suche: Logik ohne Datenbank."""
from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal

from app import config, notify
from app.routers import inventory, management


def _finding(**over) -> dict:
    f = {"match_id": 7, "raw_item_id": 3, "cve_id": "CVE-2099-0001", "title": "Luecke in FortiOS",
         "asset_name": "Firewall", "asset_key": "fw-01", "component_name": "FortiOS", "component_version": "7.2.4",
         "risk_level": "critical", "risk_score": Decimal("91.5"), "action_code": "patch_immediately",
         "deadline_at": datetime(2099, 1, 2, 12, 0, tzinfo=timezone.utc), "status": "open", "resolved_reason": None,
         "recommendations": {"it_security": "Technik", "management": "Fuer das Management"},
         "manual_checks": [{"code": "version_unknown", "text": "Version am Geraet pruefen"}]}
    f.update(over)
    return f


def test_next_slot_immediate_is_now():
    now = datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)
    assert notify.next_slot("immediate", now) == now


def test_next_slot_daily_today_or_tomorrow(monkeypatch):
    monkeypatch.setattr(config, "NOTIFY_TIMEZONE", "UTC")
    monkeypatch.setattr(config, "DIGEST_HOUR", 7)
    early = datetime(2026, 12, 7, 5, 0, tzinfo=timezone.utc)
    late = datetime(2026, 12, 7, 7, 0, tzinfo=timezone.utc)
    assert notify.next_slot("daily", early) == datetime(2026, 12, 7, 7, 0, tzinfo=timezone.utc)
    assert notify.next_slot("daily", late) == datetime(2026, 12, 8, 7, 0, tzinfo=timezone.utc)


def test_next_slot_weekly(monkeypatch):
    monkeypatch.setattr(config, "NOTIFY_TIMEZONE", "UTC")
    monkeypatch.setattr(config, "DIGEST_HOUR", 7)
    monkeypatch.setattr(config, "DIGEST_WEEKDAY", 0)
    monday_after = datetime(2026, 12, 7, 8, 0, tzinfo=timezone.utc)      # Montag nach dem Termin
    wednesday = datetime(2026, 12, 9, 8, 0, tzinfo=timezone.utc)
    assert notify.next_slot("weekly", monday_after) == datetime(2026, 12, 14, 7, 0, tzinfo=timezone.utc)
    assert notify.next_slot("weekly", wednesday) == datetime(2026, 12, 14, 7, 0, tzinfo=timezone.utc)


def test_next_slot_uses_local_time(monkeypatch):
    monkeypatch.setattr(config, "NOTIFY_TIMEZONE", "Europe/Berlin")
    monkeypatch.setattr(config, "DIGEST_HOUR", 7)
    # 05:30 UTC = 06:30 in Berlin (Winterzeit): Termin heute 07:00 Berlin = 06:00 UTC
    assert notify.next_slot("daily", datetime(2026, 12, 7, 5, 30, tzinfo=timezone.utc)) == \
        datetime(2026, 12, 7, 6, 0, tzinfo=timezone.utc)


def test_retry_delay_doubles():
    assert [notify.retry_delay(n).total_seconds() / 60 for n in (1, 2, 3)] == [5, 10, 20]


def test_alert_message_uses_audience_text_and_escalation():
    msg = notify.alert_message(_finding(), "management", previous_level="high")
    assert msg.subject == "Argos AI: Kritisch - CVE-2099-0001 auf Firewall"
    assert "Risiko gestiegen: vorher Hoch, jetzt Kritisch." in msg.text
    assert "Fuer das Management" in msg.text and "Technik" not in msg.text
    assert "- Version am Geraet pruefen" in msg.text
    assert msg.link.endswith("/findings/7")
    assert msg.facts["risk_score"] == 91.5          # JSON-faehig fuer den allgemeinen Webhook


def test_inventory_finding_without_report_has_no_report_line():
    msg = notify.alert_message(_finding(raw_item_id=None), "it_security", None)
    assert "Meldung:" not in msg.text and "Risiko gestiegen" not in msg.text


def test_resolved_message():
    msg = notify.resolved_message(_finding(status="resolved", resolved_reason="version_not_affected"))
    assert msg.subject.startswith("Argos AI: Entwarnung") and "aktualisiert" in msg.text and msg.kind == "resolved"


def test_digest_sorts_by_level_and_truncates():
    entries = [{"id": i, "kind": "alert", "match_id": i,
                "finding": _finding(match_id=i, risk_level="medium" if i % 2 else "critical", risk_score=Decimal(i))}
               for i in range(1, notify.MAX_DIGEST_LINES + 6)]
    entries.append({"id": 999, "kind": "resolved", "match_id": 999,
                    "finding": _finding(match_id=999, status="resolved", resolved_reason="component_removed")})
    msg = notify.digest_message(entries, "daily")
    assert msg.subject.startswith("Argos AI: Tagesuebersicht - 35 Treffer, hoechste Stufe Kritisch")
    lines = msg.text.splitlines()
    assert lines[1].startswith("- [Kritisch]")
    assert "... und 5 weitere" in msg.text
    assert "1 Entwarnung(en):" in msg.text and "Software entfernt" in msg.text


def test_digest_only_resolved():
    msg = notify.digest_message([{"id": 1, "kind": "resolved", "match_id": 1,
                                  "finding": _finding(status="resolved", resolved_reason="suppressed")}], "weekly")
    assert msg.subject == "Argos AI: Wochenuebersicht - 1 Entwarnung(en)" and msg.level == "info"


# ---------------------------------------------------------------- Lagebericht

def _report_data(**levels) -> dict:
    open_by_level = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, **levels}
    total = sum(open_by_level.values())
    now = datetime(2026, 12, 7, tzinfo=timezone.utc)
    return {
        "days": 7, "period_start": now, "period_end": now, "open_by_level": open_by_level,
        "findings": {"open": total, "overdue": 1 if levels.get("high") else 0, "due_7d": 0,
                     "affected_assets": 1 if total else 0, "exposed_assets": 1 if total else 0,
                     "new_or_reassessed": 0, "in_progress": 0},
        "resolved": {}, "resolved_total": 2, "worked_off": 1,
        "reports": {"new": 5, "confirmed": 2, "contradictory": 1, "affecting_us": 1},
        "reports_by_category": {"VULNERABILITY": 4, "ATTACK": 1},
        "top_risks": [_finding(management_text="Patch heute freigeben", work_status="new")] if total else [],
        "top_assets": [], "notifications": {},
    }


def test_assessment_levels():
    assert management.assessment(_report_data(critical=1))[0] == "angespannt"
    assert management.assessment(_report_data(high=1))[0] == "angespannt"      # hoch und ueberfaellig
    assert management.assessment(_report_data(medium=2))[0] == "stabil"
    assert management.assessment(_report_data())[0] == "ruhig"


def test_memo_contains_key_facts():
    text = management.memo(_report_data(critical=1))
    assert text.startswith("# Lagebericht IT-Sicherheit")
    assert "Offene Treffer: **1** (kritisch 1" in text
    assert "Patch heute freigeben" in text
    assert "Notfall-Patch" in text
    assert "Themen: Schwachstellen 4, Angriffe 1" in text


def test_memo_without_findings_has_no_decisions():
    text = management.memo(_report_data())
    assert "Kein Entscheidungsbedarf" in text and "Wichtigste Risiken" not in text


# ---------------------------------------------------------------- CPE-Suche

def test_cpe_normalize_and_prefix():
    assert inventory.normalize("  Http Server ") == "http_server"
    # _ und % sind in CPE-Namen normale Zeichen und muessen im LIKE-Muster maskiert werden
    assert inventory._prefix("http_server") == "http\\_server%"
    assert inventory._prefix("100%") == "100\\%%"


def test_cpe23_template():
    assert inventory.cpe23({"part": "o", "vendor": "fortinet", "product": "fortios"}) == \
        "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"
