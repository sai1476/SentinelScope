"""Tests for SQLite database persistence, status transitions, and notes."""

import os
import pytest
from app.database import (
    add_alert_note,
    get_alert_by_id,
    get_alerts,
    get_all_rules,
    get_dashboard_metrics,
    init_db,
    insert_alerts,
    insert_normalized_logs,
    record_batch,
    reset_database,
    update_alert_status,
    update_rule_config,
)


@pytest.fixture
def temp_db(tmp_path):
    db_file = str(tmp_path / "test_sentinelscope.db")
    init_db(db_file)
    return db_file


def test_db_init_and_rules(temp_db):
    rules = get_all_rules(temp_db)
    assert len(rules) >= 5
    rule_ids = {r["rule_id"] for r in rules}
    assert "RULE-001" in rule_ids
    assert "RULE-003" in rule_ids


def test_insert_and_get_alerts(temp_db):
    test_alerts = [
        {
            "rule_id": "RULE-001",
            "rule_name": "Repeated Failed Logins",
            "severity": "MEDIUM",
            "timestamp": "2026-10-28T10:00:00Z",
            "source_ip": "10.0.0.1",
            "username": "alice",
            "explanation": "5 failed logins",
            "evidence": [{"timestamp": "2026-10-28T10:00:00Z", "outcome": "FAILURE"}],
            "recommended_steps": "Investigate IP",
        }
    ]
    ids = insert_alerts(test_alerts, batch_id="b1", db_path=temp_db)
    assert len(ids) == 1
    alert_id = ids[0]

    alert = get_alert_by_id(alert_id, db_path=temp_db)
    assert alert is not None
    assert alert["rule_id"] == "RULE-001"
    assert alert["status"] == "NEW"
    assert len(alert["evidence"]) == 1


def test_update_alert_status_and_notes(temp_db):
    test_alerts = [
        {
            "rule_id": "RULE-003",
            "rule_name": "Account Takeover",
            "severity": "CRITICAL",
            "timestamp": "2026-10-28T12:00:00Z",
            "source_ip": "203.0.113.1",
            "username": "victim",
            "explanation": "Account compromised",
            "evidence": [],
            "recommended_steps": "Lock account",
        }
    ]
    ids = insert_alerts(test_alerts, batch_id="b2", db_path=temp_db)
    alert_id = ids[0]

    # Transition to INVESTIGATING
    ok = update_alert_status(
        alert_id=alert_id,
        status="INVESTIGATING",
        resolution="Under Review",
        note="Investigating anomalous login",
        author="Analyst Sarah",
        db_path=temp_db,
    )
    assert ok is True

    alert = get_alert_by_id(alert_id, db_path=temp_db)
    assert alert["status"] == "INVESTIGATING"
    assert alert["resolution"] == "Under Review"
    assert len(alert["notes"]) == 1
    assert "Investigating anomalous login" in alert["notes"][0]["note"]

    # Close alert
    ok_close = update_alert_status(
        alert_id=alert_id,
        status="CLOSED",
        resolution="True Positive - Malicious",
        note="Confirmed attacker IP blocked at firewall",
        db_path=temp_db,
    )
    assert ok_close is True
    alert_closed = get_alert_by_id(alert_id, db_path=temp_db)
    assert alert_closed["status"] == "CLOSED"
    assert alert_closed["resolution"] == "True Positive - Malicious"
    assert len(alert_closed["notes"]) == 2


def test_update_rule_configuration(temp_db):
    ok = update_rule_config(
        rule_id="RULE-001",
        enabled=True,
        threshold_count=10,
        time_window_minutes=25,
        severity="HIGH",
        db_path=temp_db,
    )
    assert ok is True

    rules = get_all_rules(temp_db)
    rule1 = next(r for r in rules if r["rule_id"] == "RULE-001")
    assert rule1["threshold_count"] == 10
    assert rule1["time_window_minutes"] == 25
    assert rule1["severity"] == "HIGH"


def test_metrics_and_reset(temp_db):
    record_batch("batch_test", "sample.csv", 10, 10, 0, 1, db_path=temp_db)
    metrics = get_dashboard_metrics(temp_db)
    assert metrics["total_batches"] == 1

    reset_database(temp_db)
    metrics_after = get_dashboard_metrics(temp_db)
    assert metrics_after["total_alerts"] == 0
    assert metrics_after["total_batches"] == 0
