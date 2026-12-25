"""Tests for SOC detection engine and rules."""

import pytest
from app.detector import DetectionEngine


@pytest.fixture
def engine():
    return DetectionEngine()


def test_repeated_failed_logins_single_account(engine):
    events = [
        {"timestamp": f"2026-10-28T10:0{i}:00Z", "username": "admin", "source_ip": "192.168.1.5", "event_type": "LOGIN", "outcome": "FAILURE", "details": "fail"}
        for i in range(6)
    ]
    alerts = engine.detect_repeated_failed_logins_user(
        events,
        {"enabled": 1, "threshold_count": 5, "time_window_minutes": 10, "severity": "MEDIUM"}
    )
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "RULE-001"
    assert alerts[0]["username"] == "admin"
    assert len(alerts[0]["evidence"]) >= 5
    assert "Detected" in alerts[0]["explanation"]


def test_repeated_failed_logins_single_ip(engine):
    events = [
        {"timestamp": f"2026-10-28T10:0{i}:00Z", "username": f"user_{i}", "source_ip": "203.0.113.50", "event_type": "LOGIN", "outcome": "FAILURE", "details": "fail"}
        for i in range(6)
    ]
    alerts = engine.detect_repeated_failed_logins_ip(
        events,
        {"enabled": 1, "threshold_count": 5, "time_window_minutes": 10, "severity": "HIGH"}
    )
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "RULE-002"
    assert alerts[0]["source_ip"] == "203.0.113.50"


def test_successful_login_post_failed_burst(engine):
    events = [
        {"timestamp": "2026-10-28T11:00:00Z", "username": "victim", "source_ip": "1.1.1.1", "event_type": "LOGIN", "outcome": "FAILURE", "details": "fail 1"},
        {"timestamp": "2026-10-28T11:01:00Z", "username": "victim", "source_ip": "1.1.1.1", "event_type": "LOGIN", "outcome": "FAILURE", "details": "fail 2"},
        {"timestamp": "2026-10-28T11:02:00Z", "username": "victim", "source_ip": "1.1.1.1", "event_type": "LOGIN", "outcome": "FAILURE", "details": "fail 3"},
        {"timestamp": "2026-10-28T11:03:00Z", "username": "victim", "source_ip": "1.1.1.1", "event_type": "LOGIN", "outcome": "SUCCESS", "details": "got in"},
    ]
    alerts = engine.detect_successful_login_post_failed_burst(
        events,
        {"enabled": 1, "threshold_count": 3, "time_window_minutes": 15, "severity": "CRITICAL"}
    )
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "RULE-003"
    assert alerts[0]["severity"] == "CRITICAL"
    assert alerts[0]["username"] == "victim"
    # Evidence must include the failures plus the success
    assert len(alerts[0]["evidence"]) == 4


def test_multi_account_password_spray(engine):
    events = [
        {"timestamp": "2026-10-28T12:00:00Z", "username": "acc1", "source_ip": "198.51.100.99", "event_type": "LOGIN", "outcome": "FAILURE", "details": ""},
        {"timestamp": "2026-10-28T12:01:00Z", "username": "acc2", "source_ip": "198.51.100.99", "event_type": "LOGIN", "outcome": "FAILURE", "details": ""},
        {"timestamp": "2026-10-28T12:02:00Z", "username": "acc3", "source_ip": "198.51.100.99", "event_type": "LOGIN", "outcome": "FAILURE", "details": ""},
    ]
    alerts = engine.detect_multi_account_spray(
        events,
        {"enabled": 1, "threshold_count": 3, "time_window_minutes": 15, "severity": "HIGH"}
    )
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "RULE-004"
    assert alerts[0]["source_ip"] == "198.51.100.99"


def test_privilege_escalation(engine):
    events = [
        {
            "timestamp": "2026-10-28T13:00:00Z",
            "username": "shady_dev",
            "source_ip": "10.0.5.9",
            "event_type": "PRIVILEGE_ESCALATION",
            "outcome": "SUCCESS",
            "details": "Granted Domain Admin privileges",
        }
    ]
    alerts = engine.detect_privilege_escalation(
        events,
        {"enabled": 1, "severity": "HIGH"}
    )
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "RULE-005"
    assert alerts[0]["username"] == "shady_dev"


def test_benign_traffic_no_alerts(engine):
    events = [
        {"timestamp": "2026-10-28T09:00:00Z", "username": "normal1", "source_ip": "10.0.0.1", "event_type": "LOGIN", "outcome": "SUCCESS", "details": "ok"},
        {"timestamp": "2026-10-28T09:05:00Z", "username": "normal2", "source_ip": "10.0.0.2", "event_type": "LOGIN", "outcome": "FAILURE", "details": "wrong pass once"},
        {"timestamp": "2026-10-28T09:06:00Z", "username": "normal2", "source_ip": "10.0.0.2", "event_type": "LOGIN", "outcome": "SUCCESS", "details": "second try pass"},
        {"timestamp": "2026-10-28T09:10:00Z", "username": "normal3", "source_ip": "10.0.0.3", "event_type": "FILE_ACCESS", "outcome": "SUCCESS", "details": "view report"},
    ]
    alerts = engine.evaluate(events)
    assert len(alerts) == 0, f"Expected 0 alerts for benign logs, got: {alerts}"


def test_disabled_rule_generates_no_alerts(engine):
    events = [
        {"timestamp": f"2026-10-28T10:0{i}:00Z", "username": "admin", "source_ip": "192.168.1.5", "event_type": "LOGIN", "outcome": "FAILURE", "details": "fail"}
        for i in range(6)
    ]
    alerts = engine.detect_repeated_failed_logins_user(
        events,
        {"enabled": 0, "threshold_count": 5, "time_window_minutes": 10, "severity": "MEDIUM"}
    )
    assert len(alerts) == 0
