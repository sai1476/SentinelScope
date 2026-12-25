"""Tests for Flask routes and web endpoints."""

import io
import pytest
from app import create_app
from app.database import init_db


@pytest.fixture
def client(tmp_path):
    test_db = str(tmp_path / "routes_test.db")
    app = create_app({
        "TESTING": True,
        "DATABASE": test_db,
        "SECRET_KEY": "test-key-abc",
    })
    with app.test_client() as client:
        yield client


def test_index_route(client):
    res = client.get("/")
    assert res.status_code == 200
    assert b"SentinelScope" in res.data
    assert b"Active Alerts" in res.data


def test_upload_csv_file(client):
    csv_content = b"""timestamp,username,source_ip,event_type,outcome,details
2026-10-28 10:00:00,userA,198.51.100.1,LOGIN,FAILURE,fail 1
2026-10-28 10:01:00,userA,198.51.100.1,LOGIN,FAILURE,fail 2
2026-10-28 10:02:00,userA,198.51.100.1,LOGIN,FAILURE,fail 3
2026-10-28 10:03:00,userA,198.51.100.1,LOGIN,FAILURE,fail 4
2026-10-28 10:04:00,userA,198.51.100.1,LOGIN,FAILURE,fail 5
2026-10-28 10:05:00,userA,198.51.100.1,LOGIN,FAILURE,fail 6
"""
    data = {
        "log_file": (io.BytesIO(csv_content), "auth_brute.csv")
    }
    res = client.post("/upload", data=data, content_type="multipart/form-data", follow_redirects=True)
    assert res.status_code == 200
    assert b"auth_brute.csv" in res.data
    assert b"Repeated Failed Logins" in res.data


def test_upload_synthetic_sample(client):
    res = client.post("/upload", data={"sample_file": "05_benign_normal_traffic.json"}, follow_redirects=True)
    assert res.status_code == 200
    assert b"05_benign_normal_traffic.json" in res.data
    assert b"Generated 0 alert(s)" in res.data


def test_alert_detail_and_status_update(client):
    # First seed an alert via upload
    csv_content = b"""timestamp,username,source_ip,event_type,outcome,details
2026-10-28 10:00:00,dev_admin,10.0.0.1,PRIVILEGE_ESCALATION,SUCCESS,Escalated to root
"""
    client.post("/upload", data={"log_file": (io.BytesIO(csv_content), "priv.csv")}, content_type="multipart/form-data")

    # Access alert #1
    detail_res = client.get("/alerts/1")
    assert detail_res.status_code == 200
    assert b"dev_admin" in detail_res.data
    assert b"Detection Reasoning" in detail_res.data

    # Update status via JSON
    status_res = client.post(
        "/alerts/1/status",
        json={"status": "INVESTIGATING", "resolution": "Under Review", "note": "Analyst looking into it"},
    )
    assert status_res.status_code == 200
    assert status_res.json["status"] == "INVESTIGATING"


def test_logs_viewer(client):
    res = client.get("/logs")
    assert res.status_code == 200
    assert b"Normalized Security Log Repository" in res.data


def test_rules_page_and_post(client):
    res = client.get("/rules")
    assert res.status_code == 200
    assert b"Configurable Detection Rules Engine" in res.data

    # Update rule
    post_res = client.post(
        "/rules",
        data={
            "rule_id": "RULE-001",
            "enabled": "on",
            "threshold_count": "7",
            "time_window_minutes": "12",
            "severity": "HIGH",
        },
        follow_redirects=True,
    )
    assert post_res.status_code == 200
    assert b"updated successfully" in post_res.data


def test_export_endpoints(client):
    csv_res = client.get("/export/csv")
    assert csv_res.status_code == 200
    assert "text/csv" in csv_res.headers.get("Content-Type", "")

    html_res = client.get("/export/html")
    assert html_res.status_code == 200
    assert b"SentinelScope Incident Investigation Report" in html_res.data


def test_reset_endpoint(client):
    res = client.post("/reset", follow_redirects=True)
    assert res.status_code == 200
    assert b"Database reset" in res.data
