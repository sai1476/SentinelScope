"""Tests for log parsing and normalization."""

import pytest
from app.parser import (
    normalize_outcome,
    normalize_record,
    normalize_timestamp,
    parse_csv_stream,
    parse_json_stream,
    parse_log_payload,
)


def test_normalize_outcome():
    assert normalize_outcome("SUCCESS") == "SUCCESS"
    assert normalize_outcome("successful") == "SUCCESS"
    assert normalize_outcome("allow") == "SUCCESS"
    assert normalize_outcome(True) == "SUCCESS"
    assert normalize_outcome("1") == "SUCCESS"

    assert normalize_outcome("FAILURE") == "FAILURE"
    assert normalize_outcome("fail") == "FAILURE"
    assert normalize_outcome("denied") == "FAILURE"
    assert normalize_outcome("blocked") == "FAILURE"
    assert normalize_outcome(False) == "FAILURE"
    assert normalize_outcome("0") == "FAILURE"

    assert normalize_outcome(None) == "UNKNOWN"
    assert normalize_outcome("") == "UNKNOWN"


def test_normalize_timestamp_formats():
    iso, valid = normalize_timestamp("2026-10-28T14:30:00Z")
    assert valid is True
    assert "2026-10-28" in iso

    iso2, valid2 = normalize_timestamp("2026-10-28 14:30:00")
    assert valid2 is True
    assert "2026-10-28" in iso2

    iso_inv, valid_inv = normalize_timestamp("not-a-real-date-at-all")
    assert valid_inv is False
    assert iso_inv is not None


def test_parse_csv_valid_and_aliases():
    csv_data = """time,account,src_ip,action,result,msg
2026-10-28 12:00:00,alice,192.168.1.10,LOGIN,success,All good
2026-10-28 12:01:00,bob,192.168.1.20,LOGIN,denied,Wrong password
"""
    events, total, malformed, warnings = parse_csv_stream(csv_data)
    assert total == 2
    assert malformed == 0
    assert len(events) == 2

    assert events[0]["username"] == "alice"
    assert events[0]["source_ip"] == "192.168.1.10"
    assert events[0]["outcome"] == "SUCCESS"
    assert events[0]["details"] == "All good"

    assert events[1]["username"] == "bob"
    assert events[1]["outcome"] == "FAILURE"


def test_parse_csv_malformed_and_blank_rows():
    csv_data = """timestamp,username,source_ip,event_type,outcome,details
2026-10-28 10:00:00,valid_user,10.0.0.1,LOGIN,SUCCESS,Valid row

INVALID_ROW_MISSING_FIELDS
"""
    events, total, malformed, warnings = parse_csv_stream(csv_data)
    assert len(events) >= 1
    assert malformed >= 1
    assert len(warnings) > 0


def test_parse_json_array():
    json_data = """[
        {"timestamp": "2026-10-28T12:00:00Z", "username": "admin", "source_ip": "1.2.3.4", "event_type": "LOGIN", "outcome": "SUCCESS", "details": "ok"},
        {"timestamp": "2026-10-28T12:01:00Z", "username": "admin", "source_ip": "1.2.3.4", "event_type": "LOGIN", "outcome": "FAILURE", "details": "err"}
    ]"""
    events, total, malformed, warnings = parse_json_stream(json_data)
    assert total == 2
    assert malformed == 0
    assert len(events) == 2
    assert events[0]["username"] == "admin"
    assert events[1]["outcome"] == "FAILURE"


def test_parse_ndjson_lines():
    ndjson_data = """{"timestamp": "2026-10-28T12:00:00Z", "username": "u1", "source_ip": "10.0.0.1", "outcome": "SUCCESS"}
{"timestamp": "2026-10-28T12:01:00Z", "username": "u2", "source_ip": "10.0.0.2", "outcome": "FAILURE"}
{bad json line}
"""
    events, total, malformed, warnings = parse_json_stream(ndjson_data)
    assert total == 3
    assert len(events) == 2
    assert malformed == 1
    assert any("Invalid JSON syntax" in w for w in warnings)


def test_parse_log_payload_dispatch():
    payload = b'timestamp,username,source_ip,event_type,outcome\n2026-10-28T10:00:00Z,user1,10.1.1.1,AUTH,SUCCESS\n'
    events, total, malformed, warnings = parse_log_payload(payload, "test.csv")
    assert len(events) == 1
    assert events[0]["username"] == "user1"
