"""
Log ingestion and normalization module for SentinelScope.
Supports CSV, JSON, and JSON-Lines (NDJSON) security log formats.
Handles malformed inputs, missing fields, and varied schema conventions gracefully.
"""

from __future__ import annotations

import csv
import io
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from dateutil import parser as date_parser

logger = logging.getLogger(__name__)

# Field alias mappings for flexible schema alignment
FIELD_ALIASES = {
    "timestamp": [
        "timestamp",
        "time",
        "@timestamp",
        "datetime",
        "date_time",
        "date",
        "event_time",
        "log_time",
    ],
    "username": [
        "username",
        "user",
        "user_name",
        "account",
        "target_user",
        "target_username",
        "identity",
        "login",
        "account_name",
        "actor",
    ],
    "source_ip": [
        "source_ip",
        "src_ip",
        "sourceip",
        "ip",
        "ip_address",
        "client_ip",
        "remote_ip",
        "src",
        "host_ip",
    ],
    "event_type": [
        "event_type",
        "action",
        "event",
        "activity",
        "event_name",
        "operation",
        "category",
        "type",
    ],
    "outcome": [
        "outcome",
        "status",
        "result",
        "action_result",
        "disposition",
        "success",
    ],
    "details": [
        "details",
        "detail",
        "message",
        "msg",
        "description",
        "reason",
        "failure_reason",
        "metadata",
        "extra",
    ],
}


def _extract_alias(record: Dict[str, Any], canonical_key: str) -> Optional[Any]:
    """Extracts a value from a record dict using alias lookups (case-insensitive)."""
    # Normalize record keys to lower case trimmed strings
    lower_map = {str(k).strip().lower(): v for k, v in record.items()}
    for alias in FIELD_ALIASES.get(canonical_key, []):
        if alias in lower_map and lower_map[alias] is not None and str(lower_map[alias]).strip() != "":
            return lower_map[alias]
    return None


def normalize_timestamp(raw_val: Any) -> Tuple[str, bool]:
    """
    Parses a wide variety of date/time representations to UTC ISO 8601 string.
    Returns (iso_str, is_valid).
    """
    if raw_val is None or str(raw_val).strip() == "":
        return datetime.now(timezone.utc).isoformat(), False

    val_str = str(raw_val).strip()

    # Check for Unix epoch (numeric)
    try:
        if val_str.replace(".", "", 1).isdigit():
            epoch_num = float(val_str)
            # If timestamp is in milliseconds (> 10^11)
            if epoch_num > 1e11:
                epoch_num = epoch_num / 1000.0
            dt = datetime.fromtimestamp(epoch_num, tz=timezone.utc)
            return dt.isoformat(), True
    except (ValueError, OverflowError):
        pass

    # Try standard dateutil parser
    try:
        dt = date_parser.parse(val_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.isoformat(), True
    except (ValueError, TypeError, OverflowError):
        return datetime.now(timezone.utc).isoformat(), False


def normalize_outcome(raw_val: Any) -> str:
    """Normalizes status/outcome to standard SUCCESS, FAILURE, or INFO."""
    if raw_val is None:
        return "UNKNOWN"

    val_str = str(raw_val).strip().lower()

    # Boolean checking
    if val_str in ("true", "1", "yes"):
        return "SUCCESS"
    if val_str in ("false", "0", "no"):
        return "FAILURE"

    # String keywords
    if any(k in val_str for k in ("success", "succeed", "allow", "pass", "ok", "granted", "permitted")):
        return "SUCCESS"
    if any(k in val_str for k in ("fail", "error", "deny", "denied", "block", "blocked", "reject", "invalid")):
        return "FAILURE"

    return val_str.upper() if val_str else "UNKNOWN"


def normalize_record(raw_record: Dict[str, Any], record_idx: int = 0) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """
    Normalizes a single log record into canonical SentinelScope structure:
    - timestamp (ISO 8601 UTC)
    - username (string)
    - source_ip (string)
    - event_type (string, e.g. LOGIN, PRIVILEGE_ESCALATION, FILE_ACCESS)
    - outcome (SUCCESS, FAILURE, INFO, UNKNOWN)
    - details (string)
    - raw (dict)
    """
    warnings: List[str] = []

    if not isinstance(raw_record, dict):
        return None, [f"Record #{record_idx}: Expected JSON object or key-value map, got {type(raw_record).__name__}"]

    # Extract canonical fields
    raw_ts = _extract_alias(raw_record, "timestamp")
    iso_ts, ts_valid = normalize_timestamp(raw_ts)
    if not ts_valid:
        warnings.append(f"Record #{record_idx}: Missing or invalid timestamp '{raw_ts}'. Defaulted to current ingest time.")

    raw_user = _extract_alias(raw_record, "username")
    username = str(raw_user).strip() if raw_user is not None and str(raw_user).strip() else "UNKNOWN"

    raw_ip = _extract_alias(raw_record, "source_ip")
    source_ip = str(raw_ip).strip() if raw_ip is not None and str(raw_ip).strip() else "UNKNOWN"

    raw_event = _extract_alias(raw_record, "event_type")
    event_type = str(raw_event).strip().upper() if raw_event is not None and str(raw_event).strip() else "AUTHENTICATION"

    raw_outcome = _extract_alias(raw_record, "outcome")
    outcome = normalize_outcome(raw_outcome)

    raw_details = _extract_alias(raw_record, "details")
    if raw_details is not None:
        details = str(raw_details).strip()
    else:
        # Collect residual attributes
        used_keys = {"timestamp", "username", "source_ip", "event_type", "outcome", "details"}
        extras = {k: v for k, v in raw_record.items() if str(k).lower() not in used_keys}
        details = ", ".join(f"{k}={v}" for k, v in extras.items()) if extras else ""

    normalized = {
        "timestamp": iso_ts,
        "username": username,
        "source_ip": source_ip,
        "event_type": event_type,
        "outcome": outcome,
        "details": details,
        "raw": raw_record,
    }
    return normalized, warnings


def parse_csv_stream(content: str) -> Tuple[List[Dict[str, Any]], int, int, List[str]]:
    """
    Parses CSV text into normalized events.
    Returns (valid_events, total_records, malformed_count, warnings).
    """
    events: List[Dict[str, Any]] = []
    warnings: List[str] = []
    malformed_count = 0
    total_records = 0

    if not content or not content.strip():
        return [], 0, 0, ["Empty CSV content provided."]

    # Detect delimiter (comma or semicolon)
    sample = content[:2048]
    delimiter = ";" if sample.count(";") > sample.count(",") else ","

    try:
        reader = csv.DictReader(io.StringIO(content), delimiter=delimiter)
        if not reader.fieldnames:
            return [], 0, 0, ["CSV headers could not be found."]

        for idx, row in enumerate(reader, start=1):
            total_records += 1
            # Check for completely empty row
            if not row or not any(v and str(v).strip() for v in row.values()):
                malformed_count += 1
                warnings.append(f"Row #{idx}: Blank row skipped.")
                continue

            # Check if row has insufficient values compared to schema
            non_empty_vals = [v for v in row.values() if v is not None and str(v).strip()]
            if len(non_empty_vals) <= 1 and len(row) > 2:
                malformed_count += 1
                warnings.append(f"Row #{idx}: Corrupt row with missing columns ({len(non_empty_vals)}/{len(row)}).")
                continue

            # Check if row has None key (extra fields without header)
            if None in row:
                warnings.append(f"Row #{idx}: Extra unmapped columns detected.")

            normalized, rec_warnings = normalize_record(row, record_idx=idx)
            warnings.extend(rec_warnings)

            if normalized:
                events.append(normalized)
            else:
                malformed_count += 1

    except Exception as e:
        logger.exception("Error parsing CSV stream")
        malformed_count += 1
        warnings.append(f"CSV Parser Exception: {str(e)}")

    return events, total_records, malformed_count, warnings


def parse_json_stream(content: str) -> Tuple[List[Dict[str, Any]], int, int, List[str]]:
    """
    Parses JSON array or JSON Lines (NDJSON) string into normalized events.
    Returns (valid_events, total_records, malformed_count, warnings).
    """
    events: List[Dict[str, Any]] = []
    warnings: List[str] = []
    malformed_count = 0
    total_records = 0

    if not content or not content.strip():
        return [], 0, 0, ["Empty JSON content provided."]

    clean_content = content.strip()

    # Case 1: Standard JSON Array or Single JSON Object
    if (clean_content.startswith("[") and clean_content.endswith("]")) or (
        clean_content.startswith("{") and clean_content.endswith("}")
    ):
        try:
            parsed_data = json.loads(clean_content)
            if isinstance(parsed_data, dict):
                # Could be a single log record or a container object like {"events": [...]}
                if "events" in parsed_data and isinstance(parsed_data["events"], list):
                    parsed_list = parsed_data["events"]
                elif "logs" in parsed_data and isinstance(parsed_data["logs"], list):
                    parsed_list = parsed_data["logs"]
                else:
                    parsed_list = [parsed_data]
            elif isinstance(parsed_data, list):
                parsed_list = parsed_data
            else:
                return [], 0, 1, ["JSON must be an array of objects or an individual event object."]

            total_records = len(parsed_list)
            for idx, item in enumerate(parsed_list, start=1):
                normalized, rec_warnings = normalize_record(item, record_idx=idx)
                warnings.extend(rec_warnings)
                if normalized:
                    events.append(normalized)
                else:
                    malformed_count += 1

            return events, total_records, malformed_count, warnings
        except json.JSONDecodeError as err:
            warnings.append(f"Array JSON parse failed: {str(err)}. Attempting line-by-line fallback.")

    # Case 2: Newline-delimited JSON (NDJSON / JSONL) or fallback
    lines = clean_content.splitlines()
    total_records = len(lines)
    for idx, line in enumerate(lines, start=1):
        line_str = line.strip()
        if not line_str:
            malformed_count += 1
            warnings.append(f"Line #{idx}: Blank line skipped.")
            continue
        try:
            record_obj = json.loads(line_str)
            normalized, rec_warnings = normalize_record(record_obj, record_idx=idx)
            warnings.extend(rec_warnings)
            if normalized:
                events.append(normalized)
            else:
                malformed_count += 1
        except json.JSONDecodeError as line_err:
            malformed_count += 1
            warnings.append(f"Line #{idx}: Invalid JSON syntax - {str(line_err)}")

    return events, total_records, malformed_count, warnings


def parse_log_payload(
    raw_content: bytes, filename: str
) -> Tuple[List[Dict[str, Any]], int, int, List[str]]:
    """
    Main entry point for parsing uploaded log file content.
    Handles encoding fallback (UTF-8, Latin-1, UTF-16).
    """
    text_content = ""
    for enc in ("utf-8-sig", "utf-8", "latin-1", "cp1252", "utf-16"):
        try:
            text_content = raw_content.decode(enc)
            break
        except UnicodeDecodeError:
            continue

    if not text_content:
        return [], 0, 0, ["Unable to decode file with standard UTF-8/Latin-1 encodings."]

    fname_lower = filename.lower()
    if fname_lower.endswith(".csv"):
        return parse_csv_stream(text_content)
    elif fname_lower.endswith((".json", ".jsonl", ".ndjson", ".log")):
        # If it looks like CSV despite extension, check first line
        if fname_lower.endswith(".log") and "," in text_content.splitlines()[0]:
            return parse_csv_stream(text_content)
        return parse_json_stream(text_content)
    else:
        # Autodetect format based on content
        first_char = text_content.strip()[:1]
        if first_char in ("{", "["):
            return parse_json_stream(text_content)
        return parse_csv_stream(text_content)
