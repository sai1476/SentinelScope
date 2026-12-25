"""
SQLite database interface for SentinelScope.
Handles schema initialization, persistence for alerts, notes, normalized logs,
and configurable detection rule parameters.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

DEFAULT_DB_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "sentinelscope.db"
)

DEFAULT_RULES = [
    {
        "rule_id": "RULE-001",
        "name": "Repeated Failed Logins (Single Account)",
        "description": "Flags a burst of failed authentication attempts targeting the same user account within a sliding time window.",
        "enabled": 1,
        "severity": "MEDIUM",
        "threshold_count": 5,
        "time_window_minutes": 10,
    },
    {
        "rule_id": "RULE-002",
        "name": "Repeated Failed Logins (Single Source IP)",
        "description": "Detects high-frequency authentication failures originating from an identical source IP address.",
        "enabled": 1,
        "severity": "HIGH",
        "threshold_count": 5,
        "time_window_minutes": 10,
    },
    {
        "rule_id": "RULE-003",
        "name": "Successful Login Post Failed Burst (Account Takeover)",
        "description": "Correlates consecutive failed logins immediately followed by a successful login for the same account within a short window.",
        "enabled": 1,
        "severity": "CRITICAL",
        "threshold_count": 3,
        "time_window_minutes": 15,
    },
    {
        "rule_id": "RULE-004",
        "name": "Multi-Account Password Spraying",
        "description": "Detects a single source IP attempting failed logins across multiple distinct usernames to evade per-account lockouts.",
        "enabled": 1,
        "severity": "HIGH",
        "threshold_count": 3,  # distinct target accounts
        "time_window_minutes": 15,
    },
    {
        "rule_id": "RULE-005",
        "name": "Suspicious Privilege Escalation / Sensitive Action",
        "description": "Flags unauthorized or abnormal elevation events (e.g. role escalation, sudo grant, security policy alteration).",
        "enabled": 1,
        "severity": "HIGH",
        "threshold_count": 1,
        "time_window_minutes": 60,
    },
]


def get_db_connection(db_path: Optional[str] = None) -> sqlite3.Connection:
    """Creates a connection to the SQLite database with Row factory enabled."""
    target_path = db_path or DEFAULT_DB_PATH
    os.makedirs(os.path.dirname(target_path), exist_ok=True)
    conn = sqlite3.connect(target_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: Optional[str] = None) -> None:
    """Initializes database tables and default rule configuration."""
    conn = get_db_connection(db_path)
    cursor = conn.cursor()

    cursor.executescript(
        """
        CREATE TABLE IF NOT EXISTS rules_config (
            rule_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            description TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            severity TEXT NOT NULL DEFAULT 'MEDIUM',
            threshold_count INTEGER NOT NULL DEFAULT 5,
            time_window_minutes INTEGER NOT NULL DEFAULT 10,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ingestion_batches (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            batch_id TEXT UNIQUE NOT NULL,
            filename TEXT NOT NULL,
            total_lines INTEGER NOT NULL DEFAULT 0,
            valid_events INTEGER NOT NULL DEFAULT 0,
            malformed_lines INTEGER NOT NULL DEFAULT 0,
            alerts_generated INTEGER NOT NULL DEFAULT 0,
            ingested_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ingested_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            batch_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            username TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            event_type TEXT NOT NULL,
            outcome TEXT NOT NULL,
            details TEXT,
            raw_json TEXT,
            ingested_at TEXT NOT NULL,
            FOREIGN KEY (batch_id) REFERENCES ingestion_batches(batch_id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            batch_id TEXT,
            rule_id TEXT NOT NULL,
            rule_name TEXT NOT NULL,
            severity TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            username TEXT NOT NULL,
            explanation TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            recommended_steps TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'NEW',
            resolution TEXT DEFAULT 'Unresolved',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS alert_notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL,
            author TEXT NOT NULL DEFAULT 'SOC Analyst',
            note TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
        CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
        CREATE INDEX IF NOT EXISTS idx_ingested_logs_timestamp ON ingested_logs(timestamp);
        CREATE INDEX IF NOT EXISTS idx_ingested_logs_user ON ingested_logs(username);
        CREATE INDEX IF NOT EXISTS idx_ingested_logs_ip ON ingested_logs(source_ip);
    """
    )

    now = datetime.now(timezone.utc).isoformat()
    for rule in DEFAULT_RULES:
        cursor.execute(
            """
            INSERT OR IGNORE INTO rules_config
            (rule_id, name, description, enabled, severity, threshold_count, time_window_minutes, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
            (
                rule["rule_id"],
                rule["name"],
                rule["description"],
                rule["enabled"],
                rule["severity"],
                rule["threshold_count"],
                rule["time_window_minutes"],
                now,
            ),
        )

    conn.commit()
    conn.close()


def get_all_rules(db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieves all detection rule configurations."""
    conn = get_db_connection(db_path)
    cursor = conn.cursor()
    cursor.execute(
        "SELECT rule_id, name, description, enabled, severity, threshold_count, time_window_minutes, updated_at FROM rules_config ORDER BY rule_id"
    )
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]


def get_rule_config_map(db_path: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Returns rule configurations keyed by rule_id."""
    rules = get_all_rules(db_path)
    return {r["rule_id"]: r for r in rules}


def update_rule_config(
    rule_id: str,
    enabled: bool,
    threshold_count: int,
    time_window_minutes: int,
    severity: str,
    db_path: Optional[str] = None,
) -> bool:
    """Updates threshold and state for a detection rule."""
    conn = get_db_connection(db_path)
    cursor = conn.cursor()
    now = datetime.now(timezone.utc).isoformat()
    cursor.execute(
        """
        UPDATE rules_config
        SET enabled = ?, threshold_count = ?, time_window_minutes = ?, severity = ?, updated_at = ?
        WHERE rule_id = ?
    """,
        (
            1 if enabled else 0,
            int(threshold_count),
            int(time_window_minutes),
            severity.upper(),
            now,
            rule_id,
        ),
    )
    conn.commit()
    rows_affected = cursor.rowcount
    conn.close()
    return rows_affected > 0


def record_batch(
    batch_id: str,
    filename: str,
    total_lines: int,
    valid_events: int,
    malformed_lines: int,
    alerts_generated: int,
    db_path: Optional[str] = None,
) -> None:
    """Records an ingestion batch record."""
    conn = get_db_connection(db_path)
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO ingestion_batches
        (batch_id, filename, total_lines, valid_events, malformed_lines, alerts_generated, ingested_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """,
        (
            batch_id,
            filename,
            total_lines,
            valid_events,
            malformed_lines,
            alerts_generated,
            now,
        ),
    )
    conn.commit()
    conn.close()


def insert_normalized_logs(
    logs: List[Dict[str, Any]], batch_id: str, db_path: Optional[str] = None
) -> None:
    """Bulk inserts normalized security log events."""
    if not logs:
        return
    conn = get_db_connection(db_path)
    cursor = conn.cursor()
    now = datetime.now(timezone.utc).isoformat()

    rows = []
    for event in logs:
        rows.append(
            (
                batch_id,
                event.get("timestamp", now),
                event.get("username", "UNKNOWN"),
                event.get("source_ip", "UNKNOWN"),
                event.get("event_type", "UNKNOWN"),
                event.get("outcome", "UNKNOWN"),
                event.get("details", ""),
                json.dumps(event.get("raw", {})),
                now,
            )
        )

    cursor.executemany(
        """
        INSERT INTO ingested_logs
        (batch_id, timestamp, username, source_ip, event_type, outcome, details, raw_json, ingested_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """,
        rows,
    )
    conn.commit()
    conn.close()


def insert_alerts(
    alerts: List[Dict[str, Any]], batch_id: Optional[str] = None, db_path: Optional[str] = None
) -> List[int]:
    """Inserts generated alerts and returns their IDs."""
    if not alerts:
        return []
    conn = get_db_connection(db_path)
    cursor = conn.cursor()
    now = datetime.now(timezone.utc).isoformat()
    inserted_ids = []

    for alert in alerts:
        evidence_str = (
            json.dumps(alert.get("evidence", []))
            if isinstance(alert.get("evidence"), (list, dict))
            else str(alert.get("evidence", "[]"))
        )
        cursor.execute(
            """
            INSERT INTO alerts
            (batch_id, rule_id, rule_name, severity, timestamp, source_ip, username,
             explanation, evidence_json, recommended_steps, status, resolution, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'NEW', 'Unresolved', ?, ?)
        """,
            (
                batch_id,
                alert["rule_id"],
                alert["rule_name"],
                alert["severity"],
                alert.get("timestamp", now),
                alert.get("source_ip", "N/A"),
                alert.get("username", "N/A"),
                alert["explanation"],
                evidence_str,
                alert.get("recommended_steps", ""),
                now,
                now,
            ),
        )
        inserted_ids.append(cursor.lastrowid)

    conn.commit()
    conn.close()
    return inserted_ids


def get_alerts(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    rule_id: Optional[str] = None,
    search: Optional[str] = None,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Retrieves alerts with optional filtering."""
    conn = get_db_connection(db_path)
    cursor = conn.cursor()

    query = "SELECT * FROM alerts WHERE 1=1"
    params: List[Any] = []

    if status and status.upper() != "ALL":
        query += " AND status = ?"
        params.append(status.upper())

    if severity and severity.upper() != "ALL":
        query += " AND severity = ?"
        params.append(severity.upper())

    if rule_id and rule_id.upper() != "ALL":
        query += " AND rule_id = ?"
        params.append(rule_id.upper())

    if search:
        search_pattern = f"%{search.strip()}%"
        query += " AND (username LIKE ? OR source_ip LIKE ? OR explanation LIKE ? OR rule_name LIKE ?)"
        params.extend([search_pattern, search_pattern, search_pattern, search_pattern])

    query += " ORDER BY id DESC"
    cursor.execute(query, params)
    rows = cursor.fetchall()
    conn.close()

    alerts = []
    for row in rows:
        alert_dict = dict(row)
        try:
            alert_dict["evidence"] = json.loads(alert_dict.get("evidence_json") or "[]")
        except (json.JSONDecodeError, TypeError):
            alert_dict["evidence"] = []
        alerts.append(alert_dict)
    return alerts


def get_alert_by_id(alert_id: int, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Retrieves a single alert along with its investigation notes."""
    conn = get_db_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return None

    alert = dict(row)
    try:
        alert["evidence"] = json.loads(alert.get("evidence_json") or "[]")
    except (json.JSONDecodeError, TypeError):
        alert["evidence"] = []

    cursor.execute(
        "SELECT id, author, note, created_at FROM alert_notes WHERE alert_id = ? ORDER BY id ASC",
        (alert_id,),
    )
    alert["notes"] = [dict(n) for n in cursor.fetchall()]
    conn.close()
    return alert


def update_alert_status(
    alert_id: int,
    status: str,
    resolution: Optional[str] = None,
    note: Optional[str] = None,
    author: str = "SOC Analyst",
    db_path: Optional[str] = None,
) -> bool:
    """Updates an alert's status and adds an audit note."""
    conn = get_db_connection(db_path)
    cursor = conn.cursor()
    now = datetime.now(timezone.utc).isoformat()

    valid_statuses = {"NEW", "INVESTIGATING", "CLOSED"}
    clean_status = status.upper().strip()
    if clean_status not in valid_statuses:
        conn.close()
        raise ValueError(f"Invalid alert status: {status}. Allowed: {valid_statuses}")

    update_fields = ["status = ?", "updated_at = ?"]
    params: List[Any] = [clean_status, now]

    if resolution:
        update_fields.append("resolution = ?")
        params.append(resolution)

    params.append(alert_id)
    cursor.execute(f"UPDATE alerts SET {', '.join(update_fields)} WHERE id = ?", params)

    if cursor.rowcount == 0:
        conn.close()
        return False

    if note and note.strip():
        cursor.execute(
            "INSERT INTO alert_notes (alert_id, author, note, created_at) VALUES (?, ?, ?, ?)",
            (alert_id, author, note.strip(), now),
        )

    conn.commit()
    conn.close()
    return True


def add_alert_note(
    alert_id: int, note: str, author: str = "SOC Analyst", db_path: Optional[str] = None
) -> int:
    """Appends an analyst note to an alert."""
    conn = get_db_connection(db_path)
    cursor = conn.cursor()
    now = datetime.now(timezone.utc).isoformat()
    cursor.execute(
        "INSERT INTO alert_notes (alert_id, author, note, created_at) VALUES (?, ?, ?, ?)",
        (alert_id, author, note.strip(), now),
    )
    cursor.execute("UPDATE alerts SET updated_at = ? WHERE id = ?", (now, alert_id))
    conn.commit()
    note_id = cursor.lastrowid
    conn.close()
    return note_id


def get_dashboard_metrics(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Calculates summary statistics for dashboard display."""
    conn = get_db_connection(db_path)
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM alerts")
    total_alerts = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM alerts WHERE status = 'NEW'")
    new_alerts = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM alerts WHERE status = 'INVESTIGATING'")
    investigating_alerts = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM alerts WHERE status = 'CLOSED'")
    closed_alerts = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'CRITICAL'")
    critical_alerts = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'HIGH'")
    high_alerts = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM ingested_logs")
    total_logs = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM ingestion_batches")
    total_batches = cursor.fetchone()[0]

    # Recent batches
    cursor.execute(
        "SELECT batch_id, filename, valid_events, malformed_lines, alerts_generated, ingested_at FROM ingestion_batches ORDER BY id DESC LIMIT 5"
    )
    recent_batches = [dict(r) for r in cursor.fetchall()]

    conn.close()
    return {
        "total_alerts": total_alerts,
        "new_alerts": new_alerts,
        "investigating_alerts": investigating_alerts,
        "closed_alerts": closed_alerts,
        "critical_alerts": critical_alerts,
        "high_alerts": high_alerts,
        "total_logs": total_logs,
        "total_batches": total_batches,
        "recent_batches": recent_batches,
    }


def get_all_logs(
    limit: int = 100,
    search: Optional[str] = None,
    outcome: Optional[str] = None,
    batch_id: Optional[str] = None,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Retrieves ingested log events for raw investigation."""
    conn = get_db_connection(db_path)
    cursor = conn.cursor()

    query = "SELECT * FROM ingested_logs WHERE 1=1"
    params: List[Any] = []

    if batch_id:
        query += " AND batch_id = ?"
        params.append(batch_id)

    if outcome and outcome.upper() != "ALL":
        query += " AND outcome = ?"
        params.append(outcome.upper())

    if search:
        search_pattern = f"%{search.strip()}%"
        query += " AND (username LIKE ? OR source_ip LIKE ? OR event_type LIKE ? OR details LIKE ?)"
        params.extend([search_pattern, search_pattern, search_pattern, search_pattern])

    query += " ORDER BY timestamp DESC LIMIT ?"
    params.append(limit)

    cursor.execute(query, params)
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]


def reset_database(db_path: Optional[str] = None) -> None:
    """Clears all alerts, notes, logs, and batches while preserving default rules."""
    conn = get_db_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM alert_notes")
    cursor.execute("DELETE FROM alerts")
    cursor.execute("DELETE FROM ingested_logs")
    cursor.execute("DELETE FROM ingestion_batches")
    conn.commit()
    conn.close()
