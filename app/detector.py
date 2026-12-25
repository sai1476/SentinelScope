"""
Detection engine for SentinelScope.
Implements rule-based, explainable SOC alert detection with configurable thresholds.
Supports sliding time-window correlations and evidence capture.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from dateutil import parser as date_parser


def _parse_ts(ts_val: Any) -> datetime:
    """Helper to convert timestamp to timezone-aware UTC datetime."""
    if isinstance(ts_val, datetime):
        return ts_val if ts_val.tzinfo else ts_val.replace(tzinfo=timezone.utc)
    try:
        dt = date_parser.parse(str(ts_val))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


class DetectionEngine:
    """
    Evaluates normalized security events against active detection rules.
    Produces structured, evidence-backed alerts.
    """

    def __init__(self, rules_config: Optional[Dict[str, Dict[str, Any]]] = None):
        self.rules_config = rules_config or {}

    def _is_login_event(self, event: Dict[str, Any]) -> bool:
        """Determines if an event represents an authentication/login attempt."""
        etype = str(event.get("event_type", "")).upper()
        return any(k in etype for k in ("LOGIN", "AUTH", "SIGNIN", "LOGON", "CREDENTIAL"))

    def detect_repeated_failed_logins_user(
        self, events: List[Dict[str, Any]], rule_cfg: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        RULE-001: Repeated Failed Logins targeting the same account.
        """
        if not rule_cfg.get("enabled", 1):
            return []

        threshold = int(rule_cfg.get("threshold_count", 5))
        window_minutes = int(rule_cfg.get("time_window_minutes", 10))
        severity = rule_cfg.get("severity", "MEDIUM")

        # Filter failed login events with valid user
        failed_logins = [
            e
            for e in events
            if self._is_login_event(e)
            and e.get("outcome") == "FAILURE"
            and e.get("username", "UNKNOWN") != "UNKNOWN"
        ]

        # Group by username
        by_user: Dict[str, List[Dict[str, Any]]] = {}
        for ev in failed_logins:
            by_user.setdefault(ev["username"], []).append(ev)

        alerts = []
        for username, user_events in by_user.items():
            user_events_sorted = sorted(user_events, key=lambda x: _parse_ts(x["timestamp"]))
            n = len(user_events_sorted)
            i = 0
            while i < n:
                window_start = _parse_ts(user_events_sorted[i]["timestamp"])
                window_end = window_start + timedelta(minutes=window_minutes)

                matching_cluster = [
                    ev
                    for ev in user_events_sorted[i:]
                    if _parse_ts(ev["timestamp"]) <= window_end
                ]

                if len(matching_cluster) >= threshold:
                    first_ts = _parse_ts(matching_cluster[0]["timestamp"])
                    last_ts = _parse_ts(matching_cluster[-1]["timestamp"])
                    span_minutes = round((last_ts - first_ts).total_seconds() / 60.0, 1)
                    src_ips = sorted(list({ev.get("source_ip", "UNKNOWN") for ev in matching_cluster}))

                    explanation = (
                        f"Detected {len(matching_cluster)} failed authentication attempts against account '{username}' "
                        f"within {span_minutes} minutes (Threshold: >= {threshold} in {window_minutes}m). "
                        f"Source IP(s): {', '.join(src_ips)}."
                    )

                    alert = {
                        "rule_id": "RULE-001",
                        "rule_name": rule_cfg.get("name", "Repeated Failed Logins (Single Account)"),
                        "severity": severity,
                        "timestamp": matching_cluster[-1]["timestamp"],
                        "source_ip": src_ips[0] if len(src_ips) == 1 else "MULTIPLE (" + ", ".join(src_ips[:3]) + ")",
                        "username": username,
                        "explanation": explanation,
                        "evidence": matching_cluster,
                        "recommended_steps": (
                            f"1. Check if account '{username}' is locked out by security policy.\n"
                            f"2. Inspect whether IP(s) {', '.join(src_ips)} belong to legitimate employees or an external attacker.\n"
                            f"3. Verify if step-up MFA or temporary password reset is warranted."
                        ),
                    }
                    alerts.append(alert)
                    # Advance past this cluster to avoid duplicated noisy alerts
                    i += len(matching_cluster)
                else:
                    i += 1

        return alerts

    def detect_repeated_failed_logins_ip(
        self, events: List[Dict[str, Any]], rule_cfg: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        RULE-002: Repeated Failed Logins originating from the same source IP.
        """
        if not rule_cfg.get("enabled", 1):
            return []

        threshold = int(rule_cfg.get("threshold_count", 5))
        window_minutes = int(rule_cfg.get("time_window_minutes", 10))
        severity = rule_cfg.get("severity", "HIGH")

        failed_logins = [
            e
            for e in events
            if self._is_login_event(e)
            and e.get("outcome") == "FAILURE"
            and e.get("source_ip", "UNKNOWN") not in ("UNKNOWN", "0.0.0.0", "127.0.0.1")
        ]

        by_ip: Dict[str, List[Dict[str, Any]]] = {}
        for ev in failed_logins:
            by_ip.setdefault(ev["source_ip"], []).append(ev)

        alerts = []
        for src_ip, ip_events in by_ip.items():
            ip_events_sorted = sorted(ip_events, key=lambda x: _parse_ts(x["timestamp"]))
            n = len(ip_events_sorted)
            i = 0
            while i < n:
                window_start = _parse_ts(ip_events_sorted[i]["timestamp"])
                window_end = window_start + timedelta(minutes=window_minutes)

                matching_cluster = [
                    ev
                    for ev in ip_events_sorted[i:]
                    if _parse_ts(ev["timestamp"]) <= window_end
                ]

                if len(matching_cluster) >= threshold:
                    first_ts = _parse_ts(matching_cluster[0]["timestamp"])
                    last_ts = _parse_ts(matching_cluster[-1]["timestamp"])
                    span_minutes = round((last_ts - first_ts).total_seconds() / 60.0, 1)
                    targeted_users = sorted(list({ev.get("username", "UNKNOWN") for ev in matching_cluster}))

                    explanation = (
                        f"Source IP {src_ip} generated {len(matching_cluster)} failed authentication attempts "
                        f"within {span_minutes} minutes targeting account(s): {', '.join(targeted_users[:5])} "
                        f"(Threshold: >= {threshold} in {window_minutes}m)."
                    )

                    alert = {
                        "rule_id": "RULE-002",
                        "rule_name": rule_cfg.get("name", "Repeated Failed Logins (Single Source IP)"),
                        "severity": severity,
                        "timestamp": matching_cluster[-1]["timestamp"],
                        "source_ip": src_ip,
                        "username": targeted_users[0] if len(targeted_users) == 1 else "MULTIPLE (" + ", ".join(targeted_users[:3]) + ")",
                        "explanation": explanation,
                        "evidence": matching_cluster,
                        "recommended_steps": (
                            f"1. Add source IP {src_ip} to perimeter firewall / WAF blocklist.\n"
                            f"2. Check Threat Intel / WHOIS for ASN reputation.\n"
                            f"3. Audit all targeted usernames for any anomalous successful authentications."
                        ),
                    }
                    alerts.append(alert)
                    i += len(matching_cluster)
                else:
                    i += 1

        return alerts

    def detect_successful_login_post_failed_burst(
        self, events: List[Dict[str, Any]], rule_cfg: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        RULE-003: Successful login following a burst of failed attempts for the same account.
        Indicates probable brute-force compromise or credential guessing success.
        """
        if not rule_cfg.get("enabled", 1):
            return []

        threshold = int(rule_cfg.get("threshold_count", 3))
        window_minutes = int(rule_cfg.get("time_window_minutes", 15))
        severity = rule_cfg.get("severity", "CRITICAL")

        # Sort all login events chronologically
        login_events = [
            e for e in events if self._is_login_event(e) and e.get("username", "UNKNOWN") != "UNKNOWN"
        ]
        login_events_sorted = sorted(login_events, key=lambda x: _parse_ts(x["timestamp"]))

        # Group by username
        by_user: Dict[str, List[Dict[str, Any]]] = {}
        for ev in login_events_sorted:
            by_user.setdefault(ev["username"], []).append(ev)

        alerts = []
        for username, user_events in by_user.items():
            for idx, ev in enumerate(user_events):
                if ev.get("outcome") == "SUCCESS":
                    succ_time = _parse_ts(ev["timestamp"])
                    window_start = succ_time - timedelta(minutes=window_minutes)

                    # Look at failed logins prior to this success within the time window
                    prior_failures = [
                        prev_ev
                        for prev_ev in user_events[:idx]
                        if prev_ev.get("outcome") == "FAILURE"
                        and window_start <= _parse_ts(prev_ev["timestamp"]) <= succ_time
                    ]

                    if len(prior_failures) >= threshold:
                        first_fail_time = _parse_ts(prior_failures[0]["timestamp"])
                        span_minutes = round((succ_time - first_fail_time).total_seconds() / 60.0, 1)
                        fail_ips = sorted(list({f.get("source_ip", "UNKNOWN") for f in prior_failures}))
                        succ_ip = ev.get("source_ip", "UNKNOWN")

                        explanation = (
                            f"Potential Account Compromise: User '{username}' had {len(prior_failures)} failed login attempts "
                            f"culminating in a SUCCESSFUL authentication at {ev.get('timestamp')} from IP {succ_ip} "
                            f"within {span_minutes} minutes (Threshold: >= {threshold} prior failures in {window_minutes}m)."
                        )

                        evidence_chain = prior_failures + [ev]
                        alert = {
                            "rule_id": "RULE-003",
                            "rule_name": rule_cfg.get(
                                "name", "Successful Login Post Failed Burst (Account Takeover)"
                            ),
                            "severity": severity,
                            "timestamp": ev.get("timestamp"),
                            "source_ip": succ_ip,
                            "username": username,
                            "explanation": explanation,
                            "evidence": evidence_chain,
                            "recommended_steps": (
                                f"1. CRITICAL: Immediately terminate active web/VPN sessions for '{username}'.\n"
                                f"2. Reset user password and revoke existing API keys / refresh tokens.\n"
                                f"3. Reach out to the employee out-of-band to confirm if they initiated the login from IP {succ_ip}.\n"
                                f"4. Review forensic logs for post-login actions (e.g. data export, admin privilege elevation)."
                            ),
                        }
                        alerts.append(alert)

        return alerts

    def detect_multi_account_spray(
        self, events: List[Dict[str, Any]], rule_cfg: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        RULE-004: Password spraying - single IP targeting multiple distinct accounts with failures.
        """
        if not rule_cfg.get("enabled", 1):
            return []

        distinct_acc_threshold = int(rule_cfg.get("threshold_count", 3))
        window_minutes = int(rule_cfg.get("time_window_minutes", 15))
        severity = rule_cfg.get("severity", "HIGH")

        failed_logins = [
            e
            for e in events
            if self._is_login_event(e)
            and e.get("outcome") == "FAILURE"
            and e.get("source_ip", "UNKNOWN") not in ("UNKNOWN", "0.0.0.0", "127.0.0.1")
            and e.get("username", "UNKNOWN") != "UNKNOWN"
        ]

        by_ip: Dict[str, List[Dict[str, Any]]] = {}
        for ev in failed_logins:
            by_ip.setdefault(ev["source_ip"], []).append(ev)

        alerts = []
        for src_ip, ip_events in by_ip.items():
            ip_events_sorted = sorted(ip_events, key=lambda x: _parse_ts(x["timestamp"]))
            n = len(ip_events_sorted)
            i = 0
            while i < n:
                window_start = _parse_ts(ip_events_sorted[i]["timestamp"])
                window_end = window_start + timedelta(minutes=window_minutes)

                matching_cluster = [
                    ev
                    for ev in ip_events_sorted[i:]
                    if _parse_ts(ev["timestamp"]) <= window_end
                ]

                distinct_users = sorted(list({ev["username"] for ev in matching_cluster}))

                if len(distinct_users) >= distinct_acc_threshold:
                    first_ts = _parse_ts(matching_cluster[0]["timestamp"])
                    last_ts = _parse_ts(matching_cluster[-1]["timestamp"])
                    span_minutes = round((last_ts - first_ts).total_seconds() / 60.0, 1)

                    explanation = (
                        f"Detected horizontal password spray attack from source IP {src_ip} targeting {len(distinct_users)} "
                        f"distinct accounts ({', '.join(distinct_users)}) across {len(matching_cluster)} failed attempts "
                        f"within {span_minutes} minutes (Threshold: >= {distinct_acc_threshold} distinct accounts in {window_minutes}m)."
                    )

                    alert = {
                        "rule_id": "RULE-004",
                        "rule_name": rule_cfg.get("name", "Multi-Account Password Spraying"),
                        "severity": severity,
                        "timestamp": matching_cluster[-1]["timestamp"],
                        "source_ip": src_ip,
                        "username": f"{len(distinct_users)} Users ({', '.join(distinct_users[:3])})",
                        "explanation": explanation,
                        "evidence": matching_cluster,
                        "recommended_steps": (
                            f"1. Block IP {src_ip} at ingress reverse proxy and edge router.\n"
                            f"2. Check if any attempts from {src_ip} succeeded on other internal services.\n"
                            f"3. Enforce CAPTCHA or smart lockout on the public identity provider."
                        ),
                    }
                    alerts.append(alert)
                    i += len(matching_cluster)
                else:
                    i += 1

        return alerts

    def detect_privilege_escalation(
        self, events: List[Dict[str, Any]], rule_cfg: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        RULE-005: Suspicious Privilege Escalation / Sensitive Admin Action.
        Fires when events explicitly depict role escalations, sudo grants, or security policy modification.
        """
        if not rule_cfg.get("enabled", 1):
            return []

        severity = rule_cfg.get("severity", "HIGH")
        sensitive_keywords = (
            "PRIVILEGE_ESCALATION",
            "ROLE_ASSIGNED_ADMIN",
            "SUDO_ROOT",
            "SECURITY_POLICY_MODIFIED",
            "PERMISSION_GRANT_ADMIN",
            "ADD_DOMAIN_ADMIN",
            "ELEVATION",
        )

        alerts = []
        for ev in events:
            etype = str(ev.get("event_type", "")).upper()
            details = str(ev.get("details", "")).upper()

            is_sensitive = any(kw in etype for kw in sensitive_keywords) or any(
                kw in details for kw in ("PRIVILEGE_ESCALATION", "GRANT_GLOBAL_ADMIN", "ADDED TO ADMINS", "SUDO SU")
            )

            if is_sensitive:
                username = ev.get("username", "UNKNOWN")
                source_ip = ev.get("source_ip", "UNKNOWN")
                ts = ev.get("timestamp", datetime.now(timezone.utc).isoformat())

                explanation = (
                    f"Suspicious high-privilege activity executed by user '{username}' from IP {source_ip}: "
                    f"Event '{ev.get('event_type')}' with details: '{ev.get('details')}'. "
                    f"Outcome: {ev.get('outcome')}."
                )

                alert = {
                    "rule_id": "RULE-005",
                    "rule_name": rule_cfg.get("name", "Suspicious Privilege Escalation / Sensitive Action"),
                    "severity": severity,
                    "timestamp": ts,
                    "source_ip": source_ip,
                    "username": username,
                    "explanation": explanation,
                    "evidence": [ev],
                    "recommended_steps": (
                        f"1. Check if user '{username}' has an approved change management / Jira ticket for this action.\n"
                        f"2. If unauthorized, immediately revoke granted administrative privileges.\n"
                        f"3. Suspend user credentials and initiate incident triage protocol."
                    ),
                }
                alerts.append(alert)

        return alerts

    def evaluate(
        self, events: List[Dict[str, Any]], custom_rules_config: Optional[Dict[str, Dict[str, Any]]] = None
    ) -> List[Dict[str, Any]]:
        """
        Executes all active rules against the provided normalized events.
        Returns a deduplicated list of alerts.
        """
        if not events:
            return []

        configs = custom_rules_config or self.rules_config

        def get_cfg(rule_id: str, default_name: str, default_thresh: int, default_win: int, default_sev: str):
            cfg = configs.get(rule_id, {})
            return {
                "rule_id": rule_id,
                "name": cfg.get("name", default_name),
                "enabled": cfg.get("enabled", 1),
                "threshold_count": cfg.get("threshold_count", default_thresh),
                "time_window_minutes": cfg.get("time_window_minutes", default_win),
                "severity": cfg.get("severity", default_sev),
            }

        rule1_cfg = get_cfg("RULE-001", "Repeated Failed Logins (Single Account)", 5, 10, "MEDIUM")
        rule2_cfg = get_cfg("RULE-002", "Repeated Failed Logins (Single Source IP)", 5, 10, "HIGH")
        rule3_cfg = get_cfg("RULE-003", "Successful Login Post Failed Burst (Account Takeover)", 3, 15, "CRITICAL")
        rule4_cfg = get_cfg("RULE-004", "Multi-Account Password Spraying", 3, 15, "HIGH")
        rule5_cfg = get_cfg("RULE-005", "Suspicious Privilege Escalation / Sensitive Action", 1, 60, "HIGH")

        all_alerts: List[Dict[str, Any]] = []

        all_alerts.extend(self.detect_repeated_failed_logins_user(events, rule1_cfg))
        all_alerts.extend(self.detect_repeated_failed_logins_ip(events, rule2_cfg))
        all_alerts.extend(self.detect_successful_login_post_failed_burst(events, rule3_cfg))
        all_alerts.extend(self.detect_multi_account_spray(events, rule4_cfg))
        all_alerts.extend(self.detect_privilege_escalation(events, rule5_cfg))

        return all_alerts
