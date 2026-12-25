# SentinelScope Synthetic Demonstration Datasets

These sample logs are synthetic, clearly labeled test datasets designed specifically for a 5-minute technical interview walkthrough or demonstration of SOC detection engineering concepts.

---

### File Inventory & Attack Scenarios

| File | Format | Scenario | Expected Alerts |
|---|---|---|---|
| `01_brute_force_single_ip.json` | JSON Array | **External Password Spray / IP Brute Force**<br>Attacker IP `198.51.100.44` executes 6 failed logins across 6 distinct user accounts within 4.5 minutes. | `RULE-002` (High: Repeated Failed Logins from Single Source IP)<br>`RULE-004` (High: Multi-Account Password Spraying) |
| `02_credential_stuffing_compromise.csv` | CSV | **Credential Stuffing & Account Takeover**<br>Account `sarah.connor` experiences 5 consecutive failures followed immediately by a successful authentication from IP `203.0.113.88`. | `RULE-001` (Medium: Repeated Failed Logins against Account)<br>`RULE-002` (High: Repeated Failed Logins from Single IP)<br>`RULE-003` (Critical: Successful Login Post Failed Burst) |
| `03_targeted_account_lockout.json` | JSON (custom field aliases: `time`, `account`, `src_ip`, `action`, `status`) | **Targeted Internal Account Brute Force**<br>Internal workstation `10.0.1.55` attempts 6 rapid Kerberos pre-auth attacks targeting `domain_admin`. | `RULE-001` (Medium: Repeated Failed Logins Single Account)<br>`RULE-002` (High: Repeated Failed Logins Single IP) |
| `04_suspicious_privilege_escalation.csv` | CSV | **Unauthorized Privilege Escalation**<br>User `contractor_temp` establishes a session and assigns the Azure AD `Global Administrators` role, then disables MFA policy. | `RULE-005` (High: Suspicious Privilege Escalation / Sensitive Action) |
| `05_benign_normal_traffic.json` | JSON Array | **Normal Enterprise Baseline Activity**<br>Daily employee logins with one routine mistyped password followed by a successful login. | **0 Alerts** (Verifies detection rules do not trigger false positives on normal activity) |
| `06_malformed_dirty_logs.csv` | CSV | **Resilience & Fault Tolerance Check**<br>Contains corrupt timestamps, blank rows, and missing attributes. | Verifies normalizer gracefully parses valid lines without throwing unhandled exceptions. |

---

### Demonstration Workflow (5 Minutes)

1. Open dashboard at `http://127.0.0.1:5000`.
2. Click **"Load Sample"** next to **"1. Multi-Target Password Spray"**.
3. Point out the explainable detection: Rule ID, target accounts, source IP, and evidence timeline.
4. Click **"Investigate"** on the alert: show the analyst triage controls (`NEW` &rarr; `INVESTIGATING` &rarr; `CLOSED`), resolution classification, and SOC next steps playbook.
5. Ingest `05_benign_normal_traffic.json` to prove that normal activity produces **zero false alarms**.
6. Export the investigation report via **"Incident Report"** (HTML printable view) or **"Export CSV"**.
