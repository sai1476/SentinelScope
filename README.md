# SentinelScope — Security Log Detection & Incident Investigation

A lightweight, explainable mini-SOC web application designed for cybersecurity fresher portfolio demonstrations and 5-minute technical interviews. 

SentinelScope ingests authentication and audit logs (CSV, JSON, NDJSON), normalizes varied schema conventions, evaluates events against explainable correlation rules, visualizes evidence-backed alerts, and supports full analyst incident triage with SQLite-backed case notes and downloadable reports.

---

## Architecture & Technology Stack

- **Backend:** Python 3.11+ / Flask application factory
- **Data Normalization:** Pure Python + Pandas & dateutil
- **Storage:** SQLite 3 (persistent local database with foreign keys, indexing, and cascade delete)
- **Frontend:** Semantic HTML5, CSS custom properties (dark-mode SOC terminal aesthetic), vanilla JavaScript (zero heavy JS frameworks, zero React)
- **Testing:** `pytest` (27 comprehensive automated tests covering parsing, detection rules, state transitions, and web routes)

```
SentinelScope/
├── app/
│   ├── __init__.py          # Flask application factory (create_app)
│   ├── database.py          # SQLite schema, queries, rule configs & migrations
│   ├── detector.py          # Rule engine & explainable correlation rules
│   ├── parser.py            # Log normalizer (CSV, JSON, NDJSON, alias mapping)
│   ├── reporter.py          # CSV & printable HTML incident report generators
│   ├── routes.py            # Flask endpoints (Dashboard, Triage, Upload, Rules)
│   ├── static/
│   │   ├── css/style.css    # High-contrast dark SOC dashboard styles
│   │   └── js/main.js       # Fast status triage AJAX & live filter search
│   └── templates/
│       ├── base.html        # Shared layout, SOC banner & navigation
│       ├── index.html       # Metrics KPI cards, log ingestion & alerts table
│       ├── alert_detail.html# Deep-dive triage view: reasoning, evidence, notes
│       ├── logs.html        # Forensic query repository for normalized logs
│       └── rules.html       # Configurable rule thresholds & toggles
├── data/                    # Persistent SQLite database (sentinelscope.db)
├── sample_logs/             # Labeled synthetic test datasets for demonstrations
│   ├── README.md
│   ├── 01_brute_force_single_ip.json
│   ├── 02_credential_stuffing_compromise.csv
│   ├── 03_targeted_account_lockout.json
│   ├── 04_suspicious_privilege_escalation.csv
│   ├── 05_benign_normal_traffic.json
│   └── 06_malformed_dirty_logs.csv
├── tests/
│   ├── test_database.py     # SQLite persistence & status transition tests
│   ├── test_detection.py    # Detection rule logic & benign zero-alert tests
│   ├── test_parser.py       # CSV/JSON normalization & error resilience tests
│   └── test_routes.py       # End-to-end web upload, triage & export tests
├── requirements.txt
├── .gitignore
├── run.py                   # Development server entry point
└── README.md
```

---

## Quick Start & Installation

### 1. Clone & Set Up Environment

```bash
cd SentinelScope

# Optional: Create a virtual environment
python -m venv venv
# On Windows:
.\venv\Scripts\activate
# On Linux/macOS:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Run Automated Tests

Verify test coverage and system stability:

```bash
python -m pytest -v
```

Expected result: **27 passed** in ~1.5 seconds.

### 3. Launch the Application

```bash
python run.py
```

The web application will start at:
```
http://127.0.0.1:5000
```

---

## Five-Minute Interview Demonstration Workflow

This workflow is optimized for demonstrating key SOC concepts to technical interviewers in 5 minutes:

```
[1. Load Demo Attack] ──> [2. Review Explainable Alert] ──> [3. Triage & Add Note] ──> [4. Prove Benign Baseline] ──> [5. Export Report]
```

1. **Open Dashboard (`/`)**:
   - Point out the KPI counters: Active Alerts, Critical/High Severities, In Triage, and Normalized Events.
2. **Ingest Attack Dataset (1-Click Demo Scenarios)**:
   - In the right-hand panel, click **"Load Sample"** next to **`2. Credential Stuffing & Compromise`** (`02_credential_stuffing_compromise.csv`).
   - The application ingests the events and triggers **`RULE-003: Successful Login Post Failed Burst (Account Takeover)`** (Critical severity).
3. **Inspect Evidence & Explainable Reasoning**:
   - Click **"Investigate &rarr;"** on Alert `#1`.
   - Show the interviewer the **Detection Reasoning** box: SentinelScope explains the mathematical criteria (5 failed logins followed immediately by a successful authentication within 4 minutes).
   - Scroll to the **Supporting Evidence Log Events** table to show the forensic timeline of preceding failures and the culminating successful login.
4. **Conduct Incident Triage & Record Case Notes**:
   - In the right-hand triage panel, change status from `NEW` &rarr; `INVESTIGATING` &rarr; `CLOSED`.
   - Set resolution to `True Positive - Malicious`.
   - Enter an analyst note: *"Confirmed external brute force attack from 203.0.113.88. Terminated active user session, reset password, and blocked IP on perimeter firewall."*
   - Click **"Update Incident Status"** and show the audit trail.
5. **Demonstrate Accuracy (Zero False Alerts on Benign Traffic)**:
   - Return to the dashboard and click **"Load Sample"** next to **`4. Benign Traffic Baseline`** (`05_benign_normal_traffic.json`).
   - Show that normal employee logins generate **0 alerts**, demonstrating baseline accuracy and lack of false positives.
6. **Download Incident Report**:
   - Click **"Incident Report"** in the top navigation bar to generate a printable, styled HTML investigation brief with KPI breakdown, remediation checklist, and evidence tables.

---

## Explainable Detection Rules

| Rule ID | Rule Name | Default Threshold | Severity | Detection Logic |
|---|---|---|---|---|
| **RULE-001** | Repeated Failed Logins (Single Account) | &ge; 5 failures in 10 min | MEDIUM | Flags high-frequency authentication failures targeting the same username. |
| **RULE-002** | Repeated Failed Logins (Single Source IP) | &ge; 5 failures in 10 min | HIGH | Detects aggressive brute force attempts originating from an identical source IP address. |
| **RULE-003** | Successful Login Post Failed Burst | &ge; 3 failures followed by success in 15 min | CRITICAL | Correlates failed attempts immediately followed by a successful login for the same account (account takeover / credential stuffing). |
| **RULE-004** | Multi-Account Password Spraying | &ge; 3 distinct user accounts in 15 min | HIGH | Flags a single source IP attempting logins across multiple distinct usernames to evade per-account lockouts. |
| **RULE-005** | Suspicious Privilege Escalation | 1 event | HIGH | Detects explicit administrative elevations (`PRIVILEGE_ESCALATION`, `GRANT_GLOBAL_ADMIN`, `SUDO_ROOT`). |

*All thresholds, time windows, severities, and rule states can be customized dynamically in the **Detection Rules** (`/rules`) tab.*

---

## Log Normalization & Resilient Parsing

SentinelScope accepts diverse log structures and normalizes them into a canonical schema:

- **Timestamp:** ISO 8601 UTC (handles ISO strings, Unix timestamps, standard datetime strings; defaults gracefully if missing).
- **Username:** Extracted via alias mappings (`user`, `username`, `account`, `actor`, `identity`).
- **Source IP:** Extracted via alias mappings (`source_ip`, `src_ip`, `client_ip`, `ip_address`).
- **Event Type:** Standardized uppercase identifier (`LOGIN`, `PRIVILEGE_ESCALATION`, `FILE_ACCESS`).
- **Outcome:** Canonical disposition (`SUCCESS`, `FAILURE`, `INFO`, `UNKNOWN`).
- **Details:** Preserves original message and raw key-value pairs.

---

## Synthetic Demonstration Datasets

Located in `sample_logs/`:

1. `01_brute_force_single_ip.json` &bull; External password spray attack (triggers `RULE-002` and `RULE-004`).
2. `02_credential_stuffing_compromise.csv` &bull; Failed burst + successful account breach (triggers `RULE-001`, `RULE-002`, `RULE-003`).
3. `03_targeted_account_lockout.json` &bull; Internal Kerberos pre-auth attack on `domain_admin` (triggers `RULE-001`, `RULE-002`).
4. `04_suspicious_privilege_escalation.csv` &bull; Unauthorized AD Global Admin elevation (triggers `RULE-005`).
5. `05_benign_normal_traffic.json` &bull; Normal enterprise operations (triggers **0 alerts**).
6. `06_malformed_dirty_logs.csv` &bull; Corrupt dates, blank rows, and unmapped fields to prove resilience.

---

## Screenshots to Capture for Portfolio

1. **Dashboard Overview (`/`)**: Shows KPI cards, 1-click sample loaders, and the active alert table with colored severity badges.
2. **Incident Deep Dive (`/alerts/<id>`)**: Highlights the Explainable Alert Reasoning box, recommended remediation checklist, and chronological evidence table.
3. **Case Triage & Audit Trail**: Demonstrates changing an incident status to `CLOSED`, setting resolution to `True Positive`, and viewing historical analyst notes.
4. **Configurable Detection Rules (`/rules`)**: Shows dynamic threshold and sliding time-window configuration.
5. **Printable Incident Report (`/export/html`)**: Shows the clean, executive-ready security report.

---

## Safety & Boundaries

- **Educational Mini-SOC:** SentinelScope is a local detection and forensic triage educational tool. It does **not** claim to provide real-time distributed SIEM monitoring, active packet sniffing, or enterprise agent management.
- **Evidence-Backed:** Detection is strictly rule-based and deterministic. No alerts or metrics are fabricated or hallucinated.
- **Privacy & Security:** All processing occurs locally on your machine. Logs are never sent to external cloud APIs or third-party services.

---

## Known Limitations & Future Roadmap

- **Log Volume:** SQLite is optimal for forensic batches up to ~100,000 events. For millions of daily streaming events, an enterprise pipeline (e.g. Kafka + ClickHouse/Elasticsearch) would be needed.
- **Stateless Batch Window:** Correlation operates within each ingested file/batch session rather than a real-time event streaming bus.
- **Authentication:** Authentication is intentionally omitted to keep local installation frictionless for fresher interviews. In a production deployment, OAuth2 / OIDC SSO would be required.
