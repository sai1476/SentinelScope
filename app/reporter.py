"""
Incident report generation module for SentinelScope.
Exports investigation findings and alert metrics into CSV or styled HTML documents.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Any, Dict, List


def generate_csv_report(alerts: List[Dict[str, Any]]) -> str:
    """Exports a list of alerts into a standard CSV string."""
    output = io.StringIO()
    fieldnames = [
        "alert_id",
        "rule_id",
        "rule_name",
        "severity",
        "status",
        "resolution",
        "timestamp",
        "username",
        "source_ip",
        "explanation",
        "evidence_event_count",
        "recommended_steps",
        "created_at",
        "updated_at",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()

    for a in alerts:
        ev = a.get("evidence", [])
        if isinstance(ev, str):
            try:
                ev = json.loads(ev)
            except Exception:
                ev = []
        writer.writerow(
            {
                "alert_id": a.get("id"),
                "rule_id": a.get("rule_id"),
                "rule_name": a.get("rule_name"),
                "severity": a.get("severity"),
                "status": a.get("status"),
                "resolution": a.get("resolution", "Unresolved"),
                "timestamp": a.get("timestamp"),
                "username": a.get("username"),
                "source_ip": a.get("source_ip"),
                "explanation": a.get("explanation"),
                "evidence_event_count": len(ev) if isinstance(ev, list) else 0,
                "recommended_steps": a.get("recommended_steps", "").replace("\n", " | "),
                "created_at": a.get("created_at"),
                "updated_at": a.get("updated_at"),
            }
        )

    return output.getvalue()


def generate_html_report(
    alerts: List[Dict[str, Any]],
    metrics: Dict[str, Any],
    report_title: str = "SentinelScope SOC Incident Investigation Report",
) -> str:
    """
    Renders a self-contained, print-friendly HTML incident report.
    Includes executive statistics, alert breakdown, evidence timelines, and remediation steps.
    """
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # Severity counts
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    status_counts = {"NEW": 0, "INVESTIGATING": 0, "CLOSED": 0}

    for a in alerts:
        s = a.get("severity", "MEDIUM").upper()
        sev_counts[s] = sev_counts.get(s, 0) + 1
        st = a.get("status", "NEW").upper()
        status_counts[st] = status_counts.get(st, 0) + 1

    alerts_rows_html = ""
    for a in alerts:
        aid = a.get("id")
        sev = a.get("severity", "MEDIUM")
        status = a.get("status", "NEW")
        resolution = a.get("resolution", "Unresolved")
        rule_name = a.get("rule_name")
        rule_id = a.get("rule_id")
        username = a.get("username")
        source_ip = a.get("source_ip")
        ts = a.get("timestamp")
        expl = a.get("explanation")
        steps = a.get("recommended_steps", "")
        evidence = a.get("evidence", [])
        if isinstance(evidence, str):
            try:
                evidence = json.loads(evidence)
            except Exception:
                evidence = []

        sev_class = {
            "CRITICAL": "badge-critical",
            "HIGH": "badge-high",
            "MEDIUM": "badge-medium",
            "LOW": "badge-low",
        }.get(sev, "badge-medium")

        status_class = {
            "NEW": "badge-new",
            "INVESTIGATING": "badge-investigating",
            "CLOSED": "badge-closed",
        }.get(status, "badge-new")

        # Format evidence table
        evidence_html = ""
        if isinstance(evidence, list) and evidence:
            ev_rows = ""
            for item in evidence:
                ev_rows += f"""
                <tr>
                    <td style="font-family: monospace; font-size: 11px;">{item.get('timestamp', 'N/A')}</td>
                    <td><strong>{item.get('username', 'N/A')}</strong></td>
                    <td style="font-family: monospace;">{item.get('source_ip', 'N/A')}</td>
                    <td><span class="outcome-{item.get('outcome', 'UNKNOWN').lower()}">{item.get('outcome', 'N/A')}</span></td>
                    <td style="font-size: 11px;">{item.get('details', '')}</td>
                </tr>
                """
            evidence_html = f"""
            <div style="margin-top: 10px;">
                <div style="font-size: 12px; font-weight: bold; color: #475569; margin-bottom: 4px;">Supporting Evidence Events ({len(evidence)}):</div>
                <table class="report-subtable">
                    <thead>
                        <tr>
                            <th>Timestamp</th>
                            <th>User</th>
                            <th>Source IP</th>
                            <th>Outcome</th>
                            <th>Details</th>
                        </tr>
                    </thead>
                    <tbody>
                        {ev_rows}
                    </tbody>
                </table>
            </div>
            """

        formatted_steps = "<br>".join(steps.splitlines()) if steps else "None specified."

        alerts_rows_html += f"""
        <div class="incident-card">
            <div class="card-header">
                <div class="header-left">
                    <span class="badge {sev_class}">{sev}</span>
                    <span class="badge {status_class}">{status}</span>
                    <span class="incident-id">#{aid}</span>
                    <strong>{rule_name}</strong>
                    <span class="rule-id">({rule_id})</span>
                </div>
                <div class="header-right">
                    <span>Resolution: <strong>{resolution}</strong></span> |
                    <span>Time: <code>{ts}</code></span>
                </div>
            </div>
            <div class="card-body">
                <div class="meta-grid">
                    <div><strong>Target Account:</strong> <code>{username}</code></div>
                    <div><strong>Source IP:</strong> <code>{source_ip}</code></div>
                </div>
                <div class="explanation-box">
                    <strong>Detection Reasoning:</strong> {expl}
                </div>
                <div class="remediation-box">
                    <strong>Recommended Next Steps:</strong><br>
                    {formatted_steps}
                </div>
                {evidence_html}
            </div>
        </div>
        """

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{report_title}</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background-color: #f8fafc;
            color: #0f172a;
            margin: 0;
            padding: 30px;
            font-size: 13px;
            line-height: 1.5;
        }}
        .container {{
            max-width: 1050px;
            margin: 0 auto;
            background: #ffffff;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.1);
        }}
        .report-header {{
            border-bottom: 2px solid #e2e8f0;
            padding-bottom: 15px;
            margin-bottom: 25px;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        .report-title {{
            margin: 0;
            font-size: 22px;
            color: #0284c7;
        }}
        .report-meta {{
            font-size: 12px;
            color: #64748b;
        }}
        .kpi-grid {{
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 12px;
            margin-bottom: 25px;
        }}
        .kpi-card {{
            background: #f1f5f9;
            padding: 12px;
            border-radius: 6px;
            border-left: 4px solid #0284c7;
        }}
        .kpi-card.critical {{ border-left-color: #dc2626; }}
        .kpi-card.high {{ border-left-color: #ea580c; }}
        .kpi-card.medium {{ border-left-color: #d97706; }}
        .kpi-value {{
            font-size: 22px;
            font-weight: 700;
            color: #0f172a;
        }}
        .kpi-label {{
            font-size: 11px;
            text-transform: uppercase;
            color: #64748b;
            font-weight: 600;
        }}
        .incident-card {{
            border: 1px solid #e2e8f0;
            border-radius: 6px;
            margin-bottom: 20px;
            overflow: hidden;
            background: #ffffff;
        }}
        .card-header {{
            background: #f8fafc;
            border-bottom: 1px solid #e2e8f0;
            padding: 10px 14px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            font-size: 13px;
        }}
        .card-body {{
            padding: 14px;
        }}
        .badge {{
            display: inline-block;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 0.5px;
            margin-right: 6px;
        }}
        .badge-critical {{ background: #fef2f2; color: #991b1b; border: 1px solid #fecaca; }}
        .badge-high {{ background: #fff7ed; color: #9a3412; border: 1px solid #fed7aa; }}
        .badge-medium {{ background: #fffbeb; color: #92400e; border: 1px solid #fde68a; }}
        .badge-low {{ background: #f0fdf4; color: #166534; border: 1px solid #bbf7d0; }}
        .badge-new {{ background: #eff6ff; color: #1e40af; }}
        .badge-investigating {{ background: #fef3c7; color: #92400e; }}
        .badge-closed {{ background: #f1f5f9; color: #475569; }}
        .meta-grid {{
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 10px;
            margin-bottom: 10px;
            background: #f8fafc;
            padding: 8px 12px;
            border-radius: 4px;
        }}
        .explanation-box {{
            background: #f8fafc;
            border-left: 3px solid #3b82f6;
            padding: 8px 12px;
            margin-bottom: 10px;
            font-size: 12px;
        }}
        .remediation-box {{
            background: #f0fdf4;
            border-left: 3px solid #16a34a;
            padding: 8px 12px;
            margin-bottom: 10px;
            font-size: 12px;
        }}
        .report-subtable {{
            width: 100%;
            border-collapse: collapse;
            font-size: 11px;
            margin-top: 6px;
        }}
        .report-subtable th, .report-subtable td {{
            border: 1px solid #e2e8f0;
            padding: 6px 8px;
            text-align: left;
        }}
        .report-subtable th {{
            background: #f1f5f9;
            color: #475569;
        }}
        .outcome-success {{ color: #16a34a; font-weight: bold; }}
        .outcome-failure {{ color: #dc2626; font-weight: bold; }}
        .print-btn {{
            background: #0284c7;
            color: white;
            border: none;
            padding: 8px 14px;
            border-radius: 4px;
            cursor: pointer;
            font-weight: 600;
        }}
        @media print {{
            body {{ padding: 0; background: white; }}
            .container {{ box-shadow: none; border-radius: 0; }}
            .print-btn {{ display: none; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="report-header">
            <div>
                <h1 class="report-title">SentinelScope Incident Investigation Report</h1>
                <div class="report-meta">Automated Security Log Analysis & Detection Report | Generated {generated_at}</div>
            </div>
            <div>
                <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
            </div>
        </div>

        <div class="kpi-grid">
            <div class="kpi-card">
                <div class="kpi-value">{len(alerts)}</div>
                <div class="kpi-label">Total Alerts</div>
            </div>
            <div class="kpi-card critical">
                <div class="kpi-value">{sev_counts.get('CRITICAL', 0)}</div>
                <div class="kpi-label">Critical Incidents</div>
            </div>
            <div class="kpi-card high">
                <div class="kpi-value">{sev_counts.get('HIGH', 0)}</div>
                <div class="kpi-label">High Severity</div>
            </div>
            <div class="kpi-card medium">
                <div class="kpi-value">{sev_counts.get('MEDIUM', 0)}</div>
                <div class="kpi-label">Medium Severity</div>
            </div>
        </div>

        <h2 style="font-size: 16px; margin-top: 25px; margin-bottom: 12px; color: #334155; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px;">
            Detailed Incident Findings & Remediation Plans
        </h2>

        {alerts_rows_html if alerts_rows_html else '<p style="color: #64748b;">No alerts found for this investigation query.</p>'}

        <div style="margin-top: 35px; border-top: 1px solid #e2e8f0; padding-top: 10px; font-size: 11px; color: #94a3b8; text-align: center;">
            SentinelScope Mini-SOC &bull; Evidence-based Explainable Detection &bull; Educational Portfolio Project
        </div>
    </div>
</body>
</html>
"""
    return html
