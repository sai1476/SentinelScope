"""
SentinelScope Web Routes and API Endpoints.
"""

from __future__ import annotations

import os
import uuid
from flask import (
    Blueprint,
    Response,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

from app.database import (
    add_alert_note,
    get_alert_by_id,
    get_alerts,
    get_all_logs,
    get_all_rules,
    get_dashboard_metrics,
    get_rule_config_map,
    insert_alerts,
    insert_normalized_logs,
    record_batch,
    reset_database,
    update_alert_status,
    update_rule_config,
)
from app.detector import DetectionEngine
from app.parser import parse_log_payload
from app.reporter import generate_csv_report, generate_html_report

bp = Blueprint("main", __name__)


def _get_db():
    return current_app.config["DATABASE"]


@bp.route("/")
def index():
    """Main SOC Dashboard."""
    db_path = _get_db()
    status_filter = request.args.get("status", "ALL")
    severity_filter = request.args.get("severity", "ALL")
    rule_filter = request.args.get("rule", "ALL")
    search_query = request.args.get("q", "")

    metrics = get_dashboard_metrics(db_path)
    alerts = get_alerts(
        status=status_filter,
        severity=severity_filter,
        rule_id=rule_filter,
        search=search_query,
        db_path=db_path,
    )
    rules = get_all_rules(db_path)

    # Check available sample files in sample_logs/
    sample_dir = os.path.join(current_app.root_path, "..", "sample_logs")
    sample_files = []
    if os.path.isdir(sample_dir):
        for f in sorted(os.listdir(sample_dir)):
            if f.endswith((".json", ".csv", ".log")):
                sample_files.append(f)

    return render_template(
        "index.html",
        metrics=metrics,
        alerts=alerts,
        rules=rules,
        status_filter=status_filter,
        severity_filter=severity_filter,
        rule_filter=rule_filter,
        search_query=search_query,
        sample_files=sample_files,
    )


@bp.route("/upload", methods=["POST"])
def upload():
    """Handles file uploads or sample log loads."""
    db_path = _get_db()
    batch_id = str(uuid.uuid4())[:8]

    # Check if a built-in demo sample was selected
    sample_filename = request.form.get("sample_file")
    if sample_filename:
        sample_path = os.path.join(current_app.root_path, "..", "sample_logs", sample_filename)
        if not os.path.isfile(sample_path):
            flash(f"Sample file '{sample_filename}' not found.", "error")
            return redirect(url_for("main.index"))
        with open(sample_path, "rb") as f:
            file_bytes = f.read()
        filename = sample_filename
    else:
        # Standard file upload
        if "log_file" not in request.files:
            flash("No file part provided in request.", "error")
            return redirect(url_for("main.index"))

        uploaded_file = request.files["log_file"]
        if uploaded_file.filename == "":
            flash("No file selected.", "error")
            return redirect(url_for("main.index"))

        filename = uploaded_file.filename
        file_bytes = uploaded_file.read()

    # Parse and normalize payload
    events, total_records, malformed_count, warnings = parse_log_payload(file_bytes, filename)

    if not events and malformed_count == 0:
        flash(f"Uploaded file '{filename}' was empty or could not be read.", "warning")
        return redirect(url_for("main.index"))

    # 1. Record ingestion batch first (to satisfy FOREIGN KEY constraint)
    record_batch(
        batch_id=batch_id,
        filename=filename,
        total_lines=total_records,
        valid_events=len(events),
        malformed_lines=malformed_count,
        alerts_generated=0,
        db_path=db_path,
    )

    # 2. Ingest normalized events into SQLite
    insert_normalized_logs(events, batch_id=batch_id, db_path=db_path)

    # 3. Run detection rules
    rule_configs = get_rule_config_map(db_path)
    engine = DetectionEngine(rules_config=rule_configs)
    detected_alerts = engine.evaluate(events, custom_rules_config=rule_configs)

    # 4. Save alerts
    inserted_alert_ids = insert_alerts(detected_alerts, batch_id=batch_id, db_path=db_path)

    # 5. Update batch alert count
    conn = _get_db()
    from app.database import get_db_connection
    with get_db_connection(conn) as db_conn:
        db_conn.execute("UPDATE ingestion_batches SET alerts_generated = ? WHERE batch_id = ?", (len(inserted_alert_ids), batch_id))
        db_conn.commit()

    msg = (
        f"Processed '{filename}': {len(events)} valid events normalized ({malformed_count} malformed/skipped). "
        f"Generated {len(inserted_alert_ids)} alert(s)."
    )
    if warnings and malformed_count > 0:
        flash(f"{msg} Note: Encountered {len(warnings)} parser warning(s).", "warning")
    else:
        flash(msg, "success")

    return redirect(url_for("main.index"))


@bp.route("/alerts/<int:alert_id>")
def alert_detail(alert_id: int):
    """Investigation deep dive for a single alert."""
    db_path = _get_db()
    alert = get_alert_by_id(alert_id, db_path=db_path)
    if not alert:
        flash(f"Alert #{alert_id} not found.", "error")
        return redirect(url_for("main.index"))

    return render_template("alert_detail.html", alert=alert)


@bp.route("/alerts/<int:alert_id>/status", methods=["POST"])
def update_status(alert_id: int):
    """Updates status, resolution, and appends analyst notes."""
    db_path = _get_db()
    is_json = request.is_json

    if is_json:
        data = request.get_json() or {}
        status = data.get("status")
        resolution = data.get("resolution")
        note = data.get("note")
        author = data.get("author", "SOC Analyst")
    else:
        status = request.form.get("status")
        resolution = request.form.get("resolution")
        note = request.form.get("note")
        author = request.form.get("author", "SOC Analyst")

    if not status:
        if is_json:
            return jsonify({"success": False, "error": "Status is required"}), 400
        flash("Status is required.", "error")
        return redirect(url_for("main.alert_detail", alert_id=alert_id))

    try:
        success = update_alert_status(
            alert_id=alert_id,
            status=status,
            resolution=resolution,
            note=note,
            author=author,
            db_path=db_path,
        )
        if not success:
            if is_json:
                return jsonify({"success": False, "error": "Alert not found"}), 404
            flash(f"Alert #{alert_id} could not be updated.", "error")
            return redirect(url_for("main.index"))

        if is_json:
            return jsonify({"success": True, "alert_id": alert_id, "status": status.upper()})

        flash(f"Alert #{alert_id} status updated to {status.upper()}.", "success")
        return redirect(url_for("main.alert_detail", alert_id=alert_id))

    except Exception as e:
        if is_json:
            return jsonify({"success": False, "error": str(e)}), 400
        flash(f"Error updating alert: {str(e)}", "error")
        return redirect(url_for("main.alert_detail", alert_id=alert_id))


@bp.route("/alerts/<int:alert_id>/notes", methods=["POST"])
def add_note(alert_id: int):
    """Adds a standalone analyst note to an alert."""
    db_path = _get_db()
    note = request.form.get("note", "").strip()
    author = request.form.get("author", "SOC Analyst").strip()

    if not note:
        flash("Note content cannot be empty.", "warning")
        return redirect(url_for("main.alert_detail", alert_id=alert_id))

    add_alert_note(alert_id, note, author=author, db_path=db_path)
    flash("Analyst investigation note recorded.", "success")
    return redirect(url_for("main.alert_detail", alert_id=alert_id))


@bp.route("/logs")
def view_logs():
    """Browse ingested forensic logs."""
    db_path = _get_db()
    search = request.args.get("q", "")
    outcome = request.args.get("outcome", "ALL")
    batch_id = request.args.get("batch_id", "")
    limit = int(request.args.get("limit", 150))

    logs = get_all_logs(limit=limit, search=search, outcome=outcome, batch_id=batch_id, db_path=db_path)
    return render_template(
        "logs.html",
        logs=logs,
        search=search,
        outcome=outcome,
        batch_id=batch_id,
        limit=limit,
    )


@bp.route("/rules", methods=["GET", "POST"])
def manage_rules():
    """View and update configurable detection rules."""
    db_path = _get_db()

    if request.method == "POST":
        rule_id = request.form.get("rule_id")
        enabled = "enabled" in request.form
        threshold_count = int(request.form.get("threshold_count", 5))
        time_window_minutes = int(request.form.get("time_window_minutes", 10))
        severity = request.form.get("severity", "MEDIUM")

        success = update_rule_config(
            rule_id=rule_id,
            enabled=enabled,
            threshold_count=threshold_count,
            time_window_minutes=time_window_minutes,
            severity=severity,
            db_path=db_path,
        )
        if success:
            flash(f"Rule {rule_id} configuration updated successfully.", "success")
        else:
            flash(f"Failed to update rule {rule_id}.", "error")

        return redirect(url_for("main.manage_rules"))

    rules = get_all_rules(db_path)
    return render_template("rules.html", rules=rules)


@bp.route("/export/csv")
def export_csv():
    """Generates and downloads a CSV incident report."""
    db_path = _get_db()
    alerts = get_alerts(db_path=db_path)
    csv_data = generate_csv_report(alerts)
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=sentinelscope_alerts.csv"},
    )


@bp.route("/export/html")
def export_html():
    """Generates a standalone printable HTML incident report."""
    db_path = _get_db()
    alerts = get_alerts(db_path=db_path)
    metrics = get_dashboard_metrics(db_path)
    html_content = generate_html_report(alerts, metrics)
    return Response(html_content, mimetype="text/html")


@bp.route("/reset", methods=["POST"])
def reset():
    """Clears alerts, notes, and logs for demo purposes."""
    db_path = _get_db()
    reset_database(db_path)
    flash("Database reset: All alerts, batches, and ingested logs cleared.", "info")
    return redirect(url_for("main.index"))
