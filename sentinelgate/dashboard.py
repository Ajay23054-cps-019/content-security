"""
SentinelGate - Dashboard Backend (Flask)
Serves the monitoring dashboard, DLP simulation API, employee agent ingestion,
policy configuration, and compliance export endpoints.
"""

import csv
import io
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from flask import Flask, jsonify, make_response, request, send_from_directory
from alert_logger import (
    clear_alerts,
    get_agents,
    get_recent_alerts,
    get_stats,
    log_alert,
    record_agent_apps,
    record_agent_heartbeat,
)
from detection_engine import DetectionEngine
from policy_engine import PolicyEngine

app = Flask(__name__, static_folder="static", template_folder="templates")

detection_engine = DetectionEngine()
policy_engine = PolicyEngine()


def _cors(response):
    """Add CORS headers so browser extensions and agents can call the API."""
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Agent-Token"
    return response


@app.after_request
def after_request(response):
    return _cors(response)


@app.route("/", methods=["GET"])
def index():
    return send_from_directory("templates", "dashboard.html")


@app.route("/api/<path:path>", methods=["OPTIONS"])
def options_handler(path):
    return make_response("", 204)


@app.route("/api/health", methods=["GET"])
def api_health():
    return jsonify({"status": "ok", "service": "SentinelGate", "version": "2.0"})


@app.route("/api/alerts", methods=["GET"])
def api_alerts():
    limit = request.args.get("limit", 100, type=int)
    action = request.args.get("action")
    severity = request.args.get("severity")
    search = request.args.get("q")
    alerts = get_recent_alerts(limit=limit, action=action, severity=severity, search=search)
    return jsonify(alerts)


@app.route("/api/stats", methods=["GET"])
def api_stats():
    return jsonify(get_stats())


@app.route("/api/clear", methods=["POST"])
def api_clear():
    clear_alerts()
    return jsonify({"status": "cleared"})


@app.route("/api/simulate", methods=["POST"])
def api_simulate():
    """Scan a payload through the full DLP pipeline. Called by dashboard & Chrome extension."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid JSON body"}), 400

    payload = body.get("payload", "")
    if not isinstance(payload, str):
        payload = str(payload)
    source_app = body.get("source_app", "Simulator")
    destination = body.get("destination", "api.external.com")

    scan_result = detection_engine.scan(payload)
    decision = policy_engine.evaluate(scan_result, destination)
    sanitized = detection_engine.sanitize(payload, scan_result)

    log_alert(
        source_app=source_app,
        destination=destination,
        action=decision.action,
        highest_severity=scan_result.highest_severity,
        detections=scan_result.detections,
        payload=payload,
        triggered_rules=decision.triggered_rules,
    )

    return jsonify({
        "action": decision.action,
        "reason": decision.reason,
        "triggered_rules": decision.triggered_rules,
        "sanitized_payload": sanitized,
        "detections": [
            {
                "data_type": d.data_type,
                "redacted_value": d.redacted_value,
                "severity": d.severity,
                "description": d.description,
            }
            for d in scan_result.detections
        ],
    })


@app.route("/api/ingest", methods=["POST"])
def api_ingest():
    """Ingest a DLP alert from an employee endpoint agent."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid JSON body"}), 400

    machine_name = body.get("machine_name", "Unknown")
    sender_ip = body.get("sender_ip", request.remote_addr or "Unknown")
    record_agent_heartbeat(machine_name, sender_ip)

    log_alert(
        source_app=body.get("source_app", "Endpoint Agent"),
        destination=body.get("destination", "Unknown"),
        action=body.get("action", "WARN"),
        highest_severity=body.get("highest_severity", "NONE"),
        detections=body.get("detections", []),
        payload=body.get("payload_preview", ""),
        triggered_rules=body.get("triggered_rules", []),
        machine_name=machine_name,
        sender_ip=sender_ip,
        timestamp=body.get("timestamp"),
    )
    return jsonify({"status": "ingested"})


@app.route("/api/ingest/apps", methods=["POST"])
def api_ingest_apps():
    """Ingest running application snapshot from an employee agent."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid JSON body"}), 400
    record_agent_apps(body.get("machine_name", "Unknown"), body.get("apps", []))
    return jsonify({"status": "ok"})


@app.route("/api/heartbeat", methods=["POST"])
def api_heartbeat():
    """Receive keepalive heartbeat from an employee agent."""
    body = request.get_json(silent=True) or {}
    machine_name = body.get("machine_name", "Unknown")
    record_agent_heartbeat(machine_name, request.remote_addr or "Unknown")
    return jsonify({"status": "ok"})


@app.route("/api/agents", methods=["GET"])
def api_agents():
    return jsonify(get_agents())


@app.route("/api/policy", methods=["GET", "POST"])
def api_policy():
    if request.method == "GET":
        return jsonify({
            "rules": policy_engine.get_rules(),
            "allowlist": policy_engine.get_allowlist(),
        })

    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid JSON body"}), 400

    if "rule_id" in body:
        updated = policy_engine.update_rule(
            body["rule_id"],
            enabled=body.get("enabled"),
            action=body.get("action"),
        )
        if not updated:
            return jsonify({"error": "Rule not found"}), 404

    if "allowlist" in body and isinstance(body["allowlist"], list):
        policy_engine.set_allowlist(body["allowlist"])

    return jsonify({
        "rules": policy_engine.get_rules(),
        "allowlist": policy_engine.get_allowlist(),
    })


@app.route("/api/export", methods=["GET"])
def api_export():
    fmt = request.args.get("format", "json").lower()
    alerts = get_recent_alerts(limit=500)

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["ID", "Timestamp", "Machine", "Source App", "Destination", "Action", "Severity", "Detections", "Triggered Rules"])
        for a in alerts:
            det_str = "; ".join(f"{d['data_type']} ({d['severity']})" for d in a.get("detections", []))
            rules_str = "; ".join(a.get("triggered_rules", []))
            writer.writerow([
                a["id"], a["timestamp"], a.get("machine_name", "Local"),
                a["source_app"], a["destination"], a["action"],
                a["highest_severity"], det_str, rules_str,
            ])
        resp = make_response(buf.getvalue())
        resp.headers["Content-Type"] = "text/csv; charset=utf-8"
        resp.headers["Content-Disposition"] = "attachment; filename=sentinelgate_alerts.csv"
        return resp

    resp = make_response(jsonify(alerts))
    resp.headers["Content-Disposition"] = "attachment; filename=sentinelgate_alerts.json"
    return resp


if __name__ == "__main__":
    print("[SentinelGate] Dashboard running at http://127.0.0.1:5000")
    app.run(host="0.0.0.0", port=5000, debug=False)
