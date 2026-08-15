"""
SentinelGate - Dashboard Backend (Flask)
Serves the monitoring dashboard and proxies API calls to the interceptor.
"""

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from flask import Flask, jsonify, request, send_from_directory, make_response
from alert_logger import get_recent_alerts, get_stats, clear_alerts
from detection_engine import DetectionEngine
from policy_engine import PolicyEngine

app = Flask(__name__, static_folder="static", template_folder="templates")

detection_engine = DetectionEngine()
policy_engine = PolicyEngine()


def _cors(response):
    """Add CORS headers so browser extensions can call the API."""
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    return response


@app.after_request
def after_request(response):
    return _cors(response)


@app.route("/", methods=["GET"])
def index():
    return send_from_directory("templates", "dashboard.html")


# ── Handle OPTIONS preflight for all /api/* routes ──
@app.route("/api/<path:path>", methods=["OPTIONS"])
def options_handler(path):
    return make_response("", 204)


@app.route("/api/alerts")
def api_alerts():
    alerts = get_recent_alerts(100)
    return jsonify(alerts)


@app.route("/api/stats")
def api_stats():
    stats = get_stats()
    return jsonify(stats)


@app.route("/api/clear", methods=["POST"])
def api_clear():
    clear_alerts()
    return jsonify({"status": "cleared"})


@app.route("/api/simulate", methods=["POST"])
def api_simulate():
    """Scan a payload through the full DLP pipeline. Called by the browser extension."""
    body = request.get_json(force=True)
    payload     = body.get("payload", "")
    source_app  = body.get("source_app", "Simulator")
    destination = body.get("destination", "api.external.com")

    scan_result = detection_engine.scan(payload)
    decision    = policy_engine.evaluate(scan_result, destination)

    from alert_logger import log_alert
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
        "action":          decision.action,
        "reason":          decision.reason,
        "triggered_rules": decision.triggered_rules,
        "detections": [
            {
                "data_type":     d.data_type,
                "redacted_value": d.redacted_value,
                "severity":      d.severity,
                "description":   d.description,
            }
            for d in scan_result.detections
        ],
    })


if __name__ == "__main__":
    print("[SentinelGate] Dashboard running at http://127.0.0.1:5000")
    app.run(host="0.0.0.0", port=5000, debug=False)
