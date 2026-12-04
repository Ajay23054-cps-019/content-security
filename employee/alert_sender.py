"""
SentinelGate Employee Agent — Alert Sender
Sends DLP alerts and app monitoring data to the central Admin Server
instead of saving locally.
"""

import os
import json
import socket
import threading
import requests
from datetime import datetime, timezone

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def _get_config():
    cfg_path = os.path.join(SCRIPT_DIR, "agent_config.json")
    try:
        with open(cfg_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        try:
            import agent_config
            return {
                "ADMIN_SERVER_URL": getattr(agent_config, "ADMIN_SERVER_URL", ""),
                "AGENT_TOKEN": getattr(agent_config, "AGENT_TOKEN", ""),
            }
        except Exception:
            return {"ADMIN_SERVER_URL": "", "AGENT_TOKEN": ""}

cfg = _get_config()
ADMIN_SERVER_URL = cfg.get("ADMIN_SERVER_URL", "")
AGENT_TOKEN = cfg.get("AGENT_TOKEN", "")


def _get_machine_name() -> str:
    try:
        return socket.gethostname()
    except Exception:
        return os.getenv("COMPUTERNAME", os.getenv("HOSTNAME", "Unknown"))


def _get_headers() -> dict:
    return {
        "Content-Type": "application/json",
        "X-Agent-Token": AGENT_TOKEN,
    }


_send_lock = threading.Lock()


def send_alert(
    sender_ip: str,
    user_system_name: str,
    source_app: str,
    destination: str,
    action: str,
    highest_severity: str,
    detections: list,
    payload: str,
    triggered_rules: list,
):
    """Send an alert to the admin server. Non-blocking (fires in background thread)."""

    # Mask payload before sending
    preview = payload
    if len(payload) > 8:
        visible_front = min(6, len(payload) // 3)
        visible_back = min(4, len(payload) // 4)
        masked_core = "*" * (len(payload) - visible_front - visible_back)
        preview = payload[:visible_front] + masked_core + payload[-visible_back:]
    if len(preview) > 120:
        preview = preview[:117] + "..."

    detections_data = [
        {
            "data_type": d.data_type,
            "redacted_value": d.redacted_value,
            "severity": d.severity,
            "description": d.description,
        }
        for d in detections
    ]

    alert_payload = {
        "timestamp": datetime.now(timezone.utc).replace(tzinfo=None).isoformat(),
        "machine_name": _get_machine_name(),
        "sender_ip": sender_ip or "Unknown",
        "source_app": source_app or "Unknown",
        "destination": destination or "Unknown",
        "action": action,
        "highest_severity": highest_severity or "NONE",
        "detections": detections_data,
        "payload_preview": preview,
        "triggered_rules": triggered_rules,
    }

    def _post():
        try:
            with _send_lock:
                resp = requests.post(
                    f"{ADMIN_SERVER_URL}/api/ingest",
                    json=alert_payload,
                    headers=_get_headers(),
                    timeout=10,
                )
                if resp.status_code != 200:
                    print(f"[AlertSender] ⚠️ Server returned {resp.status_code}: {resp.text[:100]}")
        except requests.ConnectionError:
            print("[AlertSender] ⚠️ Cannot reach admin server — alert saved locally only")
        except Exception as e:
            print(f"[AlertSender] ⚠️ Error sending alert: {e}")

    threading.Thread(target=_post, daemon=True).start()


def send_apps(apps: list):
    """Send running apps snapshot to admin server."""
    payload = {
        "machine_name": _get_machine_name(),
        "apps": apps,
    }

    def _post():
        try:
            requests.post(
                f"{ADMIN_SERVER_URL}/api/ingest/apps",
                json=payload,
                headers=_get_headers(),
                timeout=10,
            )
        except Exception:
            pass  # App data is non-critical

    threading.Thread(target=_post, daemon=True).start()


def send_heartbeat():
    """Send a heartbeat to admin server to show agent is alive."""
    payload = {"machine_name": _get_machine_name()}
    try:
        resp = requests.post(
            f"{ADMIN_SERVER_URL}/api/heartbeat",
            json=payload,
            headers=_get_headers(),
            timeout=5,
        )
        return resp.status_code == 200
    except Exception:
        return False
