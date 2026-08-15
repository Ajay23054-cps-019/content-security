"""
SentinelGate - Alert Logger
Persists alerts to SQLite and exposes an API for the dashboard.
"""

import sqlite3
import json
import os
from datetime import datetime
from typing import List, Dict, Any

DB_PATH = os.path.join(os.path.dirname(__file__), "sentinelgate.db")


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_app TEXT,
            destination TEXT,
            action TEXT NOT NULL,
            highest_severity TEXT,
            detections_json TEXT NOT NULL,
            payload_preview TEXT,
            triggered_rules TEXT
        )
    """)
    conn.commit()
    conn.close()


def log_alert(
    source_app: str,
    destination: str,
    action: str,
    highest_severity: str,
    detections: list,
    payload: str,
    triggered_rules: list,
):
    preview = (payload[:120] + "...") if len(payload) > 120 else payload
    detections_data = [
        {
            "data_type": d.data_type,
            "redacted_value": d.redacted_value,
            "severity": d.severity,
            "description": d.description,
        }
        for d in detections
    ]
    conn = get_connection()
    c = conn.cursor()
    c.execute(
        """
        INSERT INTO alerts
            (timestamp, source_app, destination, action, highest_severity,
             detections_json, payload_preview, triggered_rules)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            datetime.utcnow().isoformat(),
            source_app or "Unknown",
            destination or "Unknown",
            action,
            highest_severity or "NONE",
            json.dumps(detections_data),
            preview,
            json.dumps(triggered_rules),
        ),
    )
    conn.commit()
    conn.close()


def get_recent_alerts(limit: int = 100) -> List[Dict[str, Any]]:
    conn = get_connection()
    c = conn.cursor()
    c.execute(
        "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
        (limit,),
    )
    rows = c.fetchall()
    conn.close()
    result = []
    for row in rows:
        d = dict(row)
        d["detections"] = json.loads(d["detections_json"])
        d["triggered_rules"] = json.loads(d["triggered_rules"])
        del d["detections_json"]
        result.append(d)
    return result


def get_stats() -> Dict[str, Any]:
    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) as total FROM alerts")
    total = c.fetchone()["total"]
    c.execute("SELECT COUNT(*) as blocked FROM alerts WHERE action='BLOCK'")
    blocked = c.fetchone()["blocked"]
    c.execute("SELECT COUNT(*) as warned FROM alerts WHERE action='WARN'")
    warned = c.fetchone()["warned"]
    c.execute("SELECT COUNT(*) as allowed FROM alerts WHERE action='ALLOW'")
    allowed = c.fetchone()["allowed"]
    c.execute("SELECT highest_severity, COUNT(*) as cnt FROM alerts GROUP BY highest_severity")
    by_severity = {row["highest_severity"]: row["cnt"] for row in c.fetchall()}
    conn.close()
    return {
        "total": total,
        "blocked": blocked,
        "warned": warned,
        "allowed": allowed,
        "by_severity": by_severity,
    }


def clear_alerts():
    conn = get_connection()
    c = conn.cursor()
    c.execute("DELETE FROM alerts")
    conn.commit()
    conn.close()


# Initialize on import
init_db()
