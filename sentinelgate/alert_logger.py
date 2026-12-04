"""
SentinelGate - Alert Logger & Fleet Store
Persists DLP alerts and employee agent telemetry to SQLite.
"""

import sqlite3
import json
import os
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional

DB_PATH = os.path.join(os.path.dirname(__file__), "sentinelgate.db")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(tzinfo=None).isoformat()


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
            triggered_rules TEXT,
            machine_name TEXT DEFAULT 'Local',
            sender_ip TEXT DEFAULT '127.0.0.1'
        )
    """)

    # Migrate older databases lacking machine_name / sender_ip
    c.execute("PRAGMA table_info(alerts)")
    cols = {row["name"] for row in c.fetchall()}
    if "machine_name" not in cols:
        c.execute("ALTER TABLE alerts ADD COLUMN machine_name TEXT DEFAULT 'Local'")
    if "sender_ip" not in cols:
        c.execute("ALTER TABLE alerts ADD COLUMN sender_ip TEXT DEFAULT '127.0.0.1'")

    c.execute("""
        CREATE TABLE IF NOT EXISTS agents (
            machine_name TEXT PRIMARY KEY,
            sender_ip TEXT DEFAULT 'Unknown',
            last_seen TEXT NOT NULL,
            apps_json TEXT DEFAULT '[]'
        )
    """)

    conn.commit()
    conn.close()


def _serialize_detections(detections: list) -> list:
    serialized = []
    for d in detections or []:
        if isinstance(d, dict):
            serialized.append({
                "data_type": d.get("data_type", "Unknown"),
                "redacted_value": d.get("redacted_value", "***"),
                "severity": d.get("severity", "LOW"),
                "description": d.get("description", ""),
            })
        else:
            serialized.append({
                "data_type": d.data_type,
                "redacted_value": d.redacted_value,
                "severity": d.severity,
                "description": d.description,
            })
    return serialized


def log_alert(
    source_app: str,
    destination: str,
    action: str,
    highest_severity: Optional[str],
    detections: list,
    payload: str,
    triggered_rules: list,
    machine_name: str = "Local",
    sender_ip: str = "127.0.0.1",
    timestamp: Optional[str] = None,
):
    preview = (payload[:120] + "...") if payload and len(payload) > 120 else (payload or "")
    detections_data = _serialize_detections(detections)

    conn = get_connection()
    c = conn.cursor()
    c.execute(
        """
        INSERT INTO alerts
            (timestamp, source_app, destination, action, highest_severity,
             detections_json, payload_preview, triggered_rules, machine_name, sender_ip)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            timestamp or _utc_now_iso(),
            source_app or "Unknown",
            destination or "Unknown",
            action,
            highest_severity or "NONE",
            json.dumps(detections_data),
            preview,
            json.dumps(triggered_rules or []),
            machine_name or "Local",
            sender_ip or "127.0.0.1",
        ),
    )
    conn.commit()
    conn.close()


def get_recent_alerts(
    limit: int = 100,
    action: Optional[str] = None,
    severity: Optional[str] = None,
    search: Optional[str] = None,
) -> List[Dict[str, Any]]:
    conn = get_connection()
    c = conn.cursor()

    clauses = []
    params: list = []
    if action and action.upper() in ("BLOCK", "WARN", "ALLOW"):
        clauses.append("action = ?")
        params.append(action.upper())
    if severity and severity.upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"):
        clauses.append("highest_severity = ?")
        params.append(severity.upper())
    if search:
        like = f"%{search.strip()}%"
        clauses.append("(source_app LIKE ? OR destination LIKE ? OR payload_preview LIKE ? OR detections_json LIKE ? OR machine_name LIKE ?)")
        params.extend([like, like, like, like, like])

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(max(1, min(int(limit), 1000)))

    c.execute(f"SELECT * FROM alerts {where} ORDER BY id DESC LIMIT ?", params)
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
    c.execute("""
        SELECT destination, COUNT(*) as cnt
        FROM alerts WHERE action IN ('BLOCK', 'WARN')
        GROUP BY destination ORDER BY cnt DESC LIMIT 5
    """)
    top_destinations = [{"destination": r["destination"], "count": r["cnt"]} for r in c.fetchall()]
    c.execute("SELECT COUNT(*) as cnt FROM agents")
    agent_count = c.fetchone()["cnt"]
    conn.close()
    return {
        "total": total,
        "blocked": blocked,
        "warned": warned,
        "allowed": allowed,
        "by_severity": by_severity,
        "top_destinations": top_destinations,
        "agent_count": agent_count,
    }


def clear_alerts():
    conn = get_connection()
    c = conn.cursor()
    c.execute("DELETE FROM alerts")
    conn.commit()
    conn.close()


def record_agent_heartbeat(machine_name: str, sender_ip: str = "Unknown"):
    conn = get_connection()
    c = conn.cursor()
    now = _utc_now_iso()
    c.execute(
        """
        INSERT INTO agents (machine_name, sender_ip, last_seen, apps_json)
        VALUES (?, ?, ?, '[]')
        ON CONFLICT(machine_name) DO UPDATE SET
            sender_ip = CASE WHEN excluded.sender_ip != 'Unknown' THEN excluded.sender_ip ELSE agents.sender_ip END,
            last_seen = excluded.last_seen
        """,
        (machine_name or "Unknown", sender_ip or "Unknown", now),
    )
    conn.commit()
    conn.close()


def record_agent_apps(machine_name: str, apps: list):
    conn = get_connection()
    c = conn.cursor()
    now = _utc_now_iso()
    c.execute(
        """
        INSERT INTO agents (machine_name, sender_ip, last_seen, apps_json)
        VALUES (?, 'Unknown', ?, ?)
        ON CONFLICT(machine_name) DO UPDATE SET
            last_seen = excluded.last_seen,
            apps_json = excluded.apps_json
        """,
        (machine_name or "Unknown", now, json.dumps(apps or [])),
    )
    conn.commit()
    conn.close()


def get_agents() -> List[Dict[str, Any]]:
    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT * FROM agents ORDER BY last_seen DESC")
    rows = c.fetchall()
    conn.close()

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    agents = []
    for row in rows:
        item = dict(row)
        item["apps"] = json.loads(item.pop("apps_json", "[]") or "[]")
        try:
            last = datetime.fromisoformat(item["last_seen"].replace("Z", ""))
            item["online"] = (now - last).total_seconds() < 180
        except Exception:
            item["online"] = False
        agents.append(item)
    return agents


init_db()
