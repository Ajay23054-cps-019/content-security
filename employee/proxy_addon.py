"""
SentinelGate Employee Agent — MITM Proxy Addon
Intercepts all outgoing HTTP/HTTPS traffic, scans through DLP engine,
and sends alerts to the central Admin Server.
"""

import html
import os
import sys
import json
import re
from datetime import datetime

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)

from mitmproxy import http, ctx

# Import DLP engines
try:
    import sentinel_engine_cpp
    dlp_engine = sentinel_engine_cpp.SentinelEngine()
    ENGINE_TYPE = "C++ (Native)"
except ImportError:
    from detection_engine import DetectionEngine
    from policy_engine import PolicyEngine
    dlp_engine = None
    py_detection = DetectionEngine()
    py_policy = PolicyEngine()
    ENGINE_TYPE = "Python (Fallback)"

from alert_sender import send_alert

# ─── Configuration ───────────────────────────────────────────────────────────
MIN_SCAN_SIZE = 8

PASSTHROUGH_DOMAINS = {
    "127.0.0.1", "localhost",
    "accounts.google.com", "accounts.youtube.com",
    "login.microsoftonline.com", "login.live.com", "login.microsoft.com",
    "login.yahoo.com", "appleid.apple.com", "idmsa.apple.com",
    "github.com", "gitlab.com", "auth0.com",
    "login.salesforce.com", "signin.aws.amazon.com",
    "vault.bitwarden.com", "my.1password.com", "lastpass.com",
    "windowsupdate.com", "update.microsoft.com",
    "download.windowsupdate.com", "ctldl.windowsupdate.com",
    "settings-win.data.microsoft.com",
    "ocsp.digicert.com", "ocsp.pki.goog", "crl.microsoft.com", "crl3.digicert.com",
}

SCANNABLE_CONTENT_TYPES = {
    "application/json", "application/x-www-form-urlencoded",
    "text/plain", "text/html", "application/xml", "text/xml",
    "application/graphql", "multipart/form-data",
}

CHAT_DOMAINS = [
    "chatgpt.com", "openai.com", "anthropic.com", "claude.ai",
    "slack.com", "discord.com", "discordapp.com", "whatsapp.com",
    "whatsapp.net", "messenger.com", "web.telegram.org",
]

AUTH_PATH_KEYWORDS = [
    "/login", "/signin", "/sign-in", "/auth", "/oauth",
    "/oauth2", "/sso", "/token", "/saml", "/register", "/signup",
    "/sign-up", "/mfa", "/2fa", "/verify", "/session",
]

BLOCK_PAGE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8"><title>🛡️ SentinelGate — Blocked</title>
    <style>
        *{box-sizing:border-box;margin:0;padding:0}
        body{font-family:'Segoe UI',system-ui,sans-serif;background:#08090d;color:#e8eaf0;min-height:100vh;display:flex;align-items:center;justify-content:center}
        .card{background:#0f1117;border:1px solid #1e2230;border-radius:16px;padding:48px;max-width:540px;text-align:center;box-shadow:0 8px 48px rgba(255,77,109,.1)}
        .shield{font-size:64px;margin-bottom:16px}
        h1{font-size:24px;font-weight:800;color:#ff4d6d;margin-bottom:8px}
        .sub{color:#7a8299;font-size:14px;margin-bottom:24px;line-height:1.6}
        .det{background:#161925;border:1px solid #252a3a;border-radius:8px;padding:16px;text-align:left;font-size:13px;margin-bottom:16px}
        .row{display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid #1e2230}
        .row:last-child{border-bottom:none}
        .label{color:#7a8299}.val{color:#e8eaf0;font-weight:600}
        .val.blocked{color:#ff4d6d}
        .footer{color:#4a5168;font-size:11px;margin-top:16px}
    </style>
</head>
<body>
    <div class="card">
        <div class="shield">🛡️</div>
        <h1>Request Blocked</h1>
        <p class="sub">SentinelGate detected sensitive data and blocked it to prevent a data leak.</p>
        <div class="det">
            <div class="row"><span class="label">Destination</span><span class="val">{destination}</span></div>
            <div class="row"><span class="label">App</span><span class="val">{source_app}</span></div>
            <div class="row"><span class="label">Action</span><span class="val blocked">⛔ BLOCKED</span></div>
            <div class="row"><span class="label">Reason</span><span class="val">{reason}</span></div>
        </div>
        {detection_badges}
        <p class="footer">SentinelGate DLP Agent • {timestamp}</p>
    </div>
</body>
</html>"""


class SentinelGateProxy:
    """mitmproxy addon — scans traffic and sends alerts to admin server."""

    def __init__(self):
        self.scan_count = 0
        self.block_count = 0
        print(f"[SentinelGate Agent] ✅ Initialized with {ENGINE_TYPE} engine")

    def _should_passthrough(self, host: str) -> bool:
        if not host:
            return True
        host_lower = host.lower()
        for domain in PASSTHROUGH_DOMAINS:
            if host_lower == domain or host_lower.endswith("." + domain):
                return True
        return False

    def _is_auth_flow(self, request: http.Request) -> bool:
        path_lower = request.path.lower()
        for keyword in AUTH_PATH_KEYWORDS:
            if keyword in path_lower:
                return True
        if request.content and len(request.content) < 1000:
            try:
                payload = request.content.decode("utf-8", errors="ignore").lower()
                if "grant_type=" in payload or "password=" in payload:
                    return True
            except Exception:
                pass
        return False

    def _should_scan(self, flow: http.HTTPFlow) -> bool:
        request = flow.request
        if not request.content or len(request.content) < MIN_SCAN_SIZE:
            return False
        if self._should_passthrough(request.host):
            return False
        if self._is_auth_flow(request):
            return False
        ct = request.headers.get("content-type", "").split(";")[0].strip().lower()
        if ct and not any(s in ct for s in SCANNABLE_CONTENT_TYPES):
            return False
        return True

    def _identify_source_app(self, flow: http.HTTPFlow) -> str:
        ua = flow.request.headers.get("user-agent", "").lower()
        if "edg" in ua: return "Microsoft Edge"
        if "chrome" in ua: return "Google Chrome"
        if "firefox" in ua: return "Mozilla Firefox"
        if "electron" in ua: return "Electron App"
        if "whatsapp" in ua: return "WhatsApp"
        if "discord" in ua: return "Discord"
        if "slack" in ua: return "Slack"
        if "postman" in ua: return "Postman"
        if "python" in ua: return "Python"
        if ua: return ua.split("/")[0][:30]
        return "Unknown App"

    def request(self, flow: http.HTTPFlow):
        if not self._should_scan(flow):
            return

        try:
            payload = flow.request.content.decode("utf-8", errors="replace")
        except Exception:
            return

        destination = flow.request.pretty_host
        source_app = self._identify_source_app(flow)
        self.scan_count += 1

        # Run DLP engine
        if dlp_engine:
            scan_result, decision = dlp_engine.process_payload(payload, destination)
            action = decision.action
            reason = decision.reason
            triggered_rules = decision.triggered_rules
            detections = scan_result.detections
            highest_severity = scan_result.highest_severity
        else:
            scan_result = py_detection.scan(payload)
            decision = py_policy.evaluate(scan_result, destination)
            action = decision.action
            reason = decision.reason
            triggered_rules = decision.triggered_rules
            detections = scan_result.detections
            highest_severity = scan_result.highest_severity

        # Context-aware heuristics
        def is_chat_app(dest):
            dl = dest.lower()
            return any(dl == d or dl.endswith("." + d) for d in CHAT_DOMAINS)

        if action in ("BLOCK", "WARN"):
            detected_types = set()
            for d in detections:
                if hasattr(d, 'data_type'):
                    detected_types.add(d.data_type)

            if detected_types == {"Email Address"}:
                action = "ALLOW"
                reason = "Contextual: Standalone email allowed."
            elif "Password in Payload" in detected_types and not is_chat_app(destination):
                other = detected_types - {"Password in Payload", "Email Address"}
                if not other:
                    action = "ALLOW"
                    reason = "Contextual: Password to non-chat site allowed."

        # Send alert to admin server
        try:
            sender_ip = flow.client_conn.peername[0] if flow.client_conn.peername else "127.0.0.1"
        except Exception:
            sender_ip = "127.0.0.1"

        try:
            user_name = os.getlogin()
        except Exception:
            user_name = os.getenv("USERNAME", "Unknown")

        send_alert(
            sender_ip=sender_ip,
            user_system_name=user_name,
            source_app=source_app,
            destination=destination,
            action=action,
            highest_severity=highest_severity,
            detections=detections,
            payload=payload,
            triggered_rules=triggered_rules,
        )

        # Block or warn
        if action == "BLOCK":
            self.block_count += 1
            ctx.log.warn(f"[SentinelGate] ⛔ BLOCKED: {source_app} → {destination}")

            det_badges = ""
            for d in detections:
                det_badges += (
                    '<span style="background:rgba(255,77,109,.12);color:#ff4d6d;'
                    'border:1px solid rgba(255,77,109,.3);padding:4px 10px;'
                    'border-radius:20px;font-size:11px;font-weight:700;margin:2px;">'
                    f'{html.escape(str(d.data_type))} ({html.escape(str(d.severity))})</span>\n'
                )

            accept = flow.request.headers.get("accept", "")
            if "text/html" in accept:
                block_html = BLOCK_PAGE_HTML.format(
                    destination=html.escape(destination),
                    source_app=html.escape(source_app),
                    reason=html.escape(reason),
                    detection_badges=det_badges,
                    timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                )
                flow.response = http.Response.make(403, block_html.encode(), {"Content-Type": "text/html"})
            else:
                flow.response = http.Response.make(403, json.dumps({
                    "blocked_by": "SentinelGate DLP", "action": "BLOCK", "reason": reason,
                }).encode(), {"Content-Type": "application/json"})

        elif action == "WARN":
            flow.request.headers["X-SentinelGate-Warning"] = f"Sensitive data: {highest_severity}"


addons = [SentinelGateProxy()]
