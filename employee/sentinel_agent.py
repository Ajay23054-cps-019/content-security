"""
SentinelGate Employee Agent — Main Launcher
Starts the MITM proxy, enables system proxy, monitors apps,
sends heartbeats and alerts to the central Admin Server.

Usage:
    python sentinel_agent.py              # Start the agent
    python sentinel_agent.py --install-ca  # Install CA certificate
"""

import sys
import os
import signal
import time
import subprocess
import threading
import argparse
import atexit

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)

from proxy_manager import (
    enable_system_proxy, disable_system_proxy,
    is_ca_installed, install_mitmproxy_ca,
    PROXY_HOST, PROXY_PORT,
)
import json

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

# App monitoring interval (seconds)
APP_SCAN_INTERVAL = 30
# Heartbeat interval (seconds)
HEARTBEAT_INTERVAL = 60

from alert_sender import send_heartbeat, send_apps
from app_monitor import scan_running_apps

ADDON_SCRIPT = os.path.join(SCRIPT_DIR, "proxy_addon.py")

_proxy_process = None
_shutdown_initiated = False


def _graceful_shutdown(signum=None, frame=None):
    global _shutdown_initiated, _proxy_process
    if _shutdown_initiated:
        return
    _shutdown_initiated = True

    print("\n[Agent] 🔻 Shutting down...")
    try:
        disable_system_proxy()
    except Exception as e:
        print(f"[Agent] ⚠️ Error disabling proxy: {e}")

    if _proxy_process and _proxy_process.poll() is None:
        print("[Agent] Stopping proxy...")
        _proxy_process.terminate()
        try:
            _proxy_process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _proxy_process.kill()

    print("[Agent] ✅ Shutdown complete. Network restored.")
    os._exit(0)


def start_proxy():
    global _proxy_process
    cmd = [
        "mitmdump",
        "--listen-host", PROXY_HOST,
        "--listen-port", str(PROXY_PORT),
        "--scripts", ADDON_SCRIPT,
        "--set", "stream_large_bodies=1m",
        "--set", "connection_strategy=lazy",
        "--quiet",
    ]

    print(f"[Agent] Starting proxy on {PROXY_HOST}:{PROXY_PORT}...")
    try:
        _proxy_process = subprocess.Popen(cmd, cwd=SCRIPT_DIR, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

        def _stream():
            for line in iter(_proxy_process.stdout.readline, b""):
                decoded = line.decode("utf-8", errors="replace").strip()
                if decoded:
                    print(f"  [Proxy] {decoded}")

        threading.Thread(target=_stream, daemon=True).start()
        time.sleep(2)

        if _proxy_process.poll() is not None:
            print("[Agent] ❌ Proxy failed to start!")
            return False

        print(f"[Agent] ✅ Proxy running (PID: {_proxy_process.pid})")
        return True

    except FileNotFoundError:
        print("[Agent] ❌ mitmdump not found! Run: pip install mitmproxy")
        return False
    except Exception as e:
        print(f"[Agent] ❌ Proxy error: {e}")
        return False


def heartbeat_loop():
    """Send heartbeats and app snapshots to admin server periodically."""
    heartbeat_counter = 0
    while not _shutdown_initiated:
        try:
            # Send heartbeat
            ok = send_heartbeat()
            if ok:
                heartbeat_counter += 1
                if heartbeat_counter % 5 == 1:  # Only log every 5th heartbeat
                    print("[Agent] 💓 Heartbeat sent to admin server")
            else:
                print("[Agent] ⚠️ Cannot reach admin server")

            # Send app snapshot
            apps = scan_running_apps()
            if apps:
                send_apps(apps)

        except Exception as e:
            print(f"[Agent] Heartbeat error: {e}")

        time.sleep(HEARTBEAT_INTERVAL)


def main():
    parser = argparse.ArgumentParser(description="SentinelGate Employee Agent")
    parser.add_argument("--install-ca", action="store_true", help="Install mitmproxy CA certificate")
    args = parser.parse_args()

    print()
    print("  ╔═══════════════════════════════════════════════════════════════╗")
    print("  ║                                                               ║")
    print("  ║   🛡️  S E N T I N E L G A T E  —  A G E N T                 ║")
    print("  ║   ───────────────────────────────────────                     ║")
    print("  ║   Employee DLP Protection Agent                               ║")
    print("  ║                                                               ║")
    print(f"  ║   Server:  {ADMIN_SERVER_URL:<47s} ║")
    print("  ║   Mode:    System-Wide Proxy                                  ║")
    print("  ║                                                               ║")
    print("  ╚═══════════════════════════════════════════════════════════════╝")
    print()

    if args.install_ca:
        install_mitmproxy_ca()
        return

    # Validate configuration
    if not AGENT_TOKEN or not ADMIN_SERVER_URL:
        print("  ❌ ERROR: You must configure your agent token and URL!")
        print("  📝 Please start the agent using: python gui.py")
        print()
        sys.exit(1)

    # Test admin server connectivity
    print("[Agent] 🔗 Testing connection to admin server...")
    ok = send_heartbeat()
    if ok:
        print("[Agent] ✅ Connected to admin server!")
    else:
        print("[Agent] ⚠️ Cannot reach admin server. Alerts will be queued.")
        print(f"[Agent] Check that ADMIN_SERVER_URL is correct: {ADMIN_SERVER_URL}")
        print()

    # Register shutdown handlers
    signal.signal(signal.SIGINT, _graceful_shutdown)
    signal.signal(signal.SIGTERM, _graceful_shutdown)
    atexit.register(disable_system_proxy)

    # Check for CA
    if not is_ca_installed():
        print("[Agent] ⚠️ mitmproxy CA not found. Run: python sentinel_agent.py --install-ca")
        print()

    # Start proxy
    proxy_ok = start_proxy()
    if not proxy_ok:
        print("[Agent] ❌ Cannot start without proxy. Exiting.")
        sys.exit(1)

    # Enable system proxy
    if not enable_system_proxy():
        print("[Agent] ⚠️ Could not set system proxy.")

    print()
    print("  ┌─────────────────────────────────────────────────────────┐")
    print(f"  │  🔒 Proxy:   {PROXY_HOST}:{PROXY_PORT} (system-wide)                │")
    print(f"  │  📡 Server:  {ADMIN_SERVER_URL:<43s} │")
    print("  │  📊 Status:  ALL traffic is being scanned              │")
    print("  │                                                         │")
    print("  │  Press Ctrl+C to stop and restore network settings      │")
    print("  └─────────────────────────────────────────────────────────┘")
    print()

    # Start heartbeat/app monitor in background
    threading.Thread(target=heartbeat_loop, daemon=True).start()

    # Keep main thread alive
    try:
        while True:
            if _proxy_process and _proxy_process.poll() is not None:
                print("[Agent] ⚠️ Proxy died! Restarting...")
                proxy_ok = start_proxy()
                if not proxy_ok:
                    _graceful_shutdown()
            time.sleep(2)
    except KeyboardInterrupt:
        _graceful_shutdown()


if __name__ == "__main__":
    main()
