"""
SentinelGate Employee Agent — App Monitor
Scans for known apps running on the employee's machine.
"""

import os
import subprocess
from datetime import datetime
from typing import List, Dict, Any

MONITORED_APPS = {
    "whatsapp.exe":       ("WhatsApp Desktop",   "Messaging",    False),
    "telegram.exe":       ("Telegram Desktop",   "Messaging",    False),
    "discord.exe":        ("Discord",            "Messaging",    True),
    "slack.exe":          ("Slack",              "Messaging",    True),
    "teams.exe":          ("Microsoft Teams",    "Messaging",    True),
    "ms-teams.exe":       ("Microsoft Teams",    "Messaging",    True),
    "signal.exe":         ("Signal",             "Messaging",    False),
    "chatgpt.exe":        ("ChatGPT Desktop",    "AI Assistant", False),
    "claude.exe":         ("Claude Desktop",     "AI Assistant", False),
    "copilot.exe":        ("Microsoft Copilot",  "AI Assistant", False),
    "chrome.exe":         ("Google Chrome",      "Browser",      True),
    "msedge.exe":         ("Microsoft Edge",     "Browser",      True),
    "firefox.exe":        ("Mozilla Firefox",    "Browser",      True),
    "brave.exe":          ("Brave Browser",      "Browser",      True),
    "opera.exe":          ("Opera Browser",      "Browser",      True),
    "code.exe":           ("VS Code",            "Development",  True),
    "postman.exe":        ("Postman",            "Development",  True),
    "insomnia.exe":       ("Insomnia",           "Development",  True),
    "outlook.exe":        ("Microsoft Outlook",  "Email",        True),
    "thunderbird.exe":    ("Thunderbird",        "Email",        True),
    "filezilla.exe":      ("FileZilla",          "File Transfer",True),
    "winscp.exe":         ("WinSCP",             "File Transfer",True),
    "notion.exe":         ("Notion",             "Productivity", True),
    "obsidian.exe":       ("Obsidian",           "Productivity", True),
}


def scan_running_apps() -> List[Dict[str, Any]]:
    """Scan currently running processes and return detected monitored apps."""
    detected = []
    try:
        running_processes = set()
        if os.name == 'nt':
            output = subprocess.check_output(
                ["tasklist", "/FO", "CSV", "/NH"],
                text=True, stderr=subprocess.DEVNULL, timeout=10
            )
            for line in output.strip().split("\n"):
                parts = line.strip().strip('"').split('","')
                if parts:
                    proc_name = parts[0].lower().strip('"')
                    running_processes.add(proc_name)
        else:
            # Linux / macOS (Pop!_OS support)
            output = subprocess.check_output(
                ["ps", "-A", "-o", "comm"],
                text=True, stderr=subprocess.DEVNULL, timeout=10
            )
            for line in output.strip().split("\n"):
                proc_name = line.strip().lower() + ".exe"  # normalize to .exe to match keys
                if proc_name == ".exe": continue
                running_processes.add(proc_name)

        now = datetime.utcnow().isoformat()
        for proc_name, (app_name, category, scannable) in MONITORED_APPS.items():
            if proc_name in running_processes:
                detected.append({
                    "process_name": proc_name,
                    "app_name": app_name,
                    "category": category,
                    "scannable": scannable,
                    "status": "running",
                    "timestamp": now,
                })
    except Exception as e:
        print(f"[AppMonitor] Error scanning processes: {e}")
    return detected
