"""
SentinelGate - Cross-Platform System Proxy Manager
Manages the OS-level proxy settings so ALL outbound HTTP/HTTPS traffic
(from browsers, desktop apps, etc.) flows through SentinelGate's proxy.

Supports Windows (Registry) and Linux (GNOME gsettings).
"""

import subprocess
import os
import sys

# Windows imports
if os.name == 'nt':
    import winreg
    import ctypes

# Proxy config
PROXY_HOST = "127.0.0.1"
PROXY_PORT = 8081  # mitmproxy will listen here

# Domains to bypass
BYPASS_LIST = "localhost;127.*;10.*;192.168.*;*.local;<local>"
LINUX_BYPASS_LIST = "['localhost', '127.0.0.0/8', '::1', '10.0.0.0/8', '192.168.0.0/16']"


def _notify_system_proxy_changed():
    """Notify Windows that Internet Settings have changed."""
    if os.name == 'nt':
        INTERNET_OPTION_SETTINGS_CHANGED = 39
        INTERNET_OPTION_REFRESH = 37
        internet_set_option = ctypes.windll.Wininet.InternetSetOptionW
        internet_set_option(0, INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
        internet_set_option(0, INTERNET_OPTION_REFRESH, 0, 0)


def enable_system_proxy():
    """Enable the system-wide proxy pointing to SentinelGate."""
    if os.name == 'nt':
        INTERNET_SETTINGS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        proxy_address = f"{PROXY_HOST}:{PROXY_PORT}"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS, 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
                winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, proxy_address)
                winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, BYPASS_LIST)
            _notify_system_proxy_changed()
            print(f"[ProxyManager] ✅ Windows active proxy ENABLED → {proxy_address}")
            return True
        except Exception as e:
            print(f"[ProxyManager] ❌ Failed to enable Windows proxy: {e}")
            return False
    else:
        # Linux (GNOME)
        try:
            subprocess.run(["gsettings", "set", "org.gnome.system.proxy", "mode", "manual"], check=True)
            subprocess.run(["gsettings", "set", "org.gnome.system.proxy.http", "host", PROXY_HOST], check=True)
            subprocess.run(["gsettings", "set", "org.gnome.system.proxy.http", "port", str(PROXY_PORT)], check=True)
            subprocess.run(["gsettings", "set", "org.gnome.system.proxy.https", "host", PROXY_HOST], check=True)
            subprocess.run(["gsettings", "set", "org.gnome.system.proxy.https", "port", str(PROXY_PORT)], check=True)
            subprocess.run(["gsettings", "set", "org.gnome.system.proxy", "ignore-hosts", LINUX_BYPASS_LIST], check=True)
            print(f"[ProxyManager] ✅ Linux GNOME proxy ENABLED → {PROXY_HOST}:{PROXY_PORT}")
            return True
        except Exception as e:
            print(f"[ProxyManager] ❌ Failed to enable Linux GNOME proxy: {e}")
            return False


def disable_system_proxy():
    """Disable the system-wide proxy and restore normal connectivity."""
    if os.name == 'nt':
        INTERNET_SETTINGS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS, 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
            _notify_system_proxy_changed()
            print("[ProxyManager] 🔓 System proxy DISABLED — normal connectivity restored")
            return True
        except Exception as e:
            print(f"[ProxyManager] ❌ Failed to disable Windows proxy: {e}")
            return False
    else:
        # Linux (GNOME)
        try:
            subprocess.run(["gsettings", "set", "org.gnome.system.proxy", "mode", "none"], check=True)
            print("[ProxyManager] 🔓 Linux GNOME proxy DISABLED — normal connectivity restored")
            return True
        except Exception as e:
            print(f"[ProxyManager] ❌ Failed to disable Linux GNOME proxy: {e}")
            return False


def is_ca_installed():
    """Check if the mitmproxy CA certificate is already generated."""
    if os.name == 'nt':
        ca_cert_path = os.path.expanduser(r"~\.mitmproxy\mitmproxy-ca-cert.cer")
    else:
        ca_cert_path = os.path.expanduser("~/.mitmproxy/mitmproxy-ca-cert.pem")
    return os.path.exists(ca_cert_path)


def install_mitmproxy_ca():
    """Install the mitmproxy CA certificate into the system certificate store."""
    if os.name == 'nt':
        ca_cert_path = os.path.expanduser(r"~\.mitmproxy\mitmproxy-ca-cert.cer")
        if not os.path.exists(ca_cert_path):
            print(f"[ProxyManager] CA certificate not found at {ca_cert_path}")
            return False
        try:
            result = subprocess.run(["certutil", "-addstore", "-user", "Root", ca_cert_path], capture_output=True, text=True)
            if result.returncode == 0:
                print("[ProxyManager] ✅ mitmproxy CA certificate installed in Windows trust store")
                return True
            else:
                print(f"[ProxyManager] ⚠️ certutil output: {result.stderr}")
                return False
        except Exception as e:
            print(f"[ProxyManager] ❌ Failed to install CA certificate: {e}")
            return False
    else:
        ca_cert_path = os.path.expanduser("~/.mitmproxy/mitmproxy-ca-cert.pem")
        if not os.path.exists(ca_cert_path):
            print(f"[ProxyManager] CA certificate not found at {ca_cert_path}")
            print("[ProxyManager] It will be generated on first proxy run. Start the proxy once first.")
            return False
        print("\n[ProxyManager] To install the CA certificate on Pop!_OS / Ubuntu, please run the following commands in your terminal:")
        print("  sudo cp ~/.mitmproxy/mitmproxy-ca-cert.pem /usr/local/share/ca-certificates/mitmproxy.crt")
        print("  sudo update-ca-certificates")
        print("Note: Browsers like Chrome or Firefox may require you to manually import it via their Settings.\n")
        return True


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="SentinelGate Proxy Manager")
    parser.add_argument("action", choices=["enable", "disable", "install-ca"])
    args = parser.parse_args()

    if args.action == "enable":
        enable_system_proxy()
    elif args.action == "disable":
        disable_system_proxy()
    elif args.action == "install-ca":
        install_mitmproxy_ca()
