import tkinter as tk
from tkinter import messagebox
import json
import os
import subprocess
import threading
import sys

CONFIG_FILE = "agent_config.json"

class SentinelGateApp:
    def __init__(self, root):
        self.root = root
        self.root.title("SentinelGate — Employee Agent")
        self.root.geometry("450x380")
        self.root.configure(bg="#08090d")
        self.root.resizable(False, False)

        self.agent_process = None

        # Try to load existing config
        self.config = {"ADMIN_SERVER_URL": "", "AGENT_TOKEN": ""}
        if os.path.exists(CONFIG_FILE):
            try:
                with open(CONFIG_FILE, "r") as f:
                    self.config = json.load(f)
            except Exception:
                pass

        self._build_ui()

    def _build_ui(self):
        # Header
        header = tk.Frame(self.root, bg="#0f1117", height=80)
        header.pack(fill=tk.X, side=tk.TOP)
        header.pack_propagate(False)
        
        title = tk.Label(header, text="🛡️ SentinelGate Agent", font=("Segoe UI", 16, "bold"), fg="#e8eaf0", bg="#0f1117")
        title.pack(pady=25)

        # Form Container
        self.form_frame = tk.Frame(self.root, bg="#08090d", padx=40, pady=20)
        self.form_frame.pack(fill=tk.BOTH, expand=True)

        # URL Input
        tk.Label(self.form_frame, text="Admin Server URL (Cloudflare):", font=("Segoe UI", 10, "bold"), fg="#7a8299", bg="#08090d").pack(anchor=tk.W, pady=(0, 5))
        self.url_var = tk.StringVar(value=self.config.get("ADMIN_SERVER_URL", ""))
        self.url_entry = tk.Entry(self.form_frame, textvariable=self.url_var, font=("Segoe UI", 11), bg="#1e2230", fg="#e8eaf0", insertbackground="#e8eaf0", relief=tk.FLAT)
        self.url_entry.pack(fill=tk.X, ipady=8, pady=(0, 20))

        # Token Input
        tk.Label(self.form_frame, text="Security Key (Agent Token):", font=("Segoe UI", 10, "bold"), fg="#7a8299", bg="#08090d").pack(anchor=tk.W, pady=(0, 5))
        self.token_var = tk.StringVar(value=self.config.get("AGENT_TOKEN", ""))
        self.token_entry = tk.Entry(self.form_frame, textvariable=self.token_var, font=("Segoe UI", 11), bg="#1e2230", fg="#e8eaf0", insertbackground="#e8eaf0", relief=tk.FLAT, show="*")
        self.token_entry.pack(fill=tk.X, ipady=8, pady=(0, 30))

        # Connect Button
        self.connect_btn = tk.Button(self.form_frame, text="Connect & Protect", font=("Segoe UI", 11, "bold"), bg="#6c63ff", fg="white", activebackground="#a78bfa", activeforeground="white", relief=tk.FLAT, command=self.start_agent)
        self.connect_btn.pack(fill=tk.X, ipady=8)

        # Status
        self.status_label = tk.Label(self.form_frame, text="Not connected", font=("Segoe UI", 9), fg="#5c637a", bg="#08090d")
        self.status_label.pack(pady=15)

    def start_agent(self):
        url = self.url_var.get().strip()
        token = self.token_var.get().strip()

        if not url or not token:
            messagebox.showerror("Error", "Please enter both the Cloudflare URL and Security Key.")
            return

        # Save to json file
        self.config["ADMIN_SERVER_URL"] = url
        self.config["AGENT_TOKEN"] = token
        try:
            with open(CONFIG_FILE, "w") as f:
                json.dump(self.config, f)
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save config: {e}")
            return

        self.connect_btn.config(state=tk.DISABLED, text="Connecting...")
        self.status_label.config(text="Starting protection agent...", fg="#ffd166")

        # Start agent in background thread to not freeze UI
        threading.Thread(target=self._run_agent_process, daemon=True).start()

    def _run_agent_process(self):
        try:
            # First attempt to install CA if not there
            subprocess.run([sys.executable, "sentinel_agent.py", "--install-ca"], 
                           creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            
            # Start the actual agent
            self.agent_process = subprocess.Popen(
                [sys.executable, "sentinel_agent.py"],
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1
            )

            # Update UI
            self.root.after(0, lambda: self.connect_btn.config(text="Protected", bg="#06d6a0"))
            self.root.after(0, lambda: self.status_label.config(text="✅ Scanning network traffic proactively", fg="#06d6a0"))
            
            # Monitor process output secretly
            for line in self.agent_process.stdout:
                if "❌ ERROR" in line or "Failed" in line:
                    self.root.after(0, lambda: self.status_label.config(text="⚠️ Error starting protection.", fg="#ff4d6d"))
                    self.root.after(0, lambda: self.connect_btn.config(state=tk.NORMAL, text="Connect & Protect", bg="#6c63ff"))

            self.agent_process.wait()

        except Exception as e:
            self.root.after(0, lambda: messagebox.showerror("Error", f"Could not start agent: {e}"))
            self.root.after(0, lambda: self.status_label.config(text="Agent stopped", fg="#5c637a"))
            self.root.after(0, lambda: self.connect_btn.config(state=tk.NORMAL, text="Connect & Protect", bg="#6c63ff"))
            
    def close(self):
        if self.agent_process and self.agent_process.poll() is None:
            self.agent_process.terminate()
        self.root.destroy()

if __name__ == "__main__":
    root = tk.Tk()
    app = SentinelGateApp(root)
    root.protocol("WM_DELETE_WINDOW", app.close)
    root.mainloop()
