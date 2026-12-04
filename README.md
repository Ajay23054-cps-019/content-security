# 🛡️ SentinelGate — Pre-Network Data Loss Prevention (DLP)

**SentinelGate** is a multi-layered Pre-Network Data Loss Prevention suite that inspects, redacts, and blocks sensitive data (API keys, credentials, database URIs, payment cards, PII, private keys) **before** it leaves the endpoint or browser.

---

## Architecture

| Component | Path | Description |
|---|---|---|
| **Dashboard & DLP Server** | `sentinelgate/dashboard.py` | Flask backend serving the monitoring UI, DLP simulation/sanitization API, agent ingestion (`/api/ingest`, `/api/heartbeat`), policy management (`/api/policy`), and CSV/JSON export (`/api/export`). |
| **Detection Engine** | `sentinelgate/detection_engine.py` | Regex + structural validation (including **Luhn checksum** for credit cards) for 20+ secret & PII types, plus payload sanitization (`[REDACTED:...]`). |
| **Policy Engine** | `sentinelgate/policy_engine.py` | Evaluates severity rules with runtime rule toggling, action overrides (`BLOCK` / `WARN` / `ALLOW`), and trusted destination allowlists. |
| **Chrome Extension** | `sentinelgate/extension/` | Manifest V3 extension that intercepts form/chat inputs and omnibox search queries before transmission. |
| **Employee Endpoint Agent** | `employee/` | System-wide MITM proxy (`mitmproxy`) + optional native C++ (`pybind11`) engine + Tkinter GUI (`employee/gui.py`) that streams telemetry and alerts to the central dashboard. |

---

## Quickstart

### 1. Run the Dashboard & DLP Server

```bash
pip install -r sentinelgate/requirements.txt
python sentinelgate/dashboard.py
```

Open **http://127.0.0.1:5000** in your browser.
> **Note:** Opening `sentinelgate/templates/dashboard.html` directly without the backend automatically activates **Demo Mode** with a client-side DLP engine so you can still test presets, filtering, policy toggles, and exports.

### 2. Run the CLI Demo

```bash
python sentinelgate/demo.py
```

### 3. Run the Employee Endpoint Agent (Optional)

```bash
pip install -r employee/requirements.txt
python employee/gui.py
```

### 4. Load the Chrome Extension (Optional)

1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select `sentinelgate/extension/`.
3. Ensure `sentinelgate/dashboard.py` is running on port `5000`.

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```
