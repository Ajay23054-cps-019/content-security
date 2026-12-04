"""
Automated unit & API tests for SentinelGate DLP.
Run with: python -m unittest discover -s tests -v
"""

import os
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SG_DIR = os.path.join(REPO_ROOT, "sentinelgate")
sys.path.insert(0, SG_DIR)

import alert_logger
import dashboard
from detection_engine import DetectionEngine, _luhn_valid
from policy_engine import PolicyEngine


class TestDetectionEngine(unittest.TestCase):
    def setUp(self):
        self.engine = DetectionEngine()

    def test_detects_openai_and_aws_keys(self):
        payload = (
            "OPENAI=sk-abc123EXAMPLEKEY456def789ghi012jkl345mno678 "
            "AWS=AKIAIOSFODNN7EXAMPLE"
        )
        res = self.engine.scan(payload)
        types = {d.data_type for d in res.detections}
        self.assertIn("OpenAI API Key", types)
        self.assertIn("AWS Access Key", types)
        self.assertEqual(res.highest_severity, "CRITICAL")

    def test_luhn_credit_card_validation(self):
        # 4532015112830366 is a valid Luhn Visa test number
        self.assertTrue(_luhn_valid("4532015112830366"))
        # 4532015112830367 fails Luhn checksum
        self.assertFalse(_luhn_valid("4532015112830367"))

        valid_res = self.engine.scan("Card: 4532015112830366")
        self.assertTrue(any(d.data_type == "Credit Card Number" for d in valid_res.detections))

        invalid_res = self.engine.scan("Order ID: 4532015112830367")
        self.assertFalse(any(d.data_type == "Credit Card Number" for d in invalid_res.detections))

    def test_detects_database_uri_and_sanitizes(self):
        payload = "DATABASE_URL=postgres://admin:SuperSecret99@prod-db.internal:5432/app"
        res = self.engine.scan(payload)
        self.assertTrue(any(d.data_type == "Database Connection String" for d in res.detections))
        sanitized = self.engine.sanitize(payload, res)
        self.assertNotIn("SuperSecret99", sanitized)
        self.assertIn("[REDACTED:DATABASE_CONNECTION_STRING]", sanitized)

    def test_safe_payload_has_no_detections(self):
        res = self.engine.scan("GET /news/technology HTTP/1.1\nHost: feeds.bbc.com")
        self.assertFalse(res.is_sensitive)
        self.assertIsNone(res.highest_severity)


class TestPolicyEngine(unittest.TestCase):
    def setUp(self):
        self.engine = DetectionEngine()
        self.policy = PolicyEngine()

    def test_block_critical_external(self):
        scan = self.engine.scan("GITHUB_TOKEN=ghp_abcDEF1234567890abcDEF1234567890abcDEF")
        dec = self.policy.evaluate(scan, "api.external.com")
        self.assertEqual(dec.action, "BLOCK")

    def test_allowlist_bypasses_block(self):
        scan = self.engine.scan("GITHUB_TOKEN=ghp_abcDEF1234567890abcDEF1234567890abcDEF")
        dec = self.policy.evaluate(scan, "localhost")
        self.assertEqual(dec.action, "ALLOW")

    def test_toggle_rule(self):
        scan = self.engine.scan("Contact support@company.com")
        self.assertEqual(self.policy.evaluate(scan, "example.com").action, "WARN")
        self.policy.update_rule("med_data", enabled=False)
        self.assertEqual(self.policy.evaluate(scan, "example.com").action, "ALLOW")


class TestDashboardAPI(unittest.TestCase):
    def setUp(self):
        self.tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp_db.close()
        alert_logger.DB_PATH = self.tmp_db.name
        alert_logger.init_db()
        dashboard.policy_engine = PolicyEngine()
        self.client = dashboard.app.test_client()

    def tearDown(self):
        try:
            os.unlink(self.tmp_db.name)
        except OSError:
            pass

    def test_health_and_simulate_and_export(self):
        r = self.client.get("/api/health")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "ok")

        sim = self.client.post("/api/simulate", json={
            "payload": "sk-abc123EXAMPLEKEY456def789ghi012jkl345mno678",
            "source_app": "UnitTest",
            "destination": "api.openai.com",
        })
        self.assertEqual(sim.status_code, 200)
        data = sim.get_json()
        self.assertEqual(data["action"], "BLOCK")
        self.assertIn("[REDACTED:OPENAI_API_KEY]", data["sanitized_payload"])

        csv_res = self.client.get("/api/export?format=csv")
        self.assertEqual(csv_res.status_code, 200)
        self.assertIn("text/csv", csv_res.content_type)
        self.assertIn("UnitTest", csv_res.get_data(as_text=True))

    def test_agent_heartbeat_and_ingest(self):
        hb = self.client.post("/api/heartbeat", json={"machine_name": "TEST-PC"})
        self.assertEqual(hb.status_code, 200)

        apps = self.client.post("/api/ingest/apps", json={
            "machine_name": "TEST-PC",
            "apps": ["Chrome", "Slack"],
        })
        self.assertEqual(apps.status_code, 200)

        ingest = self.client.post("/api/ingest", json={
            "machine_name": "TEST-PC",
            "source_app": "Slack",
            "destination": "slack.com",
            "action": "BLOCK",
            "highest_severity": "CRITICAL",
            "detections": [{"data_type": "AWS Access Key", "redacted_value": "AKI***PLE", "severity": "CRITICAL", "description": "AWS"}],
            "payload_preview": "AKIA***",
            "triggered_rules": ["Block critical secrets"],
        })
        self.assertEqual(ingest.status_code, 200)

        agents = self.client.get("/api/agents").get_json()
        self.assertEqual(len(agents), 1)
        self.assertTrue(agents[0]["online"])
        self.assertEqual(agents[0]["apps"], ["Chrome", "Slack"])


if __name__ == "__main__":
    unittest.main()
