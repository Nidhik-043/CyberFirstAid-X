import json
import unittest

import os
from pathlib import Path

from fastapi.testclient import TestClient
from backend.main import app
from backend.database import engine
from backend.migrations import migrate
from backend.ownership_service import SessionService

client = None


class RansomwareAPITests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        global client

        if os.environ.get("CFA_MEMBER2_TEST") != "1":
            raise RuntimeError("Disposable test environment required")

        expected = os.environ.get("CYBERFIRSTAID_DATABASE_URL")

        if not expected or not expected.startswith("sqlite:///"):
            raise RuntimeError("Isolated SQLite database required")

        expected_path = Path(
            expected.removeprefix("sqlite:///")
        ).resolve()

        actual_path = Path(engine.url.database).resolve()

        if actual_path != expected_path:
            raise RuntimeError("Unexpected database connection")

        if expected_path.name != "member2-test.db":
            raise RuntimeError("Unexpected test database filename")

        migrate(engine)

        cls.sessions = SessionService()
        cls.token = cls.sessions.create_guest()["access_token"]

        client = TestClient(
            app,
            headers={"Authorization": "Bearer " + cls.token},
        )

    @classmethod
    def tearDownClass(cls):
        if client is not None:
            client.close()

        cls.sessions.revoke_guest(cls.token)


    def test_health(self):
        response = client.get("/api/ransomware/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "available")

    def test_normal_simulation(self):
        response = client.post(
            "/api/ransomware/simulate",
            json={"scenario": "normal"}
        )
        self.assertEqual(response.status_code, 200)
        result = response.json()["detection"]
        self.assertEqual(result["risk_score"], 0)
        self.assertFalse(result["alert"])

    def test_suspicious_simulation(self):
        response = client.post(
            "/api/ransomware/simulate",
            json={"scenario": "suspicious"}
        )
        self.assertEqual(response.status_code, 200)
        result = response.json()["detection"]
        self.assertEqual(result["risk_score"], 100)
        self.assertEqual(result["risk_level"].lower(), "critical")
        self.assertTrue(result["alert"])

    def test_invalid_scenario(self):
        response = client.post(
            "/api/ransomware/simulate",
            json={"scenario": "invalid"}
        )
        self.assertEqual(response.status_code, 422)

    def test_recovery(self):
        response = client.post("/api/ransomware/recover")
        self.assertEqual(response.status_code, 200)
        result = response.json()["recovery"]
        self.assertTrue(result["integrity_verified"])

    def test_recovery_hashes(self):
        response = client.post("/api/ransomware/recover")
        self.assertEqual(response.status_code, 200)
        result = response.json()["recovery"]
        self.assertEqual(
            result["original_sha256"],
            result["restored_sha256"]
        )

    def test_guidance(self):
        response = client.get("/api/ransomware/guidance")
        self.assertEqual(response.status_code, 200)
        self.assertGreater(
            len(response.json()["trusted_resources"]), 0
        )

    def test_detection_evidence(self):
        response = client.post(
            "/api/ransomware/simulate",
            json={"scenario": "suspicious"}
        )
        self.assertEqual(response.status_code, 200)
        report = response.json()["evidence_report"]
        self.assertTrue(report["filename"].endswith(".txt"))
        self.assertEqual(report["content_type"], "text/plain")
        content = json.loads(report["content"])
        self.assertTrue(content["simulated"])
        self.assertEqual(content["result"]["risk_score"], 100)

    def test_recovery_evidence(self):
        response = client.post("/api/ransomware/recover")
        self.assertEqual(response.status_code, 200)
        report = response.json()["evidence_report"]
        content = json.loads(report["content"])
        self.assertEqual(content["report_type"], "backup_recovery")
        self.assertTrue(content["result"]["integrity_verified"])



    def test_anonymous_simulation_rejected(self):
        with TestClient(app) as anonymous:
            response = anonymous.post(
                "/api/ransomware/simulate",
                json={"scenario": "normal"},
            )
            self.assertEqual(response.status_code, 401)

    def test_anonymous_recovery_rejected(self):
        with TestClient(app) as anonymous:
            response = anonymous.post("/api/ransomware/recover")
            self.assertEqual(response.status_code, 401)

    def test_anonymous_guidance_rejected(self):
        with TestClient(app) as anonymous:
            response = anonymous.get("/api/ransomware/guidance")
            self.assertEqual(response.status_code, 401)

    def test_invalid_session_rejected(self):
        with TestClient(app) as invalid:
            response = invalid.post(
                "/api/ransomware/simulate",
                json={"scenario": "normal"},
                headers={"Authorization": "Bearer invalid-token"},
            )
            self.assertEqual(response.status_code, 401)

    def test_simulation_persistence(self):
        response = client.post(
            "/api/ransomware/simulate",
            json={"scenario": "suspicious"},
        )
        self.assertEqual(response.status_code, 200, response.text)

        integration = response.json()["integration"]

        self.assertTrue(integration["persisted"])
        self.assertEqual(integration["mode"], "simulated")
        self.assertEqual(integration["category"], "ransomware")
        self.assertTrue(integration["result_id"])
        self.assertTrue(integration["simulation_id"])

    def test_restoration_persistence(self):
        response = client.post("/api/ransomware/recover")

        self.assertEqual(response.status_code, 200, response.text)

        integration = response.json()["integration"]

        self.assertTrue(integration["persisted"])
        self.assertTrue(integration["integrity_verified"])
        self.assertEqual(integration["mode"], "simulated")
        self.assertEqual(integration["status"], "completed")
        self.assertTrue(integration["incident_id"])
        self.assertTrue(integration["restoration_id"])


if __name__ == "__main__":
    unittest.main()
