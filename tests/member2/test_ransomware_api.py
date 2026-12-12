import json
import unittest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.ransomware.routes import router


app = FastAPI()
app.include_router(router)

client = TestClient(app)


class RansomwareAPITests(unittest.TestCase):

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


if __name__ == "__main__":
    unittest.main()
