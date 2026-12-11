import hashlib
import json
import os
import sqlite3
import sys
import time
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_auth_http_integration import Client


class FinalSecurityTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.first = Client()
        cls.second = Client()

        for client in (cls.first, cls.second):
            status, data, _ = client.request(
                "/api/session/guest", "POST"
            )

            if status != 200:
                raise RuntimeError(f"Guest creation failed: {data}")

        cls.token = next(
            c.value for c in cls.first.cookies
            if c.name == "cfa_session"
        )

        cls.owner_key = hashlib.sha256(
            f"guest:{cls.token}".encode()
        ).hexdigest()

        cls.owner_root = (
            Path("frontend/private_owned_records")
            / cls.owner_key
        )

        cls.incident = None
        cls.evidence = None
        cls.content = b"CyberFirstAid synthetic evidence test.\n"

    @classmethod
    def tearDownClass(cls):
        # Revoke only the synthetic test sessions.
        for client in (cls.first, cls.second):
            try:
                client.request("/api/session/logout", "POST")
            except Exception:
                pass

    def upload(self, client, incident_id):
        boundary = "CFA-" + uuid.uuid4().hex

        body = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="incidentId"\r\n\r\n'
            f"{incident_id}\r\n"
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="file"; filename="synthetic.txt"\r\n'
            "Content-Type: text/plain\r\n\r\n"
        ).encode()

        body += self.content

        body += f"\r\n--{boundary}--\r\n".encode()

        return client.request(
            "/api/evidence",
            "POST",
            raw=body,
            content_type=f"multipart/form-data; boundary={boundary}",
        )

    def test_01_create_private_legacy_incident(self):
        status, data, _ = self.first.request(
            "/api/incidents",
            "POST",
            payload={
                "incidentType": "phishing",
                "description": "Synthetic evidence isolation test.",
                "incidentDate": "2026-12-11",
                "isOngoing": "no",
            },
        )

        self.assertIn(status, (200, 201), data)
        type(self).incident = data["id"]

    def test_02_legacy_incident_isolation(self):
        status, data, _ = self.second.request("/api/incidents")

        self.assertEqual(status, 200, data)
        self.assertEqual(data["incidents"], [])

    def test_03_owner_can_upload_evidence(self):
        self.assertIsNotNone(self.incident)

        status, data, _ = self.upload(
            self.first, self.incident
        )

        self.assertIn(status, (200, 201), data)

        status, data, _ = self.first.request("/api/evidence")

        self.assertEqual(status, 200, data)
        self.assertEqual(len(data["evidence"]), 1)

        evidence = data["evidence"][0]

        self.assertEqual(evidence["incidentId"], self.incident)

        self.assertEqual(
            evidence["sha256"],
            hashlib.sha256(self.content).hexdigest()
        )

        type(self).evidence = evidence["id"]

    def test_04_other_guest_cannot_link_evidence(self):
        status, _, _ = self.upload(
            self.second, self.incident
        )

        self.assertEqual(status, 404)

    def test_05_evidence_list_isolation(self):
        status, data, _ = self.second.request("/api/evidence")

        self.assertEqual(status, 200)
        self.assertEqual(data["evidence"], [])

    def test_06_other_guest_cannot_verify_evidence(self):
        status, _, _ = self.second.request(
            "/api/evidence/verify",
            "POST",
            payload={"id": self.evidence},
        )

        self.assertEqual(status, 404)

    def test_07_owner_integrity_verification(self):
        status, data, _ = self.first.request(
            "/api/evidence/verify",
            "POST",
            payload={"id": self.evidence},
        )

        self.assertEqual(status, 200, data)
        self.assertEqual(data["integrity"], "VERIFIED")

    def test_08_detect_modified_evidence(self):
        self.assertIsNotNone(self.evidence)

        path = (
            self.owner_root
            / "private_evidence"
            / "files"
            / f"{self.evidence}.txt"
        )

        self.assertTrue(path.is_file())

        original = path.read_bytes()
        self.assertEqual(original, self.content)

        try:
            path.write_bytes(
                original + b"Synthetic modification.\n"
            )

            status, data, _ = self.first.request(
                "/api/evidence/verify",
                "POST",
                payload={"id": self.evidence},
            )

            self.assertEqual(status, 200, data)
            self.assertEqual(data["integrity"], "MODIFIED")

        finally:
            path.write_bytes(original)

        status, data, _ = self.first.request(
            "/api/evidence/verify",
            "POST",
            payload={"id": self.evidence},
        )

        self.assertEqual(status, 200, data)
        self.assertEqual(data["integrity"], "VERIFIED")

    def test_09_private_audit_history(self):
        status, data, _ = self.first.request(
            "/api/evidence/audit"
        )

        self.assertEqual(status, 200, data)
        self.assertGreater(data["totalEvents"], 0)

        status, data, _ = self.second.request(
            "/api/evidence/audit"
        )

        self.assertEqual(status, 200)
        self.assertEqual(data["events"], [])

    def test_10_invalid_evidence_id_rejected(self):
        status, _, _ = self.first.request(
            "/api/evidence/verify",
            "POST",
            payload={"id": "../../private_evidence"},
        )

        self.assertEqual(status, 400)

    def test_11_cross_origin_verification_rejected(self):
        status, _, _ = self.first.request(
            "/api/evidence/verify",
            "POST",
            payload={"id": self.evidence},
            origin="https://untrusted.example",
        )

        self.assertEqual(status, 403)

    def test_12_legacy_assessment_ownership(self):
        status, data, _ = self.first.request(
            "/api/backend/assessment",
            "POST",
            payload={
                "description": (
                    "I received a suspicious email asking "
                    "me to verify my banking password."
                ),
                "answers": {},
            },
        )

        self.assertEqual(status, 200, data)

        incident_id = data["incident_id"]

        status, data, _ = self.first.request(
            f"/api/backend/incidents/{incident_id}"
        )

        self.assertEqual(status, 200, data)

        status, _, _ = self.second.request(
            f"/api/backend/incidents/{incident_id}"
        )

        self.assertEqual(status, 404)

        status, _, _ = self.second.request(
            f"/api/backend/recovery/{incident_id}"
        )

        self.assertEqual(status, 404)

        status, _, _ = self.second.request(
            "/api/backend/emergency/action-plan",
            "POST",
            payload={
                "incident_id": incident_id,
                "category": "phishing",
                "answers": {},
            },
        )

        # An unauthorized request must never create a plan.
        self.assertIn(status, (403, 404, 422))

    def test_13_guest_expiration(self):
        client = Client()

        status, data, _ = client.request(
            "/api/session/guest", "POST"
        )

        self.assertEqual(status, 200, data)

        token = next(
            c.value for c in client.cookies
            if c.name == "cfa_session"
        )

        digest = hashlib.sha256(token.encode()).hexdigest()

        db = Path(os.environ["CFA_TEST_DATABASE"])

        self.assertTrue(db.is_file())

        with sqlite3.connect(db) as connection:
            result = connection.execute(
                "UPDATE guest_sessions "
                "SET expires_at = ? "
                "WHERE token_hash = ?",
                (int(time.time()) - 60, digest),
            )

            self.assertEqual(result.rowcount, 1)

        status, data, _ = client.request(
            "/api/session/status"
        )

        self.assertEqual(status, 200)
        self.assertFalse(data["active"])

        status, _, _ = client.request(
            "/api/backend/platform/dashboard/summary"
        )

        self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main(verbosity=2)
