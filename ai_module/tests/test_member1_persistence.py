import json
import os
import unittest

from fastapi.testclient import TestClient
from sqlalchemy import select

from backend.main import app
from backend.database import transaction
from backend.platform_models import DetectionRecord
from backend.ownership_models import DetectionOwnership
from backend.ownership_service import SessionService
from backend.request_authorization import current_principal
from backend.threat_intelligence import UnifiedThreatIntelligence


class TestMember1Persistence(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        if os.environ.get("CFA_MEMBER1_TEST") != "1":
            raise RuntimeError("Disposable test environment required")

        from backend.database import engine
        from backend.migrations import migrate
        from sqlalchemy import inspect

        migrate(engine)

        required_tables = {
            "guest_sessions",
            "user_accounts",
            "detection_results",
            "detection_ownership",
        }

        existing_tables = set(inspect(engine).get_table_names())

        missing = required_tables - existing_tables

        if missing:
            raise RuntimeError(
                "Missing migrated tables: " + ", ".join(sorted(missing))
            )

        print("[PASS] Required database tables initialized")

        cls.client = TestClient(app)
        cls.sessions = SessionService()

        cls.first_token = cls.sessions.create_guest()["access_token"]
        cls.second_token = cls.sessions.create_guest()["access_token"]

        cls.first = cls.sessions.resolve(cls.first_token)
        cls.second = cls.sessions.resolve(cls.second_token)

        cls.first_headers = {
            "Authorization": "Bearer " + cls.first_token
        }

        cls.second_headers = {
            "Authorization": "Bearer " + cls.second_token
        }

    @classmethod
    def tearDownClass(cls):
        cls.client.close()

    def scan_url(self):
        response = self.client.post(
            "/api/threats/url",
            json={"url": "http://192.0.2.1/verify/account"},
            headers=self.first_headers,
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_01_public_health(self):
        response = self.client.get("/api/threats/health")
        self.assertEqual(response.status_code, 200)

    def test_02_anonymous_url_denied(self):
        response = self.client.post(
            "/api/threats/url",
            json={"url": "https://example.com"},
        )
        self.assertEqual(response.status_code, 401)

    def test_03_anonymous_email_denied(self):
        response = self.client.post(
            "/api/threats/email",
            json={"email": "Harmless test"},
        )
        self.assertEqual(response.status_code, 401)

    def test_04_anonymous_file_denied(self):
        response = self.client.post(
            "/api/threats/file",
            content=b"Harmless",
            headers={
                "X-Filename": "sample.txt",
                "Content-Type": "application/octet-stream",
            },
        )
        self.assertEqual(response.status_code, 401)

    def test_05_url_persistence(self):
        result = self.scan_url()
        self.assertTrue(result["integration"]["persisted"])
        self.assertEqual(
            result["integration"]["category"], "phishing"
        )

        with transaction(write=False) as db:
            row = db.get(
                DetectionRecord,
                result["integration"]["result_id"],
            )
            self.assertIsNotNone(row)

    def test_06_email_persistence(self):
        response = self.client.post(
            "/api/threats/email",
            json={"email": "From: test@example.com\n\nHello"},
            headers=self.first_headers,
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(
            response.json()["integration"]["category"], "email"
        )

    def test_07_file_persistence(self):
        response = self.client.post(
            "/api/threats/file",
            content=b"Harmless synthetic file",
            headers={
                **self.first_headers,
                "X-Filename": "sample.txt",
                "Content-Type": "application/octet-stream",
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(
            response.json()["integration"]["category"], "malware"
        )

    def test_08_correct_record_owner(self):
        result_id = self.scan_url()["integration"]["result_id"]

        with transaction(write=False) as db:
            owner = db.get(DetectionOwnership, result_id)
            self.assertIsNotNone(owner)
            self.assertEqual(owner.owner_key, self.first.owner_key)

    def test_09_cross_owner_isolation(self):
        result_id = self.scan_url()["integration"]["result_id"]

        token = current_principal.set(self.second)

        try:
            with transaction(write=False) as db:
                row = db.scalar(
                    select(DetectionRecord).where(
                        DetectionRecord.result_id == result_id
                    )
                )
                self.assertIsNone(row)
        finally:
            current_principal.reset(token)

    def test_10_owner_can_read_finding(self):
        result_id = self.scan_url()["integration"]["result_id"]

        token = current_principal.set(self.first)

        try:
            with transaction(write=False) as db:
                row = db.scalar(
                    select(DetectionRecord).where(
                        DetectionRecord.result_id == result_id
                    )
                )
                self.assertIsNotNone(row)
        finally:
            current_principal.reset(token)

    def test_11_invalid_scan_not_persisted(self):
        with transaction(write=False) as db:
            before = len(db.scalars(select(DetectionRecord)).all())

        response = self.client.post(
            "/api/threats/url",
            json={"url": "invalid-url"},
            headers=self.first_headers,
        )

        self.assertEqual(response.status_code, 400)

        with transaction(write=False) as db:
            after = len(db.scalars(select(DetectionRecord)).all())

        self.assertEqual(before, after)

    def test_12_raw_url_not_persisted(self):
        response = self.client.post(
            "/api/threats/url",
            json={
                "url": "https://private-user:secret-example@example.com"
            },
            headers=self.first_headers,
        )
        self.assertEqual(response.status_code, 200, response.text)

        result_id = response.json()["integration"]["result_id"]

        with transaction(write=False) as db:
            row = db.get(DetectionRecord, result_id)

            stored = json.dumps({
                column.name: getattr(row, column.name)
                for column in row.__table__.columns
            }, default=str)

            self.assertNotIn("private-user", stored)
            self.assertNotIn("secret-example", stored)
            self.assertNotIn("example.com", stored)

    def test_13_original_response_preserved(self):
        result = self.scan_url()

        self.assertTrue(result["success"])
        self.assertEqual(result["schema_version"], "1.0")
        self.assertEqual(
            result["data"]["module"], "url_intelligence"
        )
        self.assertEqual(
            result["data"]["risk_score"],
            result["integration"]["normalized_risk"]["score"],
        )

    def test_14_invalid_session_denied(self):
        response = self.client.post(
            "/api/threats/url",
            json={"url": "https://example.com"},
            headers={"Authorization": "Bearer invalid-token"},
        )
        self.assertEqual(response.status_code, 401)


if __name__ == "__main__":
    unittest.main()
