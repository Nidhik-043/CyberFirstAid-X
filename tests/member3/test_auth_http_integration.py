"""HTTP integration tests for CyberFirstAid authentication.

Run only against disposable local test servers.
"""

import hashlib
import json
import os
import time
import unittest
import uuid
import urllib.request
import urllib.error
import http.cookiejar


BASE = os.environ.get(
    "CFA_TEST_FRONTEND",
    "http://127.0.0.1:3100",
)

ORIGIN = "http://localhost:3000"


class Client:

    def __init__(self):
        self.cookies = http.cookiejar.CookieJar()

        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies)
        )

    def request(
        self,
        path,
        method="GET",
        payload=None,
        raw=None,
        content_type=None,
        origin=ORIGIN,
    ):
        headers = {"Accept": "application/json"}

        if origin is not None:
            headers["Origin"] = origin

        body = raw

        if payload is not None:
            body = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"

        if content_type:
            headers["Content-Type"] = content_type

        request = urllib.request.Request(
            BASE + path,
            data=body,
            headers=headers,
            method=method,
        )

        try:
            response = self.opener.open(request, timeout=45)
        except urllib.error.HTTPError as error:
            response = error

        with response:
            content = response.read()
            headers = {
                key.lower(): value
                for key, value in response.headers.items()
            }

            try:
                data = json.loads(content)
            except (ValueError, UnicodeDecodeError):
                data = content

            return response.status, data, headers


class AuthenticationIntegrationTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.first = Client()
        cls.second = Client()
        cls.anonymous = Client()

        for client in (cls.first, cls.second):
            status, data, headers = client.request(
                "/api/session/guest",
                "POST",
            )

            if status != 200:
                raise RuntimeError(
                    f"Guest creation failed: {status} {data}"
                )

            if "access_token" in data:
                raise RuntimeError("Session token exposed to browser")

            cookie = headers.get("set-cookie", "")

            if "httponly" not in cookie.lower():
                raise RuntimeError("HttpOnly cookie missing. Set-Cookie present: " + str(bool(cookie)))

            if "samesite=lax" not in cookie.lower():
                raise RuntimeError("SameSite cookie missing")

        cls.incident_id = None

    def test_01_public_homepage(self):
        status, _, _ = self.anonymous.request("/")
        self.assertEqual(status, 200)

    def test_02_anonymous_session(self):
        status, data, _ = self.anonymous.request(
            "/api/session/status"
        )

        self.assertEqual(status, 200)
        self.assertFalse(data["active"])

    def test_03_private_dashboard_rejected(self):
        status, _, _ = self.anonymous.request(
            "/api/backend/platform/dashboard/summary"
        )

        self.assertEqual(status, 401)

    def test_04_private_incidents_rejected(self):
        status, _, _ = self.anonymous.request(
            "/api/backend/platform/incidents"
        )

        self.assertEqual(status, 401)

    def test_05_private_evidence_rejected(self):
        status, _, _ = self.anonymous.request(
            "/api/evidence"
        )

        self.assertEqual(status, 401)

    def test_06_private_audit_rejected(self):
        status, _, _ = self.anonymous.request(
            "/api/evidence/audit"
        )

        self.assertEqual(status, 401)

    def test_07_guest_session_valid(self):
        status, data, _ = self.first.request(
            "/api/session/status"
        )

        self.assertEqual(status, 200)
        self.assertTrue(data["active"])
        self.assertEqual(data["session_type"], "guest")

    def test_08_dashboard_authenticated(self):
        status, data, _ = self.first.request(
            "/api/backend/platform/dashboard/summary"
        )

        self.assertEqual(status, 200, data)

    def test_09_cross_origin_mutation_rejected(self):
        status, _, _ = self.first.request(
            "/api/backend/platform/incidents",
            "POST",
            payload={},
            origin="https://untrusted.example",
        )

        self.assertEqual(status, 403)

    def test_10_create_owned_incident(self):
        status, data, _ = self.first.request(
            "/api/backend/platform/incidents",
            "POST",
            payload={
                "schema_version": "1.0",
                "mode": "actual",
                "category": "phishing",
                "title": "Synthetic authentication test incident",
            },
        )

        self.assertEqual(status, 201, data)

        type(self).incident_id = data["id"]

    def test_11_owner_can_read_incident(self):
        self.assertIsNotNone(self.incident_id)

        status, data, _ = self.first.request(
            f"/api/backend/platform/incidents/{self.incident_id}"
        )

        self.assertEqual(status, 200, data)

    def test_12_other_guest_cannot_read_incident(self):
        self.assertIsNotNone(self.incident_id)

        status, _, _ = self.second.request(
            f"/api/backend/platform/incidents/{self.incident_id}"
        )

        self.assertEqual(status, 404)

    def test_13_other_guest_cannot_resolve_incident(self):
        self.assertIsNotNone(self.incident_id)

        status, _, _ = self.second.request(
            f"/api/backend/platform/incidents/{self.incident_id}/status",
            "PATCH",
            payload={
                "schema_version": "1.0",
                "mode": "actual",
                "action": "resolve",
            },
        )

        self.assertEqual(status, 404)

    def test_14_other_guest_cannot_read_report(self):
        status, _, _ = self.second.request(
            f"/api/backend/platform/reports/{self.incident_id}"
        )

        self.assertEqual(status, 404)

    def test_15_other_guest_cannot_download_report(self):
        status, _, _ = self.second.request(
            f"/api/backend/platform/reports/{self.incident_id}/download/pdf"
        )

        self.assertEqual(status, 404)

    def test_16_owner_can_read_report(self):
        status, data, _ = self.first.request(
            f"/api/backend/platform/reports/{self.incident_id}"
        )

        self.assertEqual(status, 200, data)

    def test_17_owner_can_download_pdf(self):
        status, data, _ = self.first.request(
            f"/api/backend/platform/reports/{self.incident_id}/download/pdf"
        )

        self.assertEqual(status, 200)
        self.assertIsInstance(data, bytes)
        self.assertTrue(data.startswith(b"%PDF"))

    def test_18_cross_owner_recovery_rejected(self):
        status, _, _ = self.second.request(
            f"/api/backend/platform/recovery/{self.incident_id}"
        )

        self.assertEqual(status, 404)

    def test_19_cross_owner_response_rejected(self):
        status, _, _ = self.second.request(
            f"/api/backend/platform/response/{self.incident_id}"
        )

        self.assertEqual(status, 404)

    def test_20_registration_and_login(self):
        client = Client()

        email = f"synthetic-{uuid.uuid4().hex}@example.com"
        password = "Synthetic-Test-Password-2026!"

        status, data, _ = client.request(
            "/api/session/register",
            "POST",
            payload={
                "display_name": "Synthetic Test Account",
                "email": email,
                "password": password,
            },
        )

        self.assertEqual(status, 201, data)

        status, data, _ = client.request(
            "/api/session/login",
            "POST",
            payload={
                "email": email,
                "password": password,
            },
        )

        self.assertEqual(status, 200, data)
        self.assertNotIn("access_token", data)

        status, data, _ = client.request(
            "/api/session/status"
        )

        self.assertEqual(status, 200)
        self.assertTrue(data["active"])
        self.assertEqual(data["session_type"], "user")

        status, data, _ = client.request(
            "/api/backend/platform/incidents"
        )

        self.assertEqual(status, 200, data)
        self.assertEqual(data["total"], 0)

        status, _, _ = client.request(
            "/api/session/logout",
            "POST",
        )

        self.assertEqual(status, 200)

        status, _, _ = client.request(
            "/api/backend/platform/dashboard/summary"
        )

        self.assertEqual(status, 401)

    def test_21_public_emergency_categories(self):
        status, data, _ = self.anonymous.request(
            "/api/backend/emergency/categories"
        )

        self.assertEqual(status, 200, data)
        self.assertEqual(len(data["categories"]), 8)

    def test_22_guest_logout_and_revocation(self):
        client = Client()

        status, _, _ = client.request(
            "/api/session/guest",
            "POST",
        )

        self.assertEqual(status, 200)

        token = next(
            cookie.value
            for cookie in client.cookies
            if cookie.name == "cfa_session"
        )

        status, _, _ = client.request(
            "/api/session/logout",
            "POST",
        )

        self.assertEqual(status, 200)

        request = urllib.request.Request(
            BASE + "/api/backend/platform/dashboard/summary",
            headers={
                "Cookie": f"cfa_session={token}"
            },
        )

        with self.assertRaises(urllib.error.HTTPError) as result:
            urllib.request.urlopen(request, timeout=20)

        self.assertEqual(result.exception.code, 401)
        result.exception.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
