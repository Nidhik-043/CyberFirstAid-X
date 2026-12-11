import hashlib
import json
import os
import unittest
import urllib.request
import urllib.error
import http.cookiejar


BASE = os.environ.get(
    "CFA_TEST_FRONTEND",
    "http://127.0.0.1:3100",
)

ORIGIN = BASE


class Client:

    def __init__(self):
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies)
        )

    def request(
        self, path, method="GET", payload=None,
        raw=None, headers=None, origin=ORIGIN
    ):
        request_headers = {"Origin": origin}

        if headers:
            request_headers.update(headers)

        data = raw

        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            request_headers["Content-Type"] = "application/json"

        request = urllib.request.Request(
            BASE + path,
            data=data,
            headers=request_headers,
            method=method,
        )

        try:
            response = self.opener.open(request, timeout=45)
        except urllib.error.HTTPError as exc:
            response = exc

        with response:
            content = response.read()

            try:
                content = json.loads(content)
            except (ValueError, UnicodeError):
                content = content.decode("utf-8", errors="replace")

            return response.status, content


@unittest.skipUnless(
    os.environ.get("CFA_SCANNER_E2E") == "1",
    "Requires disposable frontend and backend servers",
)
class TestScannerEndToEnd(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.anonymous = Client()
        cls.owner = Client()
        cls.other = Client()

        for client in (cls.owner, cls.other):
            status, data = client.request(
                "/api/session/guest", "POST"
            )
            if status not in (200, 201):
                raise RuntimeError(str(data))

        cls.findings = []
        cls.finding_verdicts = {}

    def scan(self, mode, payload=None, raw=None, headers=None):
        status, data = self.owner.request(
            "/api/backend/threats/" + mode,
            "POST",
            payload=payload,
            raw=raw,
            headers=headers,
        )

        self.assertEqual(status, 200, data)
        self.assertTrue(data["success"])
        self.assertTrue(data["integration"]["persisted"])

        finding = data["integration"]["result_id"]
        self.findings.append(finding)
        self.finding_verdicts[finding] = data["integration"]["verdict"]

        return data

    def test_01_scanner_page_available(self):
        status, _ = self.anonymous.request("/threat-scanner")
        self.assertEqual(status, 200)

    def test_02_public_health(self):
        status, data = self.anonymous.request(
            "/api/backend/threats/health"
        )
        self.assertEqual(status, 200, data)

    def test_03_anonymous_scan_denied(self):
        status, _ = self.anonymous.request(
            "/api/backend/threats/url",
            "POST",
            payload={"url": "https://example.com"},
        )
        self.assertEqual(status, 401)

    def test_04_guest_session_active(self):
        status, data = self.owner.request("/api/session/status")
        self.assertEqual(status, 200)
        self.assertTrue(data["active"])

    def test_05_url_scan(self):
        result = self.scan(
            "url",
            payload={
                "url": "http://192.0.2.1/verify/account"
            },
        )
        self.assertEqual(
            result["integration"]["category"], "phishing"
        )
        self.assertFalse(result["data"]["network_access"])

    def test_06_email_scan(self):
        result = self.scan(
            "email",
            payload={
                "email": (
                    "From: demo@example.com\n"
                    "Subject: Urgent account verification\n\n"
                    "Please verify your account."
                )
            },
        )
        self.assertEqual(
            result["integration"]["category"], "email"
        )

    def test_07_file_scan(self):
        content = b"Harmless synthetic security test."

        result = self.scan(
            "file",
            raw=content,
            headers={
                "Content-Type": "application/octet-stream",
                "X-Filename": "security-demo.txt",
            },
        )

        self.assertEqual(
            result["integration"]["category"], "malware"
        )
        self.assertEqual(
            result["data"]["filename"], "security-demo.txt"
        )
        self.assertEqual(
            result["data"]["sha256"],
            hashlib.sha256(content).hexdigest(),
        )
        self.assertFalse(result["data"]["executed"])

    def test_08_unique_finding_ids(self):
        self.assertEqual(len(self.findings), 3)
        self.assertEqual(len(set(self.findings)), 3)

    def test_09_dashboard_contains_findings(self):
        status, data = self.owner.request(
            "/api/backend/platform/dashboard/summary?mode=actual"
        )
        self.assertEqual(status, 200, data)

        serialized = json.dumps(data)

        for finding in self.findings:
            self.assertIn(finding, serialized)

        print("[PASS] All three scanner findings visible in dashboard")

    def test_10_other_dashboard_isolated(self):
        status, data = self.other.request(
            "/api/backend/platform/dashboard/summary?mode=actual"
        )
        self.assertEqual(status, 200, data)

        serialized = json.dumps(data)

        for finding in self.findings:
            self.assertNotIn(finding, serialized)

    def test_11_incident_available_findings(self):
        status, data = self.owner.request(
            "/api/backend/platform/incidents/available-findings?mode=actual"
        )
        self.assertEqual(status, 200, data)

        available = {
            item["result_id"] for item in data["items"]
        }

        eligible = {
            finding
            for finding, verdict in self.finding_verdicts.items()
            if verdict in {"suspicious", "malicious"}
        }

        excluded = set(self.findings) - eligible

        self.assertTrue(
            eligible,
            "Expected at least one suspicious synthetic finding",
        )

        self.assertTrue(
            excluded,
            "Expected at least one non-eligible synthetic finding",
        )

        self.assertEqual(available, eligible)

        for finding in excluded:
            self.assertNotIn(finding, available)

        print("[PASS] Eligible findings:", len(eligible))
        print("[PASS] Non-eligible findings excluded:", len(excluded))

    def test_12_other_incident_findings_isolated(self):
        status, data = self.other.request(
            "/api/backend/platform/incidents/available-findings?mode=actual"
        )
        self.assertEqual(status, 200, data)

        self.assertEqual(data["items"], [])

        for finding in self.findings:
            self.assertNotIn(
                finding,
                json.dumps(data),
            )

    def test_13_cross_origin_denied(self):
        status, _ = self.owner.request(
            "/api/backend/threats/url",
            "POST",
            payload={"url": "https://example.com"},
            origin="https://untrusted.example",
        )
        self.assertEqual(status, 403)

    def test_14_missing_filename_denied(self):
        status, _ = self.owner.request(
            "/api/backend/threats/file",
            "POST",
            raw=b"Harmless",
            headers={
                "Content-Type": "application/octet-stream"
            },
        )
        self.assertEqual(status, 400)

    def test_15_oversized_file_denied(self):
        status, _ = self.owner.request(
            "/api/backend/threats/file",
            "POST",
            raw=b"A" * (10 * 1024 * 1024 + 1),
            headers={
                "Content-Type": "application/octet-stream",
                "X-Filename": "oversized.txt",
            },
        )
        self.assertEqual(status, 413)

    def test_16_unknown_scanner_endpoint_denied(self):
        status, _ = self.owner.request(
            "/api/backend/threats/unknown"
        )
        self.assertEqual(status, 404)

    def test_17_logout(self):
        status, data = self.owner.request(
            "/api/session/logout", "POST"
        )
        self.assertIn(status, (200, 204), data)

        status, _ = self.owner.request(
            "/api/backend/threats/url",
            "POST",
            payload={"url": "https://example.com"},
        )
        self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main()
