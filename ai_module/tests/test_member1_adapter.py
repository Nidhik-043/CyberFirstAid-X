import json
import unittest
from copy import deepcopy

from ai_module.url_intelligence import analyze_url
from ai_module.email_intelligence import analyze_email
from ai_module.file_intelligence import analyze_file
from backend.member1_adapter import adapt_member1_result


class TestMember1Adapter(unittest.TestCase):

    def test_url_category(self):
        result = adapt_member1_result(
            analyze_url("https://example.com")
        )
        self.assertEqual(result["category"], "phishing")
        self.assertEqual(result["subject"]["kind"], "url")

    def test_email_category(self):
        result = adapt_member1_result(
            analyze_email("From: test@example.com\n\nHello")
        )
        self.assertEqual(result["category"], "email")
        self.assertEqual(result["subject"]["kind"], "message")

    def test_file_category(self):
        result = adapt_member1_result(
            analyze_file("sample.txt", b"Harmless test")
        )
        self.assertEqual(result["category"], "malware")
        self.assertEqual(result["subject"]["kind"], "file")

    def test_score_preserved(self):
        source = analyze_url("http://192.0.2.1/verify/account")
        result = adapt_member1_result(source)
        self.assertEqual(
            result["detector_risk"]["score"],
            source["risk_score"],
        )

    def test_severity_boundaries(self):
        for score, severity in [
            (0, "low"),
            (29, "low"),
            (30, "medium"),
            (59, "medium"),
            (60, "high"),
            (69, "high"),
            (70, "high"),
            (84, "high"),
            (85, "critical"),
            (100, "critical"),
        ]:
            with self.subTest(score=score):
                source = analyze_url("https://example.com")
                source["risk_score"] = score
                source["severity"] = (
                    "high" if score >= 70
                    else "medium" if score >= 30
                    else "low"
                )
                result = adapt_member1_result(source)
                self.assertEqual(
                    result["detector_risk"]["severity"],
                    severity,
                )

    def test_no_confirmed_malicious_claim(self):
        source = analyze_url("https://example.com")
        source["risk_score"] = 100
        source["severity"] = "high"
        result = adapt_member1_result(source)
        self.assertEqual(result["verdict"], "suspicious")

    def test_low_risk_not_confirmed_safe(self):
        result = adapt_member1_result(
            analyze_url("https://example.com")
        )
        self.assertEqual(result["verdict"], "inconclusive")

    def test_no_fabricated_confidence(self):
        result = adapt_member1_result(
            analyze_url("https://example.com")
        )
        self.assertIsNone(result["confidence"])

    def test_sensitive_url_not_stored(self):
        source = analyze_url(
            "https://private-user:secret-example@example.com"
        )
        result = json.dumps(adapt_member1_result(source))
        self.assertNotIn("private-user", result)
        self.assertNotIn("secret-example", result)
        self.assertNotIn("example.com", result)

    def test_sensitive_email_not_stored(self):
        source = analyze_email(
            "From: private@example.com\n"
            "Subject: Confidential sample\n\n"
            "Private message content"
        )
        result = json.dumps(adapt_member1_result(source))
        self.assertNotIn("private@example.com", result)
        self.assertNotIn("Confidential sample", result)
        self.assertNotIn("Private message content", result)

    def test_sensitive_filename_not_stored(self):
        source = analyze_file(
            "private-document.txt",
            b"Confidential content",
        )
        result = json.dumps(adapt_member1_result(source))
        self.assertNotIn("private-document.txt", result)
        self.assertNotIn("Confidential content", result)

    def test_source_not_modified(self):
        source = analyze_url("https://example.com")
        original = deepcopy(source)
        adapt_member1_result(source)
        self.assertEqual(source, original)

    def test_actual_provenance(self):
        result = adapt_member1_result(
            analyze_url("https://example.com")
        )
        self.assertEqual(result["mode"], "actual")
        self.assertIsNone(result["simulation_id"])

    def test_static_limitations(self):
        result = adapt_member1_result(
            analyze_file("sample.txt", b"Harmless")
        )
        self.assertEqual(result["status"], "partial")
        self.assertIn(
            "NO_ANTIVIRUS_SIGNATURE_SCAN",
            result["limitations"],
        )

    def test_invalid_score(self):
        source = analyze_url("https://example.com")
        source["risk_score"] = 101
        with self.assertRaises(ValueError):
            adapt_member1_result(source)

    def test_invalid_module(self):
        source = analyze_url("https://example.com")
        source["module"] = "unknown"
        with self.assertRaises(ValueError):
            adapt_member1_result(source)

    def test_invalid_native_severity(self):
        source = analyze_url("https://example.com")
        source["severity"] = "high"
        with self.assertRaises(ValueError):
            adapt_member1_result(source)

    def test_network_access_rejected(self):
        source = analyze_url("https://example.com")
        source["network_access"] = True
        with self.assertRaises(ValueError):
            adapt_member1_result(source)

    def test_file_execution_rejected(self):
        source = analyze_file("sample.txt", b"Harmless")
        source["executed"] = True
        with self.assertRaises(ValueError):
            adapt_member1_result(source)

    def test_simulation_mislabel_rejected(self):
        source = analyze_url("https://example.com")
        source["simulated"] = True
        with self.assertRaises(ValueError):
            adapt_member1_result(source)

    def test_unique_scan_identifiers(self):
        source = analyze_url("https://example.com")
        first = adapt_member1_result(source)
        second = adapt_member1_result(source)
        self.assertNotEqual(
            first["result_id"], second["result_id"]
        )

    def test_duplicate_indicators_normalized(self):
        source = analyze_url("http://example.com")
        source["indicators"] += deepcopy(source["indicators"])
        result = adapt_member1_result(source)
        codes = [item["code"] for item in result["indicators"]]
        self.assertEqual(len(codes), len(set(codes)))


if __name__ == "__main__":
    unittest.main()
