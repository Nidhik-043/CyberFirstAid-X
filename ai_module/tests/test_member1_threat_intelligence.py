import unittest
import hashlib
from unittest.mock import patch

from ai_module.url_intelligence import analyze_url
from ai_module.email_intelligence import analyze_email
from ai_module.file_intelligence import analyze_file


class TestURLIntelligence(unittest.TestCase):

    def test_normal_url(self):
        result = analyze_url("https://example.com/about")
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["severity"], "low")

    def test_suspicious_url(self):
        result = analyze_url("http://192.0.2.1/verify/account")
        self.assertGreaterEqual(result["risk_score"], 30)

    def test_invalid_url(self):
        with self.assertRaises(ValueError):
            analyze_url("not-a-url")

    def test_empty_url(self):
        with self.assertRaises(ValueError):
            analyze_url("")

    def test_no_network_access(self):
        with patch("socket.socket.connect", side_effect=AssertionError("Network blocked")):
            result = analyze_url("https://example.com")
            self.assertFalse(result["network_access"])
            self.assertFalse(result["visited"])


class TestEmailIntelligence(unittest.TestCase):

    def test_normal_email(self):
        result = analyze_email(
            "From: friend@example.com\n"
            "Subject: Meeting\n\n"
            "Our meeting is tomorrow."
        )
        self.assertEqual(result["risk_score"], 0)

    def test_suspicious_email(self):
        result = analyze_email(
            "From: support@example.com\n"
            "Reply-To: unknown@example.org\n"
            "Subject: Urgent action required\n\n"
            "Verify your account.\n"
            "Confirm your password.\n"
            "Share your OTP."
        )
        self.assertGreaterEqual(result["risk_score"], 30)

    def test_empty_email(self):
        with self.assertRaises(ValueError):
            analyze_email("")

    def test_oversized_email(self):
        with self.assertRaises(ValueError):
            analyze_email("A" * 200001)

    def test_no_network_access(self):
        with patch("socket.socket.connect", side_effect=AssertionError("Network blocked")):
            result = analyze_email(
                "From: friend@example.com\n\n"
                "Visit https://example.com"
            )
            self.assertFalse(result["network_access"])


class TestFileIntelligence(unittest.TestCase):

    def test_normal_text(self):
        result = analyze_file("sample.txt", b"Harmless text")
        self.assertEqual(result["detected_format"], "Text")
        self.assertEqual(result["risk_score"], 0)

    def test_sha256(self):
        data = b"Harmless test content"
        result = analyze_file("sample.txt", data)
        self.assertEqual(
            result["sha256"],
            hashlib.sha256(data).hexdigest()
        )

    def test_pdf_signature(self):
        result = analyze_file("sample.pdf", b"%PDF-1.7")
        self.assertEqual(result["detected_format"], "PDF")

    def test_extension_mismatch(self):
        result = analyze_file("sample.png", b"%PDF-1.7")
        self.assertEqual(result["risk_score"], 30)
        self.assertEqual(result["severity"], "medium")

    def test_webp_signature(self):
        data = b"RIFF\x0c\x00\x00\x00WEBPVP8 \x00\x00\x00\x00"
        result = analyze_file("sample.webp", data)
        self.assertEqual(result["detected_format"], "WebP")
        self.assertEqual(result["risk_score"], 0)

    def test_double_extension(self):
        result = analyze_file("sample.pdf.exe", b"MZ")
        codes = [item["code"] for item in result["indicators"]]
        self.assertIn("misleading_double_extension", codes)

    def test_unsafe_filename(self):
        with self.assertRaises(ValueError):
            analyze_file("../sample.txt", b"Harmless")

    def test_empty_file(self):
        with self.assertRaises(ValueError):
            analyze_file("sample.txt", b"")

    def test_oversized_file(self):
        with self.assertRaises(ValueError):
            analyze_file("sample.txt", b"A" * (10 * 1024 * 1024 + 1))

    def test_static_analysis_safety(self):
        result = analyze_file("sample.txt", b"Harmless")
        self.assertFalse(result["executed"])
        self.assertFalse(result["network_access"])


if __name__ == "__main__":
    unittest.main()
