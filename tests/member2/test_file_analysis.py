
import unittest
import hashlib

from backend.ransomware.file_analysis import (
    analyse_file,
    calculate_entropy,
    MAX_SIZE
)


class FileAnalysisTests(unittest.TestCase):

    def test_normal_file(self):
        result = analyse_file("sample.txt", b"Hello world")
        self.assertEqual(result["risk_level"], "Low")

    def test_sha256(self):
        data = b"Harmless sample"
        result = analyse_file("sample.txt", data)
        self.assertEqual(
            result["sha256"],
            hashlib.sha256(data).hexdigest()
        )

    def test_suspicious_extension(self):
        result = analyse_file("sample.locked", b"Sample")
        self.assertGreaterEqual(result["risk_score"], 35)

    def test_double_extension(self):
        result = analyse_file("sample.pdf.exe", b"Harmless sample")
        self.assertIn(
            "Potentially misleading double extension",
            result["indicators"]
        )

    def test_signature_mismatch(self):
        result = analyse_file("sample.txt", b"%PDF-1.7")
        self.assertIn(
            "Possible file signature mismatch",
            result["indicators"]
        )

    def test_empty_file(self):
        with self.assertRaises(ValueError):
            analyse_file("empty.txt", b"")

    def test_oversized_file(self):
        with self.assertRaises(ValueError):
            analyse_file("large.txt", b"x" * (MAX_SIZE + 1))

    def test_entropy(self):
        self.assertAlmostEqual(calculate_entropy(b"AAAA"), 0)

    def test_evidence_report(self):
        result = analyse_file("sample.txt", b"Sample")
        self.assertIn(
            result["sha256"],
            result["evidence_report"]["content"]
        )

    def test_filename_sanitisation(self):
        result = analyse_file("../sample.txt", b"Sample")
        self.assertEqual(result["filename"], "sample.txt")


if __name__ == "__main__":
    unittest.main()
