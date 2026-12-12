import unittest
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from backend.backup_recovery.recovery import (
    calculate_sha256,
    run_recovery_demo
)


class TestBackupRecovery(unittest.TestCase):

    def test_backup_creation(self):
        result = run_recovery_demo()
        self.assertTrue(result["backup_created"])

    def test_file_restoration(self):
        result = run_recovery_demo()
        self.assertTrue(result["file_restored"])

    def test_integrity_verification(self):
        result = run_recovery_demo()
        self.assertTrue(result["integrity_verified"])

    def test_matching_hashes(self):
        result = run_recovery_demo()
        self.assertEqual(
            result["original_sha256"],
            result["backup_sha256"]
        )
        self.assertEqual(
            result["original_sha256"],
            result["restored_sha256"]
        )

    def test_hash_length(self):
        result = run_recovery_demo()
        self.assertEqual(len(result["original_sha256"]), 64)

    def test_recovery_status(self):
        result = run_recovery_demo()
        self.assertEqual(result["status"], "Verified")

    def test_simulation_label(self):
        result = run_recovery_demo()
        self.assertTrue(result["simulated"])

    def test_unique_recovery_ids(self):
        first = run_recovery_demo()
        second = run_recovery_demo()
        self.assertNotEqual(
            first["recovery_id"],
            second["recovery_id"]
        )

    def test_modified_file_detection(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "sample.txt"

            path.write_text("Hello", encoding="utf-8")
            original_hash = calculate_sha256(path)

            path.write_text("Hello123", encoding="utf-8")
            modified_hash = calculate_sha256(path)

            self.assertNotEqual(original_hash, modified_hash)

    def test_missing_file(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "missing.txt"

            with self.assertRaises(FileNotFoundError):
                calculate_sha256(path)

    def test_known_hash(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "sample.txt"
            path.write_bytes(b"Hello")

            expected = hashlib.sha256(b"Hello").hexdigest()

            self.assertEqual(
                calculate_sha256(path),
                expected
            )

    def test_corrupted_backup_rejected(self):
        with patch(
            "backend.backup_recovery.recovery.calculate_sha256",
            side_effect=["a" * 64, "b" * 64]
        ):
            with self.assertRaises(RuntimeError):
                run_recovery_demo()

    def test_restored_hash_mismatch(self):
        with patch(
            "backend.backup_recovery.recovery.calculate_sha256",
            side_effect=["a" * 64, "a" * 64, "b" * 64]
        ):
            result = run_recovery_demo()
            self.assertFalse(result["integrity_verified"])
            self.assertEqual(result["status"], "Failed")

    def test_workspace_cleanup(self):
        workspace = TemporaryDirectory()

        with patch(
            "backend.backup_recovery.recovery.TemporaryDirectory",
            return_value=workspace
        ):
            run_recovery_demo()

        self.assertFalse(Path(workspace.name).exists())


if __name__ == "__main__":
    unittest.main()
