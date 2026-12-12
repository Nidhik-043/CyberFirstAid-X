"""Safe sample backup and recovery demonstration."""

import hashlib
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4


def calculate_sha256(file_path):
    """Calculate the SHA-256 fingerprint of a file."""

    digest = hashlib.sha256()

    with Path(file_path).open("rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            digest.update(chunk)

    return digest.hexdigest()


def run_recovery_demo():
    """Restore a synthetic sample file in an isolated workspace."""

    with TemporaryDirectory(prefix="cyberfirstaid_demo_") as workspace:

        root = Path(workspace)

        original_dir = root / "original"
        backup_dir = root / "backup"
        restored_dir = root / "restored"

        for directory in (
            original_dir,
            backup_dir,
            restored_dir
        ):
            directory.mkdir()

        original = original_dir / "assignment.txt"
        backup = backup_dir / "assignment.txt"
        restored = restored_dir / "assignment.txt"

        original.write_text(
            "My college assignment - safe demonstration.",
            encoding="utf-8"
        )

        original_hash = calculate_sha256(original)

        shutil.copy2(original, backup)

        backup_hash = calculate_sha256(backup)

        if original_hash != backup_hash:
            raise RuntimeError("Backup integrity verification failed.")

        shutil.copy2(backup, restored)

        restored_hash = calculate_sha256(restored)

        verified = original_hash == restored_hash

        return {
            "recovery_id": str(uuid4()),
            "simulated": True,
            "filename": original.name,
            "backup_created": True,
            "file_restored": True,
            "original_sha256": original_hash,
            "backup_sha256": backup_hash,
            "restored_sha256": restored_hash,
            "integrity_verified": verified,
            "status": "Verified" if verified else "Failed",
            "message": (
                "Sample file restored and verified successfully."
                if verified
                else "Restored file integrity verification failed."
            ),
            "limitations": (
                "Sample backup restoration only. "
                "Does not decrypt ransomware-encrypted files."
            )
        }
