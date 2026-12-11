"""Persist server-generated sample restoration outcomes."""

from datetime import datetime, timezone
from uuid import uuid4

from fastapi import HTTPException

from backend.contracts import BackupVerification, SafeRestorationResult
from backend.models import Incident
from backend.incident_management_models import ManagedIncident
from backend.ownership_service import bind_incident
from backend.request_authorization import current_principal
from backend.platform_service import authorized_transaction
from backend.platform_repository import (
    RepositoryError,
    store_restoration,
    record_timeline_event,
)
from backend.timeline_engine import event_identity


def persist_restoration(result):
    principal = current_principal.get()

    if principal is None:
        raise HTTPException(401, "authentication_required")

    if result.get("simulated") is not True:
        raise ValueError("Sample restoration provenance required")

    if result.get("backup_created") is not True:
        raise ValueError("Backup creation not confirmed")

    if result.get("file_restored") is not True:
        raise ValueError("Restored copy unavailable")

    original = result["original_sha256"]
    backup = result["backup_sha256"]
    restored = result["restored_sha256"]

    if original != backup:
        raise ValueError("Backup integrity mismatch")

    verified = original == restored

    if result.get("integrity_verified") is not verified:
        raise ValueError("Inconsistent integrity result")

    simulation_id = result["recovery_id"]
    backup_id = "backup-" + uuid4().hex
    copy_id = "copy-" + uuid4().hex
    restoration_id = "restore-" + uuid4().hex
    verification_id = "verify-" + uuid4().hex
    checked_at = datetime.now(timezone.utc)

    verification = BackupVerification(
        schema_version="1.0",
        verification_id=verification_id,
        backup_id=backup_id,
        phase="restored_copy",
        restored_copy_id=copy_id,
        checked_at=checked_at,
        expected_sha256=original,
        observed_sha256=restored,
        status="verified" if verified else "mismatch",
    )

    try:
        with authorized_transaction(
            lambda: current_principal.get() == principal
        ) as session:

            incident = Incident(
                description="SIMULATION - Sample backup restoration",
                incident_category="ransomware",
                risk_level="unassessed",
                status="active",
                needs_review=True,
                matched_keywords=[],
                immediate_actions=[],
                follow_up_actions=[],
            )

            session.add(incident)
            session.flush()

            incident_id = incident.id

            bind_incident(session, incident_id, principal)

            metadata = ManagedIncident(
                incident_id=incident_id,
                public_id="CFA-X-" + uuid4().hex.upper(),
                mode="simulated",
                simulation_id=simulation_id,
            )

            session.add(metadata)
            session.flush()

            restoration = SafeRestorationResult(
                schema_version="1.0",
                mode="simulated",
                simulation_id=simulation_id,
                restoration_id=restoration_id,
                backup_id=backup_id,
                restored_copy_id=copy_id,
                status="completed" if verified else "failed",
                verification=verification,
                incident_id=incident_id,
            )

            store_restoration(session, restoration)

            events = [
                ("INCIDENT_CREATED", metadata.public_id),
                (
                    "BACKUP_VERIFIED" if verified else "BACKUP_MISMATCH",
                    verification_id,
                ),
                (
                    "RESTORATION_COMPLETED" if verified else "RESTORATION_FAILED",
                    restoration_id,
                ),
            ]

            for code, source_id in events:
                record_timeline_event(session, {
                    "schema_version": "1.0",
                    "event_id": event_identity(
                        incident_id=incident_id,
                        mode="simulated",
                        simulation_id=simulation_id,
                        code=code,
                        source_id=source_id,
                    ),
                    "incident_id": incident_id,
                    "code": code,
                    "occurred_at": checked_at,
                    "mode": "simulated",
                    "simulation_id": simulation_id,
                    "detection_id": None,
                })

            response = {
                "persisted": True,
                "mode": "simulated",
                "simulation_id": simulation_id,
                "incident_id": incident_id,
                "public_id": metadata.public_id,
                "restoration_id": restoration_id,
                "verification_id": verification_id,
                "status": restoration.status,
                "integrity_verified": verified,
                "limitations": [
                    "Sample restoration only.",
                    "No personal files recovered.",
                    "Stored verification is not a live file check.",
                ],
            }

        return response

    except RepositoryError as error:
        raise HTTPException(
            503 if error.code == "database_error" else 409,
            error.code,
        ) from None
