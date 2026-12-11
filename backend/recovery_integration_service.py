"""Read existing recovery records without executing recovery operations."""

from datetime import timezone

from sqlalchemy import select

from backend.database import engine
from backend.models import Incident
from backend.platform_models import (
    DetectionRecord,
    DetectionEvidence,
    BackupVerificationRecord,
    RestorationRecord,
    IncidentTimelineEvent,
    utc_now,
)
from backend.incident_management_models import (
    ManagedIncident,
    ReviewedFindingAssignment,
)
from backend.advanced_response_models import (
    AdvancedResponsePlan,
    AdvancedResponseTask,
)
from backend.emergency.models import RecoveryPlan, RecoveryTask
from backend.platform_service import authorized_transaction
from backend.platform_repository import (
    RepositoryError,
    record_timeline_event,
)
from backend.timeline_engine import event_identity
from backend.recovery_integration_contracts import (
    RecoveryIntegrationScope,
    RecoveryTimelineSync,
)


def timestamp(value):
    if value is None:
        return None

    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)

    return value.isoformat()


def progress(tasks):
    total = len(tasks)
    completed = sum(bool(task.completed) for task in tasks)

    return {
        "total": total,
        "completed": completed,
        "remaining": total - completed,
        "percentage": round(completed * 100 / total, 2)
        if total else None,
        "completion_is_self_reported": True,
    }


def scoped(query, model, scope):
    return query.where(
        model.mode == scope.mode,
        model.simulation_id == scope.simulation_id,
    )


class RecoveryIntegrationService:

    def __init__(self, db_engine=engine):
        self.engine = db_engine

    def _incident(self, session, incident_id, scope):
        managed = session.get(ManagedIncident, incident_id)
        incident = session.get(Incident, incident_id)

        if (
            managed is None
            or incident is None
            or managed.mode != scope.mode
            or managed.simulation_id != scope.simulation_id
        ):
            raise RepositoryError("incident_not_found")

        return managed, incident

    def _evidence(self, session, incident_id, scope):
        query = (
            select(DetectionEvidence, DetectionRecord)
            .join(
                DetectionRecord,
                DetectionRecord.result_id == DetectionEvidence.result_id,
            )
            .join(
                ReviewedFindingAssignment,
                ReviewedFindingAssignment.result_id == DetectionRecord.result_id,
            )
            .where(
                ReviewedFindingAssignment.incident_id == incident_id,
                DetectionRecord.incident_id == incident_id,
            )
            .order_by(
                DetectionEvidence.evidence_id,
                DetectionRecord.result_id,
            )
        )

        rows = session.execute(
            scoped(query, DetectionRecord, scope)
        ).all()

        evidence = []

        for reference, detection in rows:
            evidence.append({
                "evidence_id": reference.evidence_id,
                "result_id": detection.result_id,
                "category": detection.category,
                "kind": reference.kind,
                "sha256": reference.sha256,
                "integrity_status": (
                    "hash_recorded_not_verified"
                    if reference.sha256
                    else "hash_unavailable"
                ),
                "ownership_basis": "reviewed_finding_assignment",
                "file_content_verified": False,
            })

        return evidence

    def _restorations(self, session, incident_id, scope):
        query = select(RestorationRecord).where(
            RestorationRecord.incident_id == incident_id
        ).order_by(
            RestorationRecord.created_at,
            RestorationRecord.restoration_id,
        )

        rows = list(session.scalars(
            scoped(query, RestorationRecord, scope)
        ))

        restorations = []
        verifications = {}

        for row in rows:
            verification = None

            if row.verification_id:
                verification = session.scalar(
                    scoped(
                        select(BackupVerificationRecord).where(
                            BackupVerificationRecord.verification_id
                            == row.verification_id
                        ),
                        BackupVerificationRecord,
                        scope,
                    )
                )

            valid_link = bool(
                verification
                and verification.backup_id == row.backup_id
                and verification.restored_copy_id == row.restored_copy_id
            )

            hash_match = bool(
                valid_link
                and verification.observed_sha256
                and verification.expected_sha256
                == verification.observed_sha256
            )

            if valid_link:
                verifications[verification.verification_id] = {
                    "verification_id": verification.verification_id,
                    "backup_id": verification.backup_id,
                    "restored_copy_id": verification.restored_copy_id,
                    "phase": verification.phase,
                    "status": verification.status,
                    "expected_sha256": verification.expected_sha256,
                    "observed_sha256": verification.observed_sha256,
                    "hashes_match": hash_match,
                    "checked_at": timestamp(verification.checked_at),
                    "verification_basis": "stored_producer_record",
                }

            restorations.append({
                "restoration_id": row.restoration_id,
                "backup_id": row.backup_id,
                "restored_copy_id": row.restored_copy_id,
                "status": row.status,
                "verification_id": (
                    verification.verification_id if valid_link else None
                ),
                "verification_link_valid": valid_link,
                "recorded_hashes_match": hash_match,
                "created_at": timestamp(row.created_at),
                "live_file_verified": False,
            })

        return restorations, list(verifications.values())

    def _response(self, session, incident_id, scope):
        plan = session.get(AdvancedResponsePlan, incident_id)

        if (
            plan is None
            or plan.mode != scope.mode
            or plan.simulation_id != scope.simulation_id
        ):
            return {
                "available": False,
                "severity": "unassessed",
                "tasks": [],
                "progress": progress([]),
            }

        tasks = list(session.scalars(
            select(AdvancedResponseTask).where(
                AdvancedResponseTask.incident_id == incident_id,
                AdvancedResponseTask.active.is_(True),
            ).order_by(AdvancedResponseTask.task_id)
        ))

        return {
            "available": True,
            "severity": plan.severity,
            "tasks": [
                {
                    "task_id": task.task_id,
                    "title": task.title,
                    "priority": task.priority,
                    "completed": task.completed,
                }
                for task in tasks
            ],
            "progress": progress(tasks),
        }

    def _legacy_recovery(self, session, incident_id, scope):
        if scope.mode != "actual":
            return {
                "available": False,
                "reason": "legacy_recovery_not_simulation_scoped",
                "tasks": [],
                "progress": progress([]),
            }

        plan = session.scalar(
            select(RecoveryPlan).where(
                RecoveryPlan.incident_id == incident_id
            )
        )

        if plan is None:
            return {
                "available": False,
                "reason": "no_legacy_recovery_plan",
                "tasks": [],
                "progress": progress([]),
            }

        tasks = list(session.scalars(
            select(RecoveryTask).where(
                RecoveryTask.plan_id == plan.id
            ).order_by(RecoveryTask.task_order)
        ))

        return {
            "available": True,
            "reason": None,
            "tasks": [
                {
                    "task_id": task.task_id,
                    "title": task.title,
                    "priority": task.priority,
                    "completed": task.completed,
                }
                for task in tasks
            ],
            "progress": progress(tasks),
        }

    def get_summary(self, incident_id, payload, *, authorize):
        scope = RecoveryIntegrationScope.model_validate(payload)

        with authorized_transaction(
            authorize, db_engine=self.engine, write=False
        ) as session:
            managed, incident = self._incident(
                session, incident_id, scope
            )

            evidence = self._evidence(
                session, incident_id, scope
            )

            restorations, verifications = self._restorations(
                session, incident_id, scope
            )

            response = self._response(
                session, incident_id, scope
            )

            recovery = self._legacy_recovery(
                session, incident_id, scope
            )

            return {
                "schema_version": "1.0",
                "incident_id": incident_id,
                "public_id": managed.public_id,
                "title": incident.description,
                "incident_status": incident.status,
                "mode": scope.mode,
                "simulation_id": scope.simulation_id,
                "response": response,
                "legacy_recovery": recovery,
                "evidence": evidence,
                "backup_verifications": verifications,
                "restorations": restorations,
                "counts": {
                    "evidence_references": len(evidence),
                    "recorded_evidence_hashes": sum(
                        bool(item["sha256"]) for item in evidence
                    ),
                    "live_evidence_verifications": 0,
                    "backup_verifications": len(verifications),
                    "restorations": len(restorations),
                    "completed_restorations": sum(
                        item["status"] == "completed"
                        for item in restorations
                    ),
                },
                "limitations": [
                    "Response and recovery progress are separate workflows.",
                    "Checklist completion is self-reported.",
                    "Evidence hashes are references, not live integrity checks.",
                    "Backup verification is based on stored producer records.",
                    "Unassociated backup records are excluded.",
                    "No files are restored or modified by this service.",
                ],
            }

    def sync_timeline(self, incident_id, payload, *, authorize):
        scope = RecoveryTimelineSync.model_validate(payload)

        with authorized_transaction(
            authorize, db_engine=self.engine
        ) as session:
            self._incident(session, incident_id, scope)

            restorations, verifications = self._restorations(
                session, incident_id, scope
            )

            recovery = self._legacy_recovery(
                session, incident_id, scope
            )

            candidates = []

            if recovery["available"]:
                candidates.append((
                    "RECOVERY_STARTED",
                    "legacy-recovery-plan",
                    utc_now(),
                ))

            for item in verifications:
                if item["hashes_match"] and item["status"] == "verified":
                    code = "BACKUP_VERIFIED"
                elif item["status"] == "mismatch":
                    code = "BACKUP_MISMATCH"
                else:
                    continue

                candidates.append((
                    code,
                    item["verification_id"],
                    item["checked_at"],
                ))

            for item in restorations:
                if item["status"] == "completed":
                    if not (
                        item["verification_link_valid"]
                        and item["recorded_hashes_match"]
                    ):
                        continue

                    code = "RESTORATION_COMPLETED"

                elif item["status"] == "failed":
                    code = "RESTORATION_FAILED"

                else:
                    continue

                candidates.append((
                    code,
                    item["restoration_id"],
                    item["created_at"],
                ))

            created = 0
            duplicates = 0

            for code, source_id, occurred_at in candidates:
                event_id = event_identity(
                    incident_id=incident_id,
                    mode=scope.mode,
                    simulation_id=scope.simulation_id,
                    code=code,
                    source_id=source_id,
                )

                existing = session.get(
                    IncidentTimelineEvent, event_id
                )

                if existing is not None:
                    if (
                        existing.incident_id != incident_id
                        or existing.mode != scope.mode
                        or existing.simulation_id != scope.simulation_id
                        or existing.code != code
                    ):
                        raise RepositoryError("timeline_event_conflict")

                    duplicates += 1
                    continue

                record_timeline_event(session, {
                    "schema_version": "1.0",
                    "event_id": event_id,
                    "incident_id": incident_id,
                    "code": code,
                    "occurred_at": occurred_at,
                    "mode": scope.mode,
                    "simulation_id": scope.simulation_id,
                    "detection_id": None,
                })

                created += 1

            return {
                "schema_version": "1.0",
                "incident_id": incident_id,
                "created": created,
                "duplicates": duplicates,
                "status": "synchronized",
            }