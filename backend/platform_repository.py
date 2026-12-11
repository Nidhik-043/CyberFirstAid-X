"""Repository operations. Call inside a caller-owned transaction."""

import hashlib
import json
from datetime import timezone
from typing import Annotated, Literal

from pydantic import Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from backend.contracts import (
    BackupVerification, FindingProvenance, IncidentId, SafeId, SafeRestorationResult,
    UtcTimestamp, VersionedContract, detection_result_adapter,
)
from backend.models import Incident
from backend import platform_models as records


class RepositoryError(Exception):
    """A stable error code without payload or database details."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


class LegacyLink(VersionedContract):
    legacy_report_id: Annotated[str, Field(pattern=r"^CFA-[A-F0-9]{8}$")]
    incident_id: IncidentId
    linkage_kind: Literal["intake_receipt", "reviewed_backfill"]
    linkage_ref: SafeId


class TimelineEntry(FindingProvenance):
    event_id: SafeId
    incident_id: IncidentId
    code: SafeId
    occurred_at: UtcTimestamp
    detection_id: SafeId | None = None


def _append(session, row):
    try:
        with session.begin_nested():
            session.add(row)
            session.flush()
    except IntegrityError:
        raise RepositoryError("record_conflict") from None


def _require_incident(session, incident_id):
    if incident_id is not None and session.get(Incident, incident_id) is None:
        raise RepositoryError("incident_not_found")


def _scope(mode, simulation_id):
    return FindingProvenance(
        schema_version="1.0", mode=mode, simulation_id=simulation_id
    )


def _filter_scope(query, model, scope):
    return query.where(model.mode == scope.mode, model.simulation_id == scope.simulation_id)


def _explanation(code):
    return "Detector reported signal " + code + "."


def _restricted_payload(payload):
    result = detection_result_adapter.validate_python(payload)
    data = result.model_dump(mode="json")
    data["evidence"].sort(key=lambda reference: reference["evidence_id"])
    for indicator in data["indicators"]:
        # Store a generated explanation from the signal code, never producer free text.
        indicator["explanation"] = _explanation(indicator["code"])
        indicator["evidence_ids"] = sorted(set(indicator["evidence_ids"]))
    return detection_result_adapter.validate_python(data)


def _retry_record(session, result, digest):
    table = records.DetectionRecord
    existing = session.scalar(select(table).where(
        table.detector_name == result.detector.name,
        table.idempotency_key == result.idempotency_key,
    ))
    if existing is not None and existing.submission_digest != digest:
        raise RepositoryError("idempotency_conflict")
    return existing


def create_detection(session, payload, *, principal=None):
    """Validate and atomically write one finding and its dependent records."""
    result = _restricted_payload(payload)
    canonical = json.dumps(result.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    existing = _retry_record(session, result, digest)
    if existing is not None:
        if principal is not None:
            from backend.ownership_service import require_detection_owner
            require_detection_owner(session, existing.result_id, principal)
        return existing, False
    if session.get(records.DetectionRecord, result.result_id) is not None:
        raise RepositoryError("detection_conflict")
    _require_incident(session, result.incident_id)
    if principal is not None and result.incident_id is not None:
        from backend.ownership_service import require_incident_owner
        require_incident_owner(session, result.incident_id, principal)

    # Managed incident assignments require explicit review.
    if result.incident_id is not None:
        from backend.incident_management_models import ManagedIncident

        if session.get(ManagedIncident, result.incident_id) is not None:
            raise RepositoryError("managed_incident_requires_review")

    row = records.DetectionRecord(
        result_id=result.result_id, schema_version=result.schema_version,
        idempotency_key=result.idempotency_key, detector_name=result.detector.name,
        detector_version=result.detector.version, run_id=result.detector.run_id,
        category=result.category, mode=result.mode, simulation_id=result.simulation_id,
        status=result.status, observed_at=result.observed_at, analyzed_at=result.analyzed_at,
        subject_kind=result.subject.kind, subject_ref=result.subject.reference_id,
        verdict=result.verdict, confidence=result.confidence,
        detector_risk=result.detector_risk.model_dump() if result.detector_risk else None,
        limitations=result.limitations, incident_id=result.incident_id, submission_digest=digest,
    )
    try:
        with session.begin_nested():
            session.add(row)
            session.flush()
            if principal is not None:
                from backend.ownership_service import bind_detection
                bind_detection(session, row.result_id, principal)
            for evidence in result.evidence:
                session.add(records.DetectionEvidence(
                    result_id=row.result_id, **evidence.model_dump()
                ))
            indicators = []
            for position, indicator in enumerate(result.indicators):
                saved = records.ThreatIndicator(
                    result_id=row.result_id, position=position, code=indicator.code,
                    source_layer=indicator.source_layer,
                )
                session.add(saved)
                indicators.append((saved, indicator.evidence_ids))
            session.flush()
            for saved, evidence_ids in indicators:
                for evidence_id in evidence_ids:
                    session.add(records.IndicatorEvidence(
                        indicator_id=saved.id, result_id=row.result_id, evidence_id=evidence_id
                    ))
            session.flush()
    except IntegrityError:
        existing = _retry_record(session, result, digest)
        if existing is not None:
            if principal is not None:
                from backend.ownership_service import require_detection_owner
                require_detection_owner(session, existing.result_id, principal)
            return existing, False
        raise RepositoryError("detection_conflict") from None
    return row, True


def get_detection(session, result_id, *, mode, simulation_id=None):
    table = records.DetectionRecord
    return session.scalar(_filter_scope(
        select(table).where(table.result_id == result_id), table, _scope(mode, simulation_id)
    ))


def list_detections(session, *, mode, simulation_id=None):
    table = records.DetectionRecord
    query = select(table).order_by(table.analyzed_at.desc(), table.result_id)
    return list(session.scalars(_filter_scope(query, table, _scope(mode, simulation_id))))


def _utc(value):
    # SQLite's datetime storage drops timezone information.
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def detection_payload(session, row):
    """Reconstruct the validated wire result without leaking ORM internals."""
    evidence = records.DetectionEvidence
    indicator = records.ThreatIndicator
    link = records.IndicatorEvidence
    evidence_rows = session.scalars(select(evidence).where(
        evidence.result_id == row.result_id
    ).order_by(evidence.evidence_id))
    links = {}
    for indicator_id, evidence_id in session.execute(select(
        link.indicator_id, link.evidence_id
    ).where(link.result_id == row.result_id).order_by(link.evidence_id)):
        links.setdefault(indicator_id, []).append(evidence_id)
    indicators = session.scalars(select(indicator).where(
        indicator.result_id == row.result_id
    ).order_by(indicator.position))
    return detection_result_adapter.validate_python({
        "schema_version": row.schema_version, "result_id": row.result_id,
        "idempotency_key": row.idempotency_key, "category": row.category,
        "detector": {"name": row.detector_name, "version": row.detector_version, "run_id": row.run_id},
        "mode": row.mode, "simulation_id": row.simulation_id, "status": row.status,
        "observed_at": _utc(row.observed_at), "analyzed_at": _utc(row.analyzed_at),
        "subject": {"kind": row.subject_kind, "reference_id": row.subject_ref},
        "verdict": row.verdict, "confidence": row.confidence,
        "detector_risk": row.detector_risk, "incident_id": row.incident_id,
        "limitations": row.limitations,
        "evidence": [{"evidence_id": ref.evidence_id, "kind": ref.kind, "sha256": ref.sha256}
                     for ref in evidence_rows],
        "indicators": [{"code": item.code, "source_layer": item.source_layer,
                        "explanation": _explanation(item.code), "evidence_ids": links.get(item.id, [])}
                       for item in indicators],
    })


def get_incident_mapping(session, legacy_report_id):
    return session.get(records.LegacyIncidentMapping, ("filesystem_report", legacy_report_id))


def create_incident_mapping(session, payload, *, verify_linkage):
    """Require an explicit proof check supplied by the trusted integration caller."""
    link = LegacyLink.model_validate(payload)
    existing = get_incident_mapping(session, link.legacy_report_id)
    if existing is None:
        _require_incident(session, link.incident_id)
        if verify_linkage(link) is not True:
            raise RepositoryError("linkage_not_verified")
        row = records.LegacyIncidentMapping(
            legacy_system="filesystem_report", **link.model_dump(exclude={"schema_version"})
        )
        try:
            _append(session, row)
        except RepositoryError:
            existing = get_incident_mapping(session, link.legacy_report_id)
            if existing is None:
                raise
        else:
            return row, True
    if (existing.incident_id, existing.linkage_kind, existing.linkage_ref) != (
        link.incident_id, link.linkage_kind, link.linkage_ref
    ):
        raise RepositoryError("incident_mapping_conflict")
    return existing, False


def record_timeline_event(session, payload):
    entry = TimelineEntry.model_validate(payload)
    _require_incident(session, entry.incident_id)
    if entry.detection_id is not None:
        detection = get_detection(
            session, entry.detection_id, mode=entry.mode, simulation_id=entry.simulation_id
        )
        if detection is None or detection.incident_id != entry.incident_id:
            raise RepositoryError("timeline_detection_mismatch")
    row = records.IncidentTimelineEvent(**entry.model_dump(exclude={"schema_version"}))
    _append(session, row)
    return row


def list_timeline(session, incident_id, *, mode, simulation_id=None):
    table = records.IncidentTimelineEvent
    query = select(table).where(table.incident_id == incident_id).order_by(
        table.occurred_at, table.event_id
    )
    return list(session.scalars(_filter_scope(query, table, _scope(mode, simulation_id))))


def get_backup_verification(session, verification_id, *, mode, simulation_id=None):
    table = records.BackupVerificationRecord
    return session.scalar(_filter_scope(
        select(table).where(table.verification_id == verification_id),
        table, _scope(mode, simulation_id),
    ))


def store_backup_verification(session, payload, *, mode, simulation_id=None):
    verification = BackupVerification.model_validate(payload)
    scope = _scope(mode, simulation_id)
    row = records.BackupVerificationRecord(
        **verification.model_dump(), mode=scope.mode, simulation_id=scope.simulation_id
    )
    _append(session, row)
    return row


def get_restoration(session, restoration_id, *, mode, simulation_id=None):
    table = records.RestorationRecord
    return session.scalar(_filter_scope(
        select(table).where(table.restoration_id == restoration_id),
        table, _scope(mode, simulation_id),
    ))


def store_restoration(session, payload):
    restoration = SafeRestorationResult.model_validate(payload)
    _require_incident(session, restoration.incident_id)
    with session.begin_nested():
        verification = restoration.verification
        if verification is not None:
            stored = get_backup_verification(
                session, verification.verification_id, mode=restoration.mode,
                simulation_id=restoration.simulation_id,
            )
            if stored is None:
                store_backup_verification(
                    session, verification, mode=restoration.mode,
                    simulation_id=restoration.simulation_id,
                )
            else:
                expected = verification.model_dump()
                actual = {key: getattr(stored, key) for key in expected}
                actual["checked_at"] = _utc(actual["checked_at"])
                if actual != expected:
                    raise RepositoryError("verification_conflict")
        row = records.RestorationRecord(
            **restoration.model_dump(exclude={"verification"}),
            verification_id=verification.verification_id if verification else None,
        )
        _append(session, row)
    return row
