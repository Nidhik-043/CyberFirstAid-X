"""Additive central tables. Existing incident and recovery models are separate."""

from datetime import datetime, timezone

from sqlalchemy import (
    JSON, CheckConstraint, Column, DateTime, Float, ForeignKey, ForeignKeyConstraint, Integer, String,
    UniqueConstraint,
)

from backend.database import Base


def utc_now():
    return datetime.now(timezone.utc)


def incident_reference(*, nullable=True, delete="SET NULL"):
    return Column(
        Integer, ForeignKey("incidents.id", ondelete=delete), nullable=nullable, index=True
    )


def provenance_constraint():
    return CheckConstraint(
        "(mode = 'actual' AND simulation_id IS NULL) OR "
        "(mode = 'simulated' AND simulation_id IS NOT NULL)"
    )


class DetectionRecord(Base):
    __tablename__ = "detection_results"
    __table_args__ = (
        UniqueConstraint("detector_name", "idempotency_key", name="uq_detection_retry"),
        provenance_constraint(),
    )

    result_id = Column(String(128), primary_key=True)
    schema_version = Column(String(8), nullable=False)
    idempotency_key = Column(String(128), nullable=False)
    detector_name = Column(String(128), nullable=False)
    detector_version = Column(String(32), nullable=False)
    run_id = Column(String(128), nullable=False, index=True)
    category = Column(String(16), nullable=False, index=True)
    mode = Column(String(10), nullable=False, index=True)
    simulation_id = Column(String(128), index=True)
    status = Column(String(12), nullable=False)
    observed_at = Column(DateTime(timezone=True), nullable=False)
    analyzed_at = Column(DateTime(timezone=True), nullable=False, index=True)
    received_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    subject_kind = Column(String(24), nullable=False)
    subject_ref = Column(String(128), nullable=False)
    verdict = Column(String(16), nullable=False)
    confidence = Column(Float)
    detector_risk = Column(JSON)
    limitations = Column(JSON, nullable=False)
    incident_id = incident_reference()
    submission_digest = Column(String(64), nullable=False)


class DetectionEvidence(Base):
    __tablename__ = "detection_evidence_refs"

    result_id = Column(
        String(128), ForeignKey("detection_results.result_id", ondelete="CASCADE"),
        primary_key=True,
    )
    evidence_id = Column(String(128), primary_key=True)
    kind = Column(String(24), nullable=False)
    sha256 = Column(String(64))


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"
    __table_args__ = (
        UniqueConstraint("result_id", "position", name="uq_indicator_order"),
        UniqueConstraint("id", "result_id", name="uq_indicator_result"),
    )

    id = Column(Integer, primary_key=True)
    result_id = Column(
        String(128), ForeignKey("detection_results.result_id", ondelete="CASCADE"),
        nullable=False,
    )
    position = Column(Integer, nullable=False)
    code = Column(String(128), nullable=False, index=True)
    source_layer = Column(String(128), nullable=False)


class IndicatorEvidence(Base):
    __tablename__ = "indicator_evidence_links"

    indicator_id = Column(Integer, primary_key=True)
    result_id = Column(String(128), primary_key=True)
    evidence_id = Column(String(128), primary_key=True)

    __table_args__ = (
        ForeignKeyConstraint(
            ["indicator_id", "result_id"],
            ["threat_indicators.id", "threat_indicators.result_id"],
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["result_id", "evidence_id"],
            ["detection_evidence_refs.result_id", "detection_evidence_refs.evidence_id"],
            ondelete="CASCADE",
        ),
    )


class LegacyIncidentMapping(Base):
    __tablename__ = "legacy_incident_mappings"

    legacy_system = Column(String(32), primary_key=True)
    legacy_report_id = Column(String(12), primary_key=True)
    incident_id = incident_reference(delete="SET NULL")
    linkage_kind = Column(String(24), nullable=False)
    linkage_ref = Column(String(128), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)


class IncidentTimelineEvent(Base):
    __tablename__ = "incident_timeline_events"
    __table_args__ = (provenance_constraint(),)

    event_id = Column(String(128), primary_key=True)
    incident_id = incident_reference(nullable=False, delete="CASCADE")
    code = Column(String(128), nullable=False)
    occurred_at = Column(DateTime(timezone=True), nullable=False, index=True)
    mode = Column(String(10), nullable=False, index=True)
    simulation_id = Column(String(128))
    detection_id = Column(
        String(128), ForeignKey("detection_results.result_id", ondelete="SET NULL"),
        index=True,
    )


class BackupVerificationRecord(Base):
    __tablename__ = "backup_verifications"
    __table_args__ = (provenance_constraint(),)

    verification_id = Column(String(128), primary_key=True)
    schema_version = Column(String(8), nullable=False)
    backup_id = Column(String(128), nullable=False, index=True)
    phase = Column(String(20), nullable=False)
    restored_copy_id = Column(String(128))
    checked_at = Column(DateTime(timezone=True), nullable=False)
    expected_sha256 = Column(String(64), nullable=False)
    observed_sha256 = Column(String(64))
    status = Column(String(12), nullable=False)
    mode = Column(String(10), nullable=False, index=True)
    simulation_id = Column(String(128))


class RestorationRecord(Base):
    __tablename__ = "restorations"
    __table_args__ = (provenance_constraint(),)

    restoration_id = Column(String(128), primary_key=True)
    schema_version = Column(String(8), nullable=False)
    backup_id = Column(String(128), nullable=False, index=True)
    restored_copy_id = Column(String(128))
    status = Column(String(12), nullable=False)
    mode = Column(String(10), nullable=False, index=True)
    simulation_id = Column(String(128))
    incident_id = incident_reference()
    verification_id = Column(String(128), ForeignKey("backup_verifications.verification_id"),
                             unique=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
