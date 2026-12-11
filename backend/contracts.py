"""Shared version 1 contracts for detector and recovery producers."""

import re
from datetime import datetime, timedelta
from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    TypeAdapter,
    model_validator,
)


def parse_utc(value):
    if isinstance(value, str):
        if not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)",
            value,
        ):
            raise ValueError("timestamp must be ISO 8601 UTC")
        return datetime.fromisoformat(value)
    return value


def require_utc(value: datetime) -> datetime:
    if value.utcoffset() != timedelta(0):
        raise ValueError("timestamp must have a UTC offset of zero")
    return value


SafeId = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")]
Version = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")]
Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
UtcTimestamp = Annotated[datetime, BeforeValidator(parse_utc), AfterValidator(require_utc)]
IncidentId = Annotated[int, Field(gt=0)]
Score = Annotated[int, Field(ge=0, le=100)]
Confidence = Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]
Verdict = Literal["benign", "suspicious", "malicious", "inconclusive"]
ProcessingStatus = Literal["completed", "partial", "failed"]
RecoveryStatus = Literal["pending", "in_progress", "completed", "failed"]


class ContractModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", validate_assignment=True)


class VersionedContract(ContractModel):
    schema_version: Literal["1.0"]


class EvidenceReference(ContractModel):
    evidence_id: SafeId
    kind: Literal["vault_item", "scan_artifact", "verification_record"]
    sha256: Sha256 | None = None


class SubjectReference(ContractModel):
    kind: Literal["url", "domain", "message", "file", "asset", "behaviour_event"]
    reference_id: SafeId


class DetectorSource(ContractModel):
    name: SafeId
    version: Version
    run_id: SafeId


class DetectorRisk(ContractModel):
    """Detector-native risk on a 0–100 scale, under a named policy."""

    score: Score
    severity: Literal["low", "medium", "high", "critical"]
    policy_id: Literal["cfa_severity_v1"]

    @model_validator(mode="after")
    def check_severity(self):
        severity = "low"
        for threshold, level in ((30, "medium"), (60, "high"), (85, "critical")):
            if self.score >= threshold:
                severity = level
        if self.severity != severity:
            raise ValueError("severity does not match score under cfa_severity_v1")
        return self


class RiskIndicator(ContractModel):
    code: SafeId
    source_layer: SafeId
    explanation: Annotated[str, Field(min_length=1, max_length=240, pattern=r"^[^\x00-\x1f\x7f]+$")]
    evidence_ids: list[SafeId] = Field(default_factory=list)


class FindingProvenance(VersionedContract):
    mode: Literal["actual", "simulated"]
    simulation_id: SafeId | None = None

    @model_validator(mode="after")
    def check_simulation(self):
        if (self.mode == "simulated") != (self.simulation_id is not None):
            raise ValueError("simulation_id is required only for simulated data")
        return self


class BaseDetectionResult(FindingProvenance):
    result_id: SafeId
    idempotency_key: SafeId
    detector: DetectorSource
    status: ProcessingStatus
    observed_at: UtcTimestamp
    analyzed_at: UtcTimestamp
    verdict: Verdict
    confidence: Confidence | None = None
    detector_risk: DetectorRisk | None = None
    indicators: list[RiskIndicator] = Field(default_factory=list)
    evidence: list[EvidenceReference] = Field(default_factory=list)
    limitations: list[SafeId] = Field(default_factory=list)
    incident_id: IncidentId | None = None

    @model_validator(mode="after")
    def check_result(self):
        if self.analyzed_at < self.observed_at:
            raise ValueError("analyzed_at cannot precede observed_at")
        if self.status != "completed" and not self.limitations:
            raise ValueError("partial or failed results require a limitation code")
        if self.status == "failed" and (
            self.verdict != "inconclusive" or self.confidence is not None
            or self.detector_risk is not None
        ):
            raise ValueError("failed results require an inconclusive verdict and no scores")
        evidence_ids = {reference.evidence_id for reference in self.evidence}
        if len(evidence_ids) != len(self.evidence):
            raise ValueError("evidence IDs must be unique within the result")
        if any(set(indicator.evidence_ids) - evidence_ids for indicator in self.indicators):
            raise ValueError("indicator evidence IDs must refer to result evidence")
        return self


class UrlSubject(SubjectReference):
    kind: Literal["url", "domain"]


class EmailSubject(SubjectReference):
    kind: Literal["message"]


class FileSubject(SubjectReference):
    kind: Literal["file"]


class BehaviourSubject(SubjectReference):
    kind: Literal["asset", "behaviour_event"]


class UrlPhishingResult(BaseDetectionResult):
    category: Literal["phishing"]
    subject: UrlSubject


class EmailPhishingResult(BaseDetectionResult):
    category: Literal["email"]
    subject: EmailSubject


class StaticMalwareResult(BaseDetectionResult):
    category: Literal["malware"]
    subject: FileSubject


class RansomwareBehaviourResult(BaseDetectionResult):
    category: Literal["ransomware"]
    subject: BehaviourSubject


DetectionResult = Annotated[
    UrlPhishingResult | EmailPhishingResult | StaticMalwareResult | RansomwareBehaviourResult,
    Field(discriminator="category"),
]
detection_result_adapter = TypeAdapter(DetectionResult)


class EvidenceIntegrityVerification(VersionedContract):
    verification_id: SafeId
    evidence: EvidenceReference
    checked_at: UtcTimestamp
    expected_sha256: Sha256
    observed_sha256: Sha256
    status: Literal["verified", "modified"]

    @model_validator(mode="after")
    def check_integrity(self):
        matches = self.expected_sha256 == self.observed_sha256
        if matches != (self.status == "verified"):
            raise ValueError("integrity status must agree with digest comparison")
        if self.evidence.sha256 is not None and self.evidence.sha256 != self.expected_sha256:
            raise ValueError("evidence digest must agree with expected_sha256")
        return self


class EvidenceAuditEvent(VersionedContract):
    event_id: SafeId
    evidence_id: SafeId
    event: Literal["upload", "verification"]
    status: Literal["success", "verified", "modified", "failed"]
    occurred_at: UtcTimestamp

    @model_validator(mode="after")
    def check_status(self):
        allowed = {"upload": {"success", "failed"}, "verification": {"verified", "modified", "failed"}}
        if self.status not in allowed[self.event]:
            raise ValueError("audit status must match its event")
        return self


class BackupVerification(VersionedContract):
    verification_id: SafeId
    backup_id: SafeId
    phase: Literal["backup", "restored_copy"]
    restored_copy_id: SafeId | None = None
    checked_at: UtcTimestamp
    expected_sha256: Sha256
    observed_sha256: Sha256 | None = None
    status: Literal["verified", "mismatch", "unavailable"]

    @model_validator(mode="after")
    def check_status(self):
        if (self.phase == "restored_copy") != (self.restored_copy_id is not None):
            raise ValueError("restored_copy_id is required only for restored-copy verification")
        expected_status = "unavailable"
        if self.observed_sha256 is not None:
            expected_status = (
                "verified" if self.observed_sha256 == self.expected_sha256 else "mismatch"
            )
        if self.status != expected_status:
            raise ValueError("backup status must agree with digest availability and comparison")
        return self


class SafeRestorationResult(FindingProvenance):
    restoration_id: SafeId
    backup_id: SafeId
    restored_copy_id: SafeId | None = None
    status: RecoveryStatus
    verification: BackupVerification | None = None
    incident_id: IncidentId | None = None

    @model_validator(mode="after")
    def check_restored_copy(self):
        if self.verification is not None and (
            self.verification.backup_id != self.backup_id
            or self.verification.phase != "restored_copy"
            or self.verification.restored_copy_id != self.restored_copy_id
        ):
            raise ValueError("verification must describe a restored copy of this backup")
        if self.status == "completed" and (
            self.verification is None or self.verification.status != "verified"
        ):
            raise ValueError("completed restoration requires a verified restored copy")
        return self


class RansomwareBehaviourEvent(FindingProvenance):
    event_id: SafeId
    run_id: SafeId
    asset_id: SafeId
    observed_at: UtcTimestamp
    signal_code: SafeId
    evidence: list[EvidenceReference] = Field(default_factory=list)
