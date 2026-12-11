"""Member 3 recovery integration boundaries."""

from backend.contracts import FindingProvenance, SafeId


class RecoveryIntegrationScope(FindingProvenance):
    pass


class RecoveryTimelineSync(FindingProvenance):
    pass


class ReviewedEvidenceVerification(FindingProvenance):
    result_id: SafeId
    evidence_id: SafeId
    verification_reference: SafeId