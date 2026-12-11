"""Explainable platform risk assessment for standardized findings."""

from typing import Literal

from pydantic import Field, model_validator

from backend.contracts import (
    ContractModel,
    FindingProvenance,
    SafeId,
    Score,
    Confidence,
    detection_result_adapter,
)
from backend.risk_policy import (
    POLICY_ID,
    POLICY_VERSION,
    VERDICT_BASE_SCORES,
    VERDICT_MINIMUMS,
    VERDICT_WEIGHT,
    NATIVE_SCORE_WEIGHT,
    LOW_CONFIDENCE_THRESHOLD,
    RECOMMENDATIONS,
    severity_for_score,
)


class RiskFactor(ContractModel):
    code: SafeId
    contribution: int
    explanation: str


class PlatformRiskAssessment(FindingProvenance):
    result_id: SafeId

    category: Literal[
        "phishing", "email", "malware", "ransomware"
    ]

    policy_id: Literal["cfa_platform_risk_v1"]
    policy_version: Literal["1.0"]

    score: Score | None = None

    severity: Literal[
        "low", "medium", "high", "critical", "unassessed"
    ]

    assessment_status: Literal[
        "assessed", "provisional", "insufficient_information"
    ]

    detector_native_score: Score | None = None
    detector_confidence: Confidence | None = None

    needs_review: bool

    factors: list[RiskFactor] = Field(default_factory=list)
    limitations: list[SafeId] = Field(default_factory=list)
    review_reasons: list[SafeId] = Field(default_factory=list)
    indicator_codes: list[SafeId] = Field(default_factory=list)
    evidence_ids: list[SafeId] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_assessment(self):
        if self.severity != severity_for_score(self.score):
            raise ValueError("risk_severity_mismatch")

        if self.score is None:
            if self.assessment_status != "insufficient_information":
                raise ValueError("missing_assessment_score")

            if not self.needs_review:
                raise ValueError("unassessed_result_requires_review")

        elif self.assessment_status == "insufficient_information":
            raise ValueError("unexpected_assessment_score")

        if self.assessment_status == "provisional" and not self.needs_review:
            raise ValueError("provisional_result_requires_review")

        if self.score is not None:
            if sum(item.contribution for item in self.factors) != self.score:
                raise ValueError("risk_factor_total_mismatch")

        return self


def _factor(code, contribution, explanation):
    return RiskFactor(
        code=code,
        contribution=contribution,
        explanation=explanation,
    )


def assess_platform_risk(payload):
    """Calculate a transparent heuristic score.

    Confidence is not converted into risk or treated as a
    probability that an incident will occur.

    Unverified indicators and evidence references are retained
    for explanation but do not independently increase risk.
    """

    result = detection_result_adapter.validate_python(payload)

    native_score = (
        result.detector_risk.score
        if result.detector_risk is not None
        else None
    )

    factors = []
    review_reasons = []
    score = None

    if result.status == "failed":
        review_reasons.append("DETECTION_FAILED")

        factors.append(_factor(
            "NO_RELIABLE_RESULT",
            0,
            "Detection failed; no platform risk score is assigned.",
        ))

    elif result.verdict == "inconclusive":
        review_reasons.append("INCONCLUSIVE_VERDICT")

        factors.append(_factor(
            "INSUFFICIENT_INFORMATION",
            0,
            "The detector could not establish a reliable verdict.",
        ))

    else:
        base = VERDICT_BASE_SCORES[result.verdict]

        if native_score is None:
            score = base

            factors.append(_factor(
                "VERDICT_BASE",
                base,
                "Platform baseline derived from the detector verdict.",
            ))

            review_reasons.append("NATIVE_SCORE_UNAVAILABLE")

        else:
            verdict_component = round(base * VERDICT_WEIGHT)

            native_component = round(
                native_score * NATIVE_SCORE_WEIGHT
            )

            score = verdict_component + native_component

            factors.append(_factor(
                "VERDICT_COMPONENT",
                verdict_component,
                "Verdict contributes 60 percent of the weighted score.",
            ))

            factors.append(_factor(
                "NATIVE_RISK_COMPONENT",
                native_component,
                "Detector-native risk contributes 40 percent.",
            ))

        minimum = VERDICT_MINIMUMS[result.verdict]

        if score < minimum:
            adjustment = minimum - score

            factors.append(_factor(
                "VERDICT_SAFETY_FLOOR",
                adjustment,
                "Minimum severity required by the reported verdict.",
            ))

            score = minimum

        if native_score is not None:
            if (
                result.verdict == "benign"
                and native_score >= 60
            ) or (
                result.verdict == "malicious"
                and native_score < 30
            ):
                review_reasons.append("CONFLICTING_DETECTOR_SIGNALS")

        if result.verdict == "malicious":
            review_reasons.append("MALICIOUS_FINDING_REVIEW")

    if result.status == "partial":
        review_reasons.append("PARTIAL_DETECTION")

    if result.limitations:
        review_reasons.append("DETECTION_LIMITATIONS")

    if result.confidence is None:
        review_reasons.append("CONFIDENCE_UNAVAILABLE")

    elif result.confidence < LOW_CONFIDENCE_THRESHOLD:
        review_reasons.append("LOW_DETECTOR_CONFIDENCE")

    if result.mode == "simulated":
        review_reasons.append("SIMULATED_FINDING")

    severity = severity_for_score(score)

    if severity in {"high", "critical"}:
        review_reasons.append("HIGH_PRIORITY_REVIEW")

    review_reasons = sorted(set(review_reasons))

    if score is None:
        assessment_status = "insufficient_information"
    elif review_reasons:
        assessment_status = "provisional"
    else:
        assessment_status = "assessed"

    recommendations = list(RECOMMENDATIONS[severity])

    if result.mode == "simulated":
        recommendations = [
            "Simulation only. Do not initiate real-world containment.",
            "Review the simulated scenario and expected response.",
        ]

    return PlatformRiskAssessment(
        schema_version="1.0",
        result_id=result.result_id,
        category=result.category,
        mode=result.mode,
        simulation_id=result.simulation_id,
        policy_id=POLICY_ID,
        policy_version=POLICY_VERSION,
        score=score,
        severity=severity,
        assessment_status=assessment_status,
        detector_native_score=native_score,
        detector_confidence=result.confidence,
        needs_review=bool(review_reasons),
        factors=factors,
        limitations=sorted(set(result.limitations)),
        review_reasons=review_reasons,
        indicator_codes=sorted({
            indicator.code for indicator in result.indicators
        }),
        evidence_ids=sorted({
            evidence.evidence_id for evidence in result.evidence
        }),
        recommendations=recommendations,
    )