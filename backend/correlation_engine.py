"""Explainable and non-destructive incident correlation."""

from collections import Counter

from backend.contracts import detection_result_adapter

from backend.correlation_policy import (
    POLICY_ID,
    POLICY_VERSION,
    CORRELATION_WINDOW_SECONDS,
    CORRELATION_REASONS,
    MAX_CORRELATION_FINDINGS,
    SUPPORTED_CATEGORIES,
)

from backend.risk_engine import assess_platform_risk
from backend.risk_policy import severity_for_score


def normalize(payload):
    return detection_result_adapter.validate_python(payload)


def provenance(result):
    return result.mode, result.simulation_id


def evidence_ids(result):
    return {
        item.evidence_id
        for item in result.evidence
    }


def subject_key(result):
    subject = result.subject.model_dump(mode="json")

    kind = subject.get("kind")

    reference = subject.get("reference_id")

    if not kind or not reference:
        return None

    return (
        result.detector.name,
        kind,
        reference,
    )


def fingerprint_key(result):
    subject = result.subject.model_dump(mode="json")

    kind = subject.get("kind")
    fingerprint = subject.get("fingerprint")

    if not kind or not fingerprint:
        return None

    return kind, str(fingerprint)


def correlate_findings(first, second):
    """Evaluate whether two findings may belong to one incident.

    Candidate relationships never modify incident assignments.
    Existing distinct incidents are never automatically merged.
    """

    first = normalize(first)
    second = normalize(second)

    reasons = []
    shared_evidence = []

    elapsed = abs(
        (first.observed_at - second.observed_at).total_seconds()
    )

    def decision(status, needs_review):
        return {
            "schema_version": "1.0",
            "policy_id": POLICY_ID,
            "policy_version": POLICY_VERSION,
            "first_result_id": first.result_id,
            "second_result_id": second.result_id,
            "status": status,
            "needs_review": needs_review,
            "mode": first.mode,
            "simulation_id": first.simulation_id,
            "elapsed_seconds": elapsed,
            "shared_evidence_ids": shared_evidence,
            "reason_codes": reasons,
            "explanations": [
                CORRELATION_REASONS[reason]
                for reason in reasons
            ],
            "automatic_merge_performed": False,
        }

    if provenance(first) != provenance(second):
        reasons.append("DIFFERENT_PROVENANCE")
        return decision("excluded", False)

    if first.result_id == second.result_id:
        reasons.append("DUPLICATE_RESULT")
        return decision("duplicate", False)

    if (
        first.incident_id is not None
        and second.incident_id is not None
    ):
        if first.incident_id == second.incident_id:
            reasons.append("SAME_INCIDENT_ID")
            return decision("already_linked", False)

        reasons.append("CONFLICTING_INCIDENT_IDS")
        return decision("conflict", True)

    if first.status == "failed" or second.status == "failed":
        reasons.append("FAILED_DETECTION")
        return decision("insufficient_information", True)

    if elapsed > CORRELATION_WINDOW_SECONDS:
        reasons.append("OUTSIDE_TIME_WINDOW")
        return decision("unrelated", False)

    reasons.append("WITHIN_TIME_WINDOW")

    first_subject = subject_key(first)
    second_subject = subject_key(second)

    same_subject = (
        first_subject is not None
        and first_subject == second_subject
    )

    if same_subject:
        reasons.append("SAME_SUBJECT_REFERENCE")

    first_fingerprint = fingerprint_key(first)
    second_fingerprint = fingerprint_key(second)

    same_fingerprint = (
        first_fingerprint is not None
        and first_fingerprint == second_fingerprint
    )

    if same_fingerprint:
        reasons.append("SAME_SUBJECT_FINGERPRINT")

    shared_evidence.extend(sorted(
        evidence_ids(first) & evidence_ids(second)
    ))

    if shared_evidence:
        reasons.append("SHARED_EVIDENCE_REFERENCE")

    if same_subject or same_fingerprint or shared_evidence:
        return decision("candidate", True)

    reasons.append("INSUFFICIENT_LINKAGE")

    return decision("unrelated", False)


def aggregate_incident_risk(payloads):
    """Aggregate risk for findings already linked to one incident.

    Maximum finding severity is used rather than adding scores.
    Unlinked findings and mixed incident groups are rejected.
    """

    if not isinstance(payloads, list):
        raise ValueError("invalid_incident_findings")

    if not 1 <= len(payloads) <= MAX_CORRELATION_FINDINGS:
        raise ValueError("invalid_incident_finding_count")

    unique = {}

    for payload in payloads:
        result = normalize(payload)

        previous = unique.get(result.result_id)

        if previous is not None and previous != result:
            raise ValueError("conflicting_duplicate_result")

        unique[result.result_id] = result

    findings = list(unique.values())

    scopes = {
        provenance(result)
        for result in findings
    }

    if len(scopes) != 1:
        raise ValueError("mixed_incident_provenance")

    incident_ids = {
        result.incident_id
        for result in findings
    }

    if None in incident_ids or len(incident_ids) != 1:
        raise ValueError("unconfirmed_incident_membership")

    assessments = [
        assess_platform_risk(result)
        for result in findings
    ]

    assessed = [
        item for item in assessments
        if item.score is not None
    ]

    highest = max(
        assessed,
        key=lambda item: (item.score, item.result_id),
        default=None,
    )

    score = highest.score if highest else None

    category_counts = Counter(
        item.category for item in findings
    )

    mode, simulation_id = next(iter(scopes))

    return {
        "schema_version": "1.0",
        "policy_id": POLICY_ID,
        "policy_version": POLICY_VERSION,
        "incident_id": next(iter(incident_ids)),
        "mode": mode,
        "simulation_id": simulation_id,
        "score": score,
        "severity": severity_for_score(score),
        "aggregation_method": "maximum_finding_score",
        "total_findings": len(findings),
        "duplicate_findings_removed": (
            len(payloads) - len(findings)
        ),
        "assessed_findings": len(assessed),
        "unassessed_findings": (
            len(findings) - len(assessed)
        ),
        "needs_review": (
            not assessed
            or any(item.needs_review for item in assessments)
        ),
        "highest_risk_result_id": (
            highest.result_id if highest else None
        ),
        "categories": {
            category: category_counts[category]
            for category in SUPPORTED_CATEGORIES
        },
        "result_ids": sorted(unique),
        "evidence_ids": sorted({
            evidence.evidence_id
            for finding in findings
            for evidence in finding.evidence
        }),
        "explanation": (
            "Incident risk uses the highest assessed finding "
            "score. Repeated findings do not increase the score."
        ),
    }