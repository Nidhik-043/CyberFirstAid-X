"""Shared producer adapter and legacy URL scanner compatibility."""

from copy import deepcopy

from backend.contracts import detection_result_adapter


LEGACY_URL_VERDICTS = {
    "Known Phishing Threat": "malicious",
    "High Risk": "suspicious",
    "Suspicious": "suspicious",
    "Recognized Official Domain": "benign",
    "Low Risk": "benign",
    "Unverified": "inconclusive",
}


def normalize_detection(payload):
    """Validate a shared contract without modifying producer input."""
    result = detection_result_adapter.validate_python(payload)
    return result.model_dump(mode="json")


def adapt_legacy_url_result(
    legacy,
    *,
    result_id,
    idempotency_key,
    run_id,
    subject_ref,
    observed_at,
    analyzed_at,
    mode,
    simulation_id=None,
    incident_id=None,
):
    """Adapt an existing URL result without storing its raw URL.

    IDs and timestamps must be supplied by the trusted producer.
    Retries must reuse the original identifiers and timestamps.
    No confidence or unsupported signals are invented.
    """
    source = deepcopy(legacy)

    classification = source.get("classification")
    if classification not in LEGACY_URL_VERDICTS:
        raise ValueError("unsupported_legacy_verdict")

    score = source.get("risk_score")

    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("invalid_legacy_risk_score")

    severity = (
        "critical" if score >= 85
        else "high" if score >= 60
        else "medium" if score >= 30
        else "low"
    )

    limitations = []

    if source.get("live_verification") is not True:
        limitations.append("LIVE_VERIFICATION_UNAVAILABLE")

    return normalize_detection({
        "schema_version": "1.0",
        "result_id": result_id,
        "idempotency_key": idempotency_key,
        "detector": {
            "name": "legacy-url-scanner",
            "version": source.get("engine_version"),
            "run_id": run_id,
        },
        "category": "phishing",
        "mode": mode,
        "simulation_id": simulation_id,
        "status": "partial" if limitations else "completed",
        "observed_at": observed_at,
        "analyzed_at": analyzed_at,
        "subject": {
            "kind": "url",
            "reference_id": subject_ref,
        },
        "verdict": LEGACY_URL_VERDICTS[classification],
        "confidence": None,
        "detector_risk": {
            "score": score,
            "severity": severity,
            "policy_id": "cfa_severity_v1",
        },
        "indicators": [],
        "evidence": [],
        "limitations": limitations,
        "incident_id": incident_id,
    })