"""Convert trusted Member 1 static scanner results into shared findings."""

from datetime import datetime, timezone
from uuid import uuid4

from backend.contracts import detection_result_adapter


MODULES = {
    "url_intelligence": ("url_phishing", "phishing", "url"),
    "email_intelligence": ("email_phishing", "email", "message"),
    "file_intelligence": ("file_analysis", "malware", "file"),
}


LIMITATIONS = {
    "url_intelligence": [
        "STATIC_HEURISTIC_ONLY",
        "NO_LIVE_WEBSITE_INSPECTION",
        "NO_REDIRECT_RESOLUTION",
        "NO_DOMAIN_REPUTATION_VERIFICATION",
        "LOW_RISK_NOT_SAFETY_GUARANTEE",
    ],
    "email_intelligence": [
        "STATIC_HEURISTIC_ONLY",
        "SENDER_AUTHENTICITY_UNVERIFIED",
        "LINKS_NOT_VISITED",
        "ATTACHMENTS_NOT_MALWARE_SCANNED",
        "LOW_RISK_NOT_SAFETY_GUARANTEE",
    ],
    "file_intelligence": [
        "STATIC_HEURISTIC_ONLY",
        "PRELIMINARY_FILE_SIGNATURES",
        "NO_ANTIVIRUS_SIGNATURE_SCAN",
        "FILE_NOT_EXECUTED",
        "LOW_RISK_NOT_SAFETY_GUARANTEE",
    ],
}


def adapt_member1_result(result, *, observed_at=None):
    """Normalize a server-generated result without storing raw submissions."""

    module = result.get("module")

    if module not in MODULES:
        raise ValueError("unsupported_member1_module")

    threat_type, category, subject_kind = MODULES[module]

    if result.get("threat_type") != threat_type:
        raise ValueError("invalid_member1_threat_type")

    if result.get("analysis_method") != "static_heuristic":
        raise ValueError("unsupported_analysis_method")

    if result.get("network_access") is not False:
        raise ValueError("unexpected_network_access")

    if result.get("simulated") is not False:
        raise ValueError("unexpected_simulation_mode")

    if module == "file_intelligence" and result.get("executed") is not False:
        raise ValueError("unexpected_file_execution")

    if module == "url_intelligence" and result.get("visited") is not False:
        raise ValueError("unexpected_url_visit")

    score = result.get("risk_score")

    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("invalid_member1_score")

    native_severity = (
        "high" if score >= 70
        else "medium" if score >= 30
        else "low"
    )

    if result.get("severity") != native_severity:
        raise ValueError("invalid_member1_severity")

    severity = (
        "critical" if score >= 85
        else "high" if score >= 60
        else "medium" if score >= 30
        else "low"
    )

    indicators = []
    seen = set()

    for indicator in result.get("indicators", []):
        code = indicator["code"]

        if code in seen:
            continue

        seen.add(code)

        indicators.append({
            "code": code,
            "source_layer": "static_heuristic",
            "explanation": "Static scanner reported signal " + code + ".",
            "evidence_ids": [],
        })

    limitations = LIMITATIONS[module].copy()
    detector_name = module
    detector_version = "1.0"

    enhanced = result.get("enhanced_analysis")

    if module == "url_intelligence" and isinstance(enhanced, dict):
        detector_name = "unified_url_scanner"
        detector_version = "1.0"

        if enhanced.get("status") == "completed":
            limitations = [
                "LOCAL_INTELLIGENCE_AVAILABILITY_VARIES",
                "NO_LIVE_WEBSITE_INSPECTION",
                "NO_REDIRECT_RESOLUTION",
                "HEURISTIC_SCORE_NOT_PROBABILITY",
                "LOW_RISK_NOT_SAFETY_GUARANTEE",
            ]

            intelligence = enhanced.get("threat_intelligence") or {}

            if intelligence.get("matched") is True:
                indicators.append({
                    "code": "local_phishing_feed_match",
                    "source_layer": "threat_intelligence",
                    "explanation": "Local phishing feed reported a match.",
                    "evidence_ids": [],
                })
        else:
            limitations.append("FOUR_LAYER_ANALYSIS_UNAVAILABLE")

    identifier = uuid4().hex
    now = datetime.now(timezone.utc)

    payload = {
        "schema_version": "1.0",
        "result_id": "m1-" + identifier,
        "idempotency_key": "m1-" + identifier,
        "detector": {
            "name": detector_name,
            "version": detector_version,
            "run_id": "run-" + identifier,
        },
        "category": category,
        "mode": "actual",
        "simulation_id": None,
        "status": "partial",
        "observed_at": observed_at or now,
        "analyzed_at": now,
        "subject": {
            "kind": subject_kind,
            "reference_id": "subject-" + identifier,
        },
        "verdict": "suspicious" if score >= 30 else "inconclusive",
        "confidence": None,
        "detector_risk": {
            "score": score,
            "severity": severity,
            "policy_id": "cfa_severity_v1",
        },
        "indicators": indicators,
        "evidence": [],
        "limitations": limitations,
        "incident_id": None,
    }

    return detection_result_adapter.validate_python(
        payload
    ).model_dump(mode="json")
