"""Versioned and deterministic platform risk policy."""

POLICY_ID = "cfa_platform_risk_v1"
POLICY_VERSION = "1.0"

VERDICT_BASE_SCORES = {
    "benign": 10,
    "suspicious": 50,
    "malicious": 80,
}

VERDICT_MINIMUMS = {
    "benign": 0,
    "suspicious": 30,
    "malicious": 60,
}

CATEGORY_LABELS = {
    "phishing": "URL phishing",
    "email": "Email phishing",
    "malware": "Static malware",
    "ransomware": "Ransomware behaviour",
}

LOW_CONFIDENCE_THRESHOLD = 0.60

# These are heuristic policy parameters, not learned probabilities.
VERDICT_WEIGHT = 0.60
NATIVE_SCORE_WEIGHT = 0.40


def severity_for_score(score):
    if score is None:
        return "unassessed"

    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("invalid_platform_score")

    if score >= 85:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"

    return "low"


RECOMMENDATIONS = {
    "unassessed": [
        "Collect additional information.",
        "Review detection limitations before taking action.",
    ],
    "low": [
        "Continue monitoring.",
        "Maintain normal security precautions.",
    ],
    "medium": [
        "Review the suspicious finding.",
        "Avoid interacting with suspicious content.",
        "Preserve relevant evidence.",
    ],
    "high": [
        "Prioritize incident investigation.",
        "Consider safe containment with authorized personnel.",
        "Preserve relevant evidence.",
    ],
    "critical": [
        "Escalate immediately to authorized security personnel.",
        "Prioritize safe containment and evidence preservation.",
        "Review recovery readiness.",
    ],
}