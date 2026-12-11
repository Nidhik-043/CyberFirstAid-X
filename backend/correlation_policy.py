"""Versioned conservative incident correlation policy."""

POLICY_ID = "cfa_incident_correlation_v1"
POLICY_VERSION = "1.0"

CORRELATION_WINDOW_SECONDS = 3600

MAX_CORRELATION_FINDINGS = 500

MAX_RETURNED_CANDIDATES = 100

SUPPORTED_CATEGORIES = (
    "phishing",
    "email",
    "malware",
    "ransomware",
)

CORRELATION_REASONS = {
    "SAME_INCIDENT_ID":
        "Both findings already reference the same canonical incident.",

    "CONFLICTING_INCIDENT_IDS":
        "Findings reference different existing incidents.",

    "SAME_SUBJECT_REFERENCE":
        "Findings share the same typed opaque subject reference.",

    "SAME_SUBJECT_FINGERPRINT":
        "Findings share a typed subject fingerprint.",

    "SHARED_EVIDENCE_REFERENCE":
        "Findings reference at least one common evidence record.",

    "WITHIN_TIME_WINDOW":
        "Findings occurred within the configured correlation window.",

    "OUTSIDE_TIME_WINDOW":
        "Findings occurred outside the configured correlation window.",

    "DIFFERENT_PROVENANCE":
        "Actual and simulated findings cannot be correlated across scopes.",

    "INSUFFICIENT_LINKAGE":
        "No sufficiently specific linkage was identified.",

    "FAILED_DETECTION":
        "A failed detection cannot establish a new incident relationship.",

    "DUPLICATE_RESULT":
        "Both inputs refer to the same detection result.",
}