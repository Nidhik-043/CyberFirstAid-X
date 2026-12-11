"""Controlled incident timeline event vocabulary."""

POLICY_ID = "cfa_incident_timeline_v1"
POLICY_VERSION = "1.0"

MAX_PAGE_SIZE = 200
MAX_BATCH_SIZE = 100

EVENT_TYPES = {
    "INCIDENT_CREATED": (
        "incident", "Incident created"
    ),
    "FINDING_RECORDED": (
        "detection", "Threat finding recorded"
    ),
    "ANALYSIS_COMPLETED": (
        "analysis", "Threat analysis completed"
    ),
    "ANALYSIS_PARTIAL": (
        "analysis", "Threat analysis partially completed"
    ),
    "ANALYSIS_FAILED": (
        "analysis", "Threat analysis failed"
    ),
    "RISK_ASSESSED": (
        "risk", "Platform risk assessed"
    ),
    "RISK_UNASSESSED": (
        "risk", "Insufficient information for risk assessment"
    ),
    "CORRELATION_REVIEWED": (
        "correlation", "Correlation candidate reviewed"
    ),
    "FINDING_LINKED": (
        "correlation", "Finding linked to incident"
    ),
    "EVIDENCE_REFERENCED": (
        "evidence", "Evidence reference recorded"
    ),
    "EVIDENCE_COLLECTED": (
        "evidence", "Evidence collected"
    ),
    "EVIDENCE_VERIFIED": (
        "evidence", "Evidence integrity verified"
    ),
    "EVIDENCE_MODIFIED": (
        "evidence", "Evidence integrity mismatch detected"
    ),
    "RESPONSE_PLAN_CREATED": (
        "response", "Incident response plan created"
    ),
    "RESPONSE_ACTION_COMPLETED": (
        "response", "Response action completed"
    ),
    "RECOVERY_STARTED": (
        "recovery", "Recovery started"
    ),
    "RECOVERY_TASK_COMPLETED": (
        "recovery", "Recovery task completed"
    ),
    "BACKUP_VERIFIED": (
        "recovery", "Backup integrity verified"
    ),
    "BACKUP_MISMATCH": (
        "recovery", "Backup integrity mismatch detected"
    ),
    "RESTORATION_COMPLETED": (
        "recovery", "Verified restoration completed"
    ),
    "RESTORATION_FAILED": (
        "recovery", "Restoration failed"
    ),
    "INCIDENT_RESOLVED": (
        "incident", "Incident marked resolved"
    ),
    "INCIDENT_REOPENED": (
        "incident", "Incident reopened"
    ),
}

EVENT_GROUPS = frozenset(
    value[0] for value in EVENT_TYPES.values()
)


def event_metadata(code):
    group, title = EVENT_TYPES.get(
        code,
        ("other", "Previously recorded event"),
    )

    return {
        "group": group,
        "title": title,
    }