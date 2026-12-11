from datetime import datetime, timezone
from uuid import uuid4
from hashlib import sha256


def generate_live_evidence(alert):

    report_id = str(uuid4())
    generated_at = datetime.now(timezone.utc).isoformat()

    reasons = "\n".join(
        "- " + reason for reason in alert["reasons"]
    )

    content = (
        "CYBERFIRSTAID-X\n"
        "LIVE BEHAVIOURAL DETECTION REPORT\n"
        "================================\n\n"
        f"Report ID: {report_id}\n"
        f"Generated at: {generated_at}\n"
        f"Alert ID: {alert['alert_id']}\n"
        f"Detected at: {alert['timestamp']}\n"
        f"Risk score: {alert['risk_score']}/100\n"
        f"Risk level: {alert['risk_level']}\n"
        f"Monitoring scope: {alert['scope']}\n"
        f"Mode: {alert['mode']}\n\n"
        "DETECTION REASONS\n"
        f"{reasons}\n\n"
        "LIMITATIONS\n"
        "This report records observed file activity in the selected monitoring scope.\n"
        "It does not confirm a ransomware infection.\n"
        "Behaviour monitoring records file event metadata, not file contents.\n"
    )

    return {
        "report_id": report_id,
        "filename": f"live_detection_{report_id}.txt",
        "content_type": "text/plain",
        "content": content,
        "sha256": sha256(content.encode("utf-8")).hexdigest()
    }
