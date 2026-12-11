"""Generate evidence reports for synthetic demonstrations."""

import json
from datetime import datetime, timezone
from uuid import uuid4


def build_evidence_report(report_type, result):

    if report_type not in (
        "ransomware_detection",
        "backup_recovery"
    ):
        raise ValueError("Unsupported report type.")

    if result.get("simulated") is not True:
        raise ValueError("Only simulated results are supported.")

    required_fields = {
        "ransomware_detection": (
            "simulation_id",
            "risk_score",
            "risk_level",
            "indicators"
        ),
        "backup_recovery": (
            "recovery_id",
            "integrity_verified",
            "status"
        )
    }

    for field in required_fields[report_type]:
        if field not in result:
            raise ValueError(f"Missing required field: {field}")

    report_id = str(uuid4())

    report = {
        "report_id": report_id,
        "report_type": report_type,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": "CyberFirstAid X",
        "simulated": True,
        "result": result,
        "disclaimer": (
            "Synthetic demonstration report. "
            "Not evidence of a confirmed real-world attack."
        )
    }

    return {
        "report_id": report_id,
        "filename": f"{report_type}_{report_id}.txt",
        "content_type": "text/plain",
        "content": json.dumps(report, indent=2)
    }
