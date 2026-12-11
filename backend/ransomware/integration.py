"""Owner-scoped ransomware intelligence integration."""

from datetime import datetime, timezone
from uuid import uuid4
import re

from fastapi import HTTPException

from backend.contracts import detection_result_adapter
from backend.request_authorization import current_principal
from backend.threat_intelligence import UnifiedThreatIntelligence
from backend.risk_engine import assess_platform_risk


def persist_finding(result, *, simulated=False):
    principal = current_principal.get()

    if principal is None:
        raise HTTPException(401, "authentication_required")

    score = result["risk_score"]

    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("Invalid detector score")

    if simulated and result.get("simulated") is not True:
        raise ValueError("Invalid simulation provenance")

    severity = (
        "critical" if score >= 85 else
        "high" if score >= 60 else
        "medium" if score >= 30 else
        "low"
    )

    identity = uuid4().hex
    timestamp = datetime.now(timezone.utc)
    indicators = []
    seen = set()

    for item in result.get("indicators", []):
        label = item.get("indicator", "") if isinstance(item, dict) else str(item)
        code = re.sub(r"[^a-z0-9]+", "_", label.lower()).strip("_")[:100]

        if not code or code in seen:
            continue

        seen.add(code)

        indicators.append({
            "code": code,
            "source_layer": "heuristic",
            "explanation": "Detector reported signal " + code + ".",
            "evidence_ids": [],
        })

    payload = {
        "schema_version": "1.0",
        "mode": "simulated" if simulated else "actual",
        "simulation_id": result["simulation_id"] if simulated else None,
        "category": "ransomware" if simulated else "malware",
        "result_id": identity,
        "idempotency_key": identity,
        "detector": {
            "name": "ransomware_behaviour" if simulated else "ransomware_file_analysis",
            "version": "1.0",
            "run_id": identity,
        },
        "status": "partial",
        "observed_at": timestamp,
        "analyzed_at": timestamp,
        "subject": {
            "kind": "behaviour_event" if simulated else "file",
            "reference_id": identity,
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
        "limitations": [
            "synthetic_demonstration" if simulated else "static_analysis_only",
            "infection_not_confirmed",
        ],
        "incident_id": None,
    }

    validated = detection_result_adapter.validate_python(payload)
    assessment = assess_platform_risk(validated)

    stored = UnifiedThreatIntelligence().ingest(
        validated,
        authorize=lambda: current_principal.get() == principal,
        principal=principal,
    )

    return {
        "persisted": True,
        "result_id": stored["result"]["result_id"],
        "category": payload["category"],
        "mode": payload["mode"],
        "simulation_id": payload["simulation_id"],
        "platform_risk": assessment.model_dump(mode="json"),
    }
