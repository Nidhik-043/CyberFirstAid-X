"""Validated timeline events and deterministic event identities."""

import hashlib
import json

from datetime import timezone

from backend.platform_repository import TimelineEntry
from backend.contracts import detection_result_adapter
from backend.timeline_policy import EVENT_TYPES, event_metadata


def utc_timestamp(value):
    """Restore UTC timezone for timestamps returned by SQLite."""

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def serialize_event(row):
    metadata = event_metadata(row.code)

    return {
        "schema_version": "1.0",
        "event_id": row.event_id,
        "incident_id": row.incident_id,
        "code": row.code,
        "group": metadata["group"],
        "title": metadata["title"],
        "occurred_at": utc_timestamp(
            row.occurred_at
        ).isoformat(),
        "mode": row.mode,
        "simulation_id": row.simulation_id,
        "detection_id": row.detection_id,
    }


def event_identity(
    *,
    incident_id,
    mode,
    simulation_id,
    code,
    source_id,
):
    """Stable identity for retry-safe source events."""

    canonical = json.dumps(
        [
            incident_id,
            mode,
            simulation_id,
            code,
            source_id,
        ],
        separators=(",", ":"),
        ensure_ascii=True,
    )

    digest = hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()

    return "timeline-" + digest


def validate_event(payload):
    entry = TimelineEntry.model_validate(payload)

    if entry.code not in EVENT_TYPES:
        raise ValueError("unsupported_timeline_event")

    return entry


def detection_events(payload):
    """Derive only events supported by a stored detection."""

    result = detection_result_adapter.validate_python(
        payload
    )

    if result.incident_id is None:
        raise ValueError("unconfirmed_incident_membership")

    analysis_codes = {
        "completed": "ANALYSIS_COMPLETED",
        "partial": "ANALYSIS_PARTIAL",
        "failed": "ANALYSIS_FAILED",
    }

    def make_event(code, timestamp, source_id):
        return validate_event({
            "schema_version": "1.0",
            "event_id": event_identity(
                incident_id=result.incident_id,
                mode=result.mode,
                simulation_id=result.simulation_id,
                code=code,
                source_id=source_id,
            ),
            "incident_id": result.incident_id,
            "code": code,
            "occurred_at": timestamp,
            "mode": result.mode,
            "simulation_id": result.simulation_id,
            "detection_id": result.result_id,
        })

    events = [
        make_event(
            "FINDING_RECORDED",
            result.observed_at,
            result.result_id,
        ),
        make_event(
            analysis_codes[result.status],
            result.analyzed_at,
            result.result_id,
        ),
    ]

    for evidence in result.evidence:
        events.append(
            make_event(
                "EVIDENCE_REFERENCED",
                result.analyzed_at,
                result.result_id + ":" + evidence.evidence_id,
            )
        )

    return events