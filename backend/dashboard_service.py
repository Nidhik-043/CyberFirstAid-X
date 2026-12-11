"""Read-only database-driven security dashboard."""

from collections import Counter
from datetime import datetime, timezone

from sqlalchemy import select

from backend.database import engine
from backend.models import Incident
from backend.emergency.models import RecoveryPlan, RecoveryTask
from backend.platform_models import IncidentTimelineEvent

from backend.platform_repository import (
    RepositoryError,
    list_detections,
    detection_payload,
)

from backend.platform_service import authorized_transaction
from backend.risk_engine import assess_platform_risk
from backend.timeline_engine import serialize_event
from backend.contracts import FindingProvenance


CATEGORIES = (
    "phishing",
    "email",
    "malware",
    "ransomware",
)

SEVERITIES = (
    "low",
    "medium",
    "high",
    "critical",
    "unassessed",
)

MAX_DASHBOARD_FINDINGS = 5000
RECENT_LIMIT = 10


def timestamp(value):
    if value is None:
        return None

    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc).isoformat()


class SecurityDashboardService:

    def __init__(self, db_engine=engine):
        self.db_engine = db_engine

    def get_summary(
        self,
        *,
        mode="actual",
        simulation_id=None,
        authorize,
    ):
        with authorized_transaction(
            authorize,
            db_engine=self.db_engine,
            write=False,
        ) as session:

            scope = FindingProvenance(
                schema_version="1.0",
                mode=mode,
                simulation_id=simulation_id,
            )

            rows = list_detections(
                session,
                mode=scope.mode,
                simulation_id=scope.simulation_id,
            )

            if len(rows) > MAX_DASHBOARD_FINDINGS:
                raise RepositoryError("dashboard_scope_too_large")

            categories = Counter()
            severities = Counter()
            verdicts = Counter()
            statuses = Counter()

            recent_findings = []
            review_count = 0
            linked_ids = set()

            for row in rows:
                finding = detection_payload(session, row)
                risk = assess_platform_risk(finding)

                categories[finding.category] += 1
                verdicts[finding.verdict] += 1
                statuses[finding.status] += 1

                severity = (
                    risk.severity
                    if risk.score is not None
                    else "unassessed"
                )

                severities[severity] += 1

                if risk.needs_review:
                    review_count += 1

                if finding.incident_id is not None:
                    linked_ids.add(finding.incident_id)

                if len(recent_findings) < RECENT_LIMIT:
                    recent_findings.append({
                        "result_id": finding.result_id,
                        "category": finding.category,
                        "verdict": finding.verdict,
                        "status": finding.status,
                        "score": risk.score,
                        "severity": severity,
                        "needs_review": risk.needs_review,
                        "incident_id": finding.incident_id,
                        "analyzed_at": timestamp(
                            finding.analyzed_at
                        ),
                    })


            # Include explicitly scoped managed incidents.
            from backend.incident_management_models import ManagedIncident

            managed_ids = set(session.scalars(
                select(ManagedIncident.incident_id).where(
                    ManagedIncident.mode == scope.mode,
                    ManagedIncident.simulation_id == scope.simulation_id,
                )
            ))

            linked_ids.update(managed_ids)

            incident_query = select(Incident).where(
                Incident.id.in_(linked_ids)
            ).order_by(
                Incident.created_at.desc(),
                Incident.id.desc(),
            )

            incidents = list(
                session.scalars(incident_query)
            )

            incident_counts = Counter(
                item.status for item in incidents
            )

            recent_incidents = [
                {
                    "id": item.id,
                    "category": item.incident_category,
                    "status": item.status,
                    "created_at": timestamp(item.created_at),
                }
                for item in incidents[:RECENT_LIMIT]
            ]

            event_query = select(
                IncidentTimelineEvent
            ).where(
                IncidentTimelineEvent.mode == scope.mode,
                IncidentTimelineEvent.simulation_id
                    == scope.simulation_id,
            ).order_by(
                IncidentTimelineEvent.occurred_at.desc(),
                IncidentTimelineEvent.event_id.desc(),
            ).limit(RECENT_LIMIT)

            events = [
                serialize_event(event)
                for event in session.scalars(event_query)
            ]

            # Legacy recovery plans have no provenance field.
            # Do not attribute them to a simulated scenario.
            recovery = None

            if scope.mode == "actual":
                simulated_incident_ids = set(
                    session.scalars(
                        select(
                            IncidentTimelineEvent.incident_id
                        ).where(
                            IncidentTimelineEvent.mode
                                == "simulated"
                        )
                    )
                )

                from backend.platform_models import DetectionRecord

                simulated_incident_ids.update(
                    session.scalars(
                        select(
                            DetectionRecord.incident_id
                        ).where(
                            DetectionRecord.mode == "simulated",
                            DetectionRecord.incident_id.is_not(None),
                        )
                    )
                )

                safe_ids = linked_ids - simulated_incident_ids

                plans = list(session.scalars(
                    select(RecoveryPlan).where(
                        RecoveryPlan.incident_id.in_(safe_ids)
                    )
                ))

                plan_ids = [plan.id for plan in plans]

                tasks = list(session.scalars(
                    select(RecoveryTask).where(
                        RecoveryTask.plan_id.in_(plan_ids)
                    )
                ))

                completed = sum(
                    bool(task.completed)
                    for task in tasks
                )

                recovery = {
                    "plans": len(plans),
                    "total_tasks": len(tasks),
                    "completed_tasks": completed,
                    "pending_tasks": len(tasks) - completed,
                    "completion_percent": (
                        round(completed * 100 / len(tasks), 1)
                        if tasks else None
                    ),
                    "scope": "actual_linked_incidents_only",
                }

            return {
                "schema_version": "1.0",
                "generated_at": datetime.now(
                    timezone.utc
                ).isoformat(),
                "mode": scope.mode,
                "simulation_id": scope.simulation_id,
                "total_findings": len(rows),
                "needs_review": review_count,
                "by_category": {
                    name: categories[name]
                    for name in CATEGORIES
                },
                "by_severity": {
                    name: severities[name]
                    for name in SEVERITIES
                },
                "by_verdict": dict(verdicts),
                "by_status": dict(statuses),
                "incidents": {
                    "total": len(incidents),
                    "active": incident_counts["active"],
                    "resolved": incident_counts["resolved"],
                    "other": (
                        len(incidents)
                        - incident_counts["active"]
                        - incident_counts["resolved"]
                    ),
                },
                "recovery": recovery,
                "recent_findings": recent_findings,
                "recent_incidents": recent_incidents,
                "recent_activity": events,
                "limitations": [
                    "Only stored findings are counted.",
                    "Incident totals include scoped managed incidents and linked findings.",
                    "Unmapped legacy reports are excluded.",
                    "Risk scores are heuristic, not probabilities.",
                    "Legacy recovery data is not simulation-scoped.",
                ],
            }