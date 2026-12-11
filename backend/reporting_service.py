"""Read-only consolidated reporting for managed incidents."""

from datetime import datetime, timezone

from sqlalchemy import select

from backend.database import engine
from backend.models import Incident
from backend.incident_management_models import (
    ManagedIncident,
    ReviewedFindingAssignment,
)
from backend.platform_models import DetectionRecord
from backend.platform_repository import (
    RepositoryError,
    detection_payload,
    list_timeline,
)
from backend.platform_service import authorized_transaction
from backend.risk_engine import assess_platform_risk
from backend.recovery_integration_service import (
    RecoveryIntegrationService,
    timestamp,
)
from backend.reporting_contracts import ReportScope, HistoryQuery


SEVERITIES = (
    "unassessed",
    "low",
    "medium",
    "high",
    "critical",
)


class SecurityReportingService:

    def __init__(self, db_engine=engine):
        self.engine = db_engine
        self.recovery = RecoveryIntegrationService(db_engine)

    def _incident(self, session, incident_id, scope):
        managed = session.get(ManagedIncident, incident_id)
        incident = session.get(Incident, incident_id)

        if (
            managed is None
            or incident is None
            or managed.mode != scope.mode
            or managed.simulation_id != scope.simulation_id
        ):
            raise RepositoryError("incident_not_found")

        return managed, incident

    def _findings(self, session, incident_id, scope):
        query = (
            select(DetectionRecord)
            .join(
                ReviewedFindingAssignment,
                ReviewedFindingAssignment.result_id
                == DetectionRecord.result_id,
            )
            .where(
                ReviewedFindingAssignment.incident_id == incident_id,
                DetectionRecord.incident_id == incident_id,
                DetectionRecord.mode == scope.mode,
                DetectionRecord.simulation_id == scope.simulation_id,
            )
            .order_by(
                DetectionRecord.analyzed_at,
                DetectionRecord.result_id,
            )
        )

        rows = list(session.scalars(query))

        findings = []

        for row in rows:
            payload = detection_payload(session, row)
            risk = assess_platform_risk(payload)

            findings.append({
                "result_id": row.result_id,
                "category": row.category,
                "detector": row.detector_name,
                "detector_version": row.detector_version,
                "status": row.status,
                "verdict": row.verdict,
                "observed_at": timestamp(row.observed_at),
                "analyzed_at": timestamp(row.analyzed_at),
                "platform_risk": risk.model_dump(mode="json"),
            })

        return findings

    def _risk(self, findings):
        assessed = [
            item["platform_risk"]
            for item in findings
            if item["platform_risk"]["score"] is not None
        ]

        highest = max(
            assessed,
            key=lambda item: item["score"],
            default=None,
        )

        return {
            "score": highest["score"] if highest else None,
            "severity": highest["severity"] if highest else "unassessed",
            "finding_count": len(findings),
            "assessed_count": len(assessed),
            "aggregation": "maximum_assessed_finding_score",
            "needs_review": (
                not assessed
                or any(
                    item["platform_risk"]["needs_review"]
                    for item in findings
                )
            ),
            "is_probability": False,
        }

    def _metadata(self, managed, incident, risk):
        return {
            "id": incident.id,
            "public_id": managed.public_id,
            "title": incident.description,
            "category": incident.incident_category,
            "status": incident.status,
            "mode": managed.mode,
            "simulation_id": managed.simulation_id,
            "created_at": timestamp(managed.created_at),
            "updated_at": timestamp(managed.updated_at),
            "risk": risk,
        }

    def generate_report(self, incident_id, payload, *, authorize):
        scope = ReportScope.model_validate(payload)

        with authorized_transaction(
            authorize,
            db_engine=self.engine,
            write=False,
        ) as session:

            managed, incident = self._incident(
                session, incident_id, scope
            )

            findings = self._findings(
                session, incident_id, scope
            )

            risk = self._risk(findings)

            evidence = self.recovery._evidence(
                session, incident_id, scope
            )

            restorations, verifications = self.recovery._restorations(
                session, incident_id, scope
            )

            response = self.recovery._response(
                session, incident_id, scope
            )

            legacy_recovery = self.recovery._legacy_recovery(
                session, incident_id, scope
            )

            timeline = [
                {
                    "event_id": event.event_id,
                    "code": event.code,
                    "occurred_at": timestamp(event.occurred_at),
                    "detection_id": event.detection_id,
                }
                for event in list_timeline(
                    session,
                    incident_id,
                    mode=scope.mode,
                    simulation_id=scope.simulation_id,
                )
            ]

            limitations = [
                "Risk scores are rule-based assessments, not probabilities.",
                "Only reviewed findings assigned to this incident are included.",
                "Recorded evidence hashes are not live file verification.",
                "Backup and restoration outcomes are stored producer records.",
                "Checklist completion is self-reported.",
                "Response and recovery progress are separate workflows.",
                "The report does not certify that an incident is fully contained.",
                "The report reflects stored information at generation time.",
            ]

            if not findings:
                limitations.append(
                    "No reviewed threat findings are associated with this incident."
                )

            if scope.mode == "simulated":
                limitations.append(
                    "SIMULATION ONLY: Not a real-world incident report."
                )

            return {
                "schema_version": "1.0",
                "report_type": "incident_investigation",
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "mode": scope.mode,
                "simulation_id": scope.simulation_id,
                "incident": self._metadata(managed, incident, risk),
                "findings": findings,
                "risk": risk,
                "evidence": evidence,
                "response": response,
                "legacy_recovery": legacy_recovery,
                "backup_verifications": verifications,
                "restorations": restorations,
                "timeline": timeline,
                "counts": {
                    "findings": len(findings),
                    "evidence_references": len(evidence),
                    "backup_verifications": len(verifications),
                    "restorations": len(restorations),
                    "timeline_events": len(timeline),
                },
                "limitations": limitations,
            }

    def history(self, payload, *, authorize):
        scope = HistoryQuery.model_validate(payload)

        with authorized_transaction(
            authorize,
            db_engine=self.engine,
            write=False,
        ) as session:

            query = (
                select(ManagedIncident, Incident)
                .join(
                    Incident,
                    Incident.id == ManagedIncident.incident_id,
                )
                .where(
                    ManagedIncident.mode == scope.mode,
                    ManagedIncident.simulation_id == scope.simulation_id,
                )
            )

            if scope.category is not None:
                query = query.where(
                    Incident.incident_category == scope.category
                )

            if scope.status is not None:
                query = query.where(
                    Incident.status == scope.status
                )

            if scope.sort == "oldest":
                query = query.order_by(
                    ManagedIncident.created_at.asc(),
                    ManagedIncident.incident_id.asc(),
                )
            else:
                query = query.order_by(
                    ManagedIncident.created_at.desc(),
                    ManagedIncident.incident_id.desc(),
                )

            rows = session.execute(query).all()

            search = scope.search.strip().casefold()
            results = []

            for managed, incident in rows:
                searchable = " ".join((
                    str(incident.id),
                    managed.public_id,
                    incident.description or "",
                    incident.incident_category or "",
                )).casefold()

                if search and search not in searchable:
                    continue

                findings = self._findings(
                    session,
                    incident.id,
                    scope,
                )

                risk = self._risk(findings)

                if (
                    scope.severity is not None
                    and risk["severity"] != scope.severity
                ):
                    continue

                results.append(
                    self._metadata(managed, incident, risk)
                )

            counts = {
                severity: sum(
                    item["risk"]["severity"] == severity
                    for item in results
                )
                for severity in SEVERITIES
            }

            return {
                "schema_version": "1.0",
                "mode": scope.mode,
                "simulation_id": scope.simulation_id,
                "total": len(results),
                "offset": scope.offset,
                "limit": scope.limit,
                "severity_counts": counts,
                "incidents": results[
                    scope.offset:scope.offset + scope.limit
                ],
            }