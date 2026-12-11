"""Transactional incident lifecycle and reviewed finding assignment."""

from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import select

from backend.database import engine
from backend.models import Incident

from backend.emergency.models import RecoveryPlan

from backend.platform_models import (
    DetectionRecord,
    RestorationRecord,
)

from backend.incident_management_models import (
    ManagedIncident,
    ReviewedFindingAssignment,
)

from backend.incident_management_contracts import (
    IncidentCreate,
    IncidentScope,
    IncidentAssignment,
    IncidentStatusChange,
)

from backend.platform_repository import (
    RepositoryError,
    get_detection,
    list_detections,
    detection_payload,
    record_timeline_event,
    list_timeline,
)

from backend.platform_service import authorized_transaction
from backend.risk_engine import assess_platform_risk
from backend.risk_policy import severity_for_score

from backend.timeline_engine import (
    event_identity,
    detection_events,
    serialize_event,
)


def now():
    return datetime.now(timezone.utc)


def iso(value):
    if value is None:
        return None

    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc).isoformat()


class IncidentManagementService:

    def __init__(self, db_engine=engine):
        self.db_engine = db_engine

    def _incident(self, session, incident_id, scope):
        metadata = session.get(ManagedIncident, incident_id)
        incident = session.get(Incident, incident_id)

        if metadata is None or incident is None:
            raise RepositoryError("managed_incident_not_found")

        if (
            metadata.mode != scope.mode
            or metadata.simulation_id != scope.simulation_id
        ):
            raise RepositoryError("managed_incident_not_found")

        return incident, metadata

    def _event(
        self,
        session,
        metadata,
        code,
        *,
        source_id=None,
        detection_id=None,
    ):
        event_id = event_identity(
            incident_id=metadata.incident_id,
            mode=metadata.mode,
            simulation_id=metadata.simulation_id,
            code=code,
            source_id=source_id or uuid4().hex,
        )

        return record_timeline_event(
            session,
            {
                "schema_version": "1.0",
                "event_id": event_id,
                "incident_id": metadata.incident_id,
                "code": code,
                "occurred_at": now(),
                "mode": metadata.mode,
                "simulation_id": metadata.simulation_id,
                "detection_id": detection_id,
            },
        )

    def _findings(self, session, metadata):
        query = (
            select(DetectionRecord)
            .join(
                ReviewedFindingAssignment,
                ReviewedFindingAssignment.result_id
                == DetectionRecord.result_id,
            )
            .where(
                ReviewedFindingAssignment.incident_id
                    == metadata.incident_id,
                DetectionRecord.incident_id
                    == metadata.incident_id,
                DetectionRecord.mode == metadata.mode,
                DetectionRecord.simulation_id
                    == metadata.simulation_id,
            )
            .order_by(
                DetectionRecord.analyzed_at.desc(),
                DetectionRecord.result_id,
            )
        )

        return list(session.scalars(query))

    def _risk(self, session, metadata):
        rows = self._findings(session, metadata)

        assessments = [
            assess_platform_risk(
                detection_payload(session, row)
            )
            for row in rows
        ]

        scores = [
            item.score
            for item in assessments
            if item.score is not None
        ]

        score = max(scores) if scores else None

        return {
            "score": score,
            "severity": severity_for_score(score),
            "finding_count": len(rows),
            "assessed_count": len(scores),
            "needs_review": (
                not assessments
                or any(item.needs_review for item in assessments)
            ),
            "aggregation": "maximum_assessed_finding_score",
        }

    def _summary(self, session, incident, metadata):
        return {
            "id": incident.id,
            "public_id": metadata.public_id,
            "title": incident.description,
            "category": incident.incident_category,
            "status": incident.status,
            "mode": metadata.mode,
            "simulation_id": metadata.simulation_id,
            "created_at": iso(metadata.created_at),
            "updated_at": iso(metadata.updated_at),
            "risk": self._risk(session, metadata),
        }

    def create(self, payload, *, authorize, principal=None):
        with authorized_transaction(
            authorize,
            db_engine=self.db_engine,
        ) as session:

            request = IncidentCreate.model_validate(payload)
            title = request.title.strip()

            if len(title) < 3:
                raise RepositoryError("invalid_title")

            incident = Incident(
                description=title,
                incident_category=request.category,
                risk_level="unassessed",
                status="active",
                needs_review=True,
                matched_keywords=[],
                immediate_actions=[],
                follow_up_actions=[],
            )

            session.add(incident)
            session.flush()

            if principal is not None:
                from backend.ownership_service import bind_incident
                bind_incident(session, incident.id, principal)

            metadata = ManagedIncident(
                incident_id=incident.id,
                public_id="CFA-X-" + uuid4().hex.upper(),
                mode=request.mode,
                simulation_id=request.simulation_id,
            )

            session.add(metadata)
            session.flush()

            self._event(
                session,
                metadata,
                "INCIDENT_CREATED",
                source_id=metadata.public_id,
            )

            return self._summary(
                session, incident, metadata
            )

    def list_incidents(
        self,
        payload,
        *,
        authorize,
        status=None,
        offset=0,
        limit=100,
    ):
        with authorized_transaction(
            authorize,
            db_engine=self.db_engine,
            write=True,
        ) as session:

            scope = IncidentScope.model_validate(payload)

            if scope.mode == "actual":
                from backend.request_authorization import current_principal
                from backend.assessed_incident_integration import register_owned_assessments

                principal = current_principal.get()

                if principal is not None:
                    register_owned_assessments(session, principal)

            if (
                type(offset) is not int
                or type(limit) is not int
                or offset < 0
                or not 1 <= limit <= 200
            ):
                raise RepositoryError("invalid_pagination")

            if status not in {None, "active", "resolved"}:
                raise RepositoryError("invalid_status")

            query = (
                select(Incident, ManagedIncident)
                .join(
                    ManagedIncident,
                    ManagedIncident.incident_id == Incident.id,
                )
                .where(
                    ManagedIncident.mode == scope.mode,
                    ManagedIncident.simulation_id
                        == scope.simulation_id,
                )
                .order_by(
                    ManagedIncident.updated_at.desc(),
                    Incident.id.desc(),
                )
            )

            if status is not None:
                query = query.where(Incident.status == status)

            rows = session.execute(query).all()

            return {
                "total": len(rows),
                "offset": offset,
                "limit": limit,
                "items": [
                    self._summary(session, incident, metadata)
                    for incident, metadata
                    in rows[offset:offset + limit]
                ],
            }

    def detail(self, incident_id, payload, *, authorize):
        with authorized_transaction(
            authorize,
            db_engine=self.db_engine,
            write=False,
        ) as session:

            scope = IncidentScope.model_validate(payload)

            incident, metadata = self._incident(
                session, incident_id, scope
            )

            result = self._summary(
                session, incident, metadata
            )

            findings = []
            evidence = []

            for row in self._findings(session, metadata):
                finding = detection_payload(session, row)
                risk = assess_platform_risk(finding)

                assignment = session.get(
                    ReviewedFindingAssignment,
                    row.result_id,
                )

                findings.append({
                    "result_id": row.result_id,
                    "category": row.category,
                    "verdict": row.verdict,
                    "score": risk.score,
                    "severity": risk.severity,
                    "review_reference":
                        assignment.review_reference,
                    "assigned_at":
                        iso(assignment.assigned_at),
                })

                for item in finding.evidence:
                    evidence.append({
                        "result_id": row.result_id,
                        "evidence_id": item.evidence_id,
                        "kind": item.kind,
                        "sha256": item.sha256,
                        "integrity_verified": False,
                    })

            events = list_timeline(
                session,
                incident_id,
                mode=scope.mode,
                simulation_id=scope.simulation_id,
            )

            recovery = None

            if scope.mode == "actual":
                plan = session.scalar(
                    select(RecoveryPlan).where(
                        RecoveryPlan.incident_id == incident_id
                    )
                )

                if plan is not None:
                    recovery = {
                        "plan_id": plan.id,
                        "total_tasks": len(plan.tasks),
                        "completed_tasks": sum(
                            bool(task.completed)
                            for task in plan.tasks
                        ),
                    }

            restorations = list(session.scalars(
                select(RestorationRecord).where(
                    RestorationRecord.incident_id == incident_id,
                    RestorationRecord.mode == scope.mode,
                    RestorationRecord.simulation_id
                        == scope.simulation_id,
                )
            ))

            result.update({
                "findings": findings,
                "evidence_references": evidence,
                "timeline": [
                    serialize_event(event)
                    for event in events
                ],
                "recovery": recovery,
                "restoration_count": len(restorations),
            })

            return result

    def available_findings(self, payload, *, authorize):
        with authorized_transaction(
            authorize,
            db_engine=self.db_engine,
            write=False,
        ) as session:

            scope = IncidentScope.model_validate(payload)

            rows = list_detections(
                session,
                mode=scope.mode,
                simulation_id=scope.simulation_id,
            )

            return {
                "items": [
                    {
                        "result_id": row.result_id,
                        "category": row.category,
                        "verdict": row.verdict,
                        "analyzed_at": iso(row.analyzed_at),
                    }
                    for row in rows
                    if row.incident_id is None
                    and row.status != "failed"
                    and row.verdict in {
                        "suspicious", "malicious"
                    }
                ][:200]
            }

    def assign(
        self,
        incident_id,
        payload,
        *,
        authorize,
        verify_review,
    ):
        with authorized_transaction(
            authorize,
            db_engine=self.db_engine,
        ) as session:

            request = IncidentAssignment.model_validate(
                payload
            )

            incident, metadata = self._incident(
                session, incident_id, request
            )

            if verify_review(
                incident_id,
                request.result_id,
                request.review_reference,
            ) is not True:
                raise RepositoryError("review_not_verified")

            row = get_detection(
                session,
                request.result_id,
                mode=request.mode,
                simulation_id=request.simulation_id,
            )

            if row is None:
                raise RepositoryError("detection_not_found")

            previous = session.get(
                ReviewedFindingAssignment,
                row.result_id,
            )

            if previous is not None:
                if (
                    previous.incident_id == incident_id
                    and previous.review_reference
                        == request.review_reference
                    and row.incident_id == incident_id
                ):
                    return {
                        "created": False,
                        "incident": self._summary(
                            session, incident, metadata
                        ),
                    }

                raise RepositoryError("assignment_conflict")

            if incident.status != "active":
                raise RepositoryError("incident_not_active")

            if row.incident_id is not None:
                raise RepositoryError(
                    "existing_link_requires_review"
                )

            if (
                row.status == "failed"
                or row.verdict not in {
                    "suspicious", "malicious"
                }
            ):
                raise RepositoryError(
                    "finding_not_eligible"
                )

            row.incident_id = incident_id

            assignment = ReviewedFindingAssignment(
                result_id=row.result_id,
                incident_id=incident_id,
                review_reference=request.review_reference,
            )

            session.add(assignment)
            session.flush()

            # The original submission digest is deliberately
            # preserved for producer retry compatibility.

            finding = detection_payload(session, row)

            for event in detection_events(finding):
                from backend.platform_models import IncidentTimelineEvent

                if session.get(
                    IncidentTimelineEvent,
                    event.event_id,
                ) is None:
                    record_timeline_event(session, event)

            self._event(
                session,
                metadata,
                "FINDING_LINKED",
                source_id=row.result_id,
                detection_id=row.result_id,
            )

            risk = self._risk(session, metadata)

            self._event(
                session,
                metadata,
                "RISK_ASSESSED"
                if risk["score"] is not None
                else "RISK_UNASSESSED",
                source_id=row.result_id,
                detection_id=row.result_id,
            )

            incident.risk_level = risk["severity"]
            incident.needs_review = risk["needs_review"]
            metadata.updated_at = now()

            session.flush()

            return {
                "created": True,
                "incident": self._summary(
                    session, incident, metadata
                ),
            }

    def change_status(
        self,
        incident_id,
        payload,
        *,
        authorize,
    ):
        with authorized_transaction(
            authorize,
            db_engine=self.db_engine,
        ) as session:

            request = IncidentStatusChange.model_validate(
                payload
            )

            incident, metadata = self._incident(
                session, incident_id, request
            )

            target = (
                "resolved"
                if request.action == "resolve"
                else "active"
            )

            if incident.status == target:
                return {
                    "changed": False,
                    "incident": self._summary(
                        session, incident, metadata
                    ),
                }

            if incident.status not in {
                "active", "resolved"
            }:
                raise RepositoryError(
                    "invalid_status_transition"
                )

            incident.status = target
            metadata.updated_at = now()

            self._event(
                session,
                metadata,
                "INCIDENT_RESOLVED"
                if target == "resolved"
                else "INCIDENT_REOPENED",
            )

            session.flush()

            return {
                "changed": True,
                "incident": self._summary(
                    session, incident, metadata
                ),
            }
