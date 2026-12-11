from uuid import uuid4
from sqlalchemy import select

from backend.database import engine
from backend.models import Incident
from backend.contracts import FindingProvenance
from backend.incident_management_models import (
    ManagedIncident,
    ReviewedFindingAssignment,
)
from backend.platform_models import DetectionRecord, utc_now
from backend.platform_repository import (
    RepositoryError,
    detection_payload,
    record_timeline_event,
)
from backend.platform_service import authorized_transaction
from backend.timeline_engine import event_identity
from backend.advanced_response_contracts import (
    ResponseAnswers,
    ResponseTaskUpdate,
)
from backend.advanced_response_engine import (
    build_response,
    PRIORITIES,
    QUESTIONS,
)
from backend.advanced_response_models import (
    AdvancedResponsePlan,
    AdvancedResponseTask,
)


class AdvancedResponseService:

    def __init__(self, db_engine=engine):
        self.engine = db_engine

    def _incident(self, session, incident_id, scope):
        metadata = session.get(ManagedIncident, incident_id)
        incident = session.get(Incident, incident_id)

        if (
            metadata is None
            or incident is None
            or metadata.mode != scope.mode
            or metadata.simulation_id != scope.simulation_id
        ):
            raise RepositoryError("incident_not_found")

        return incident, metadata

    def _event(self, session, metadata, code):
        record_timeline_event(session, {
            "schema_version": "1.0",
            "event_id": event_identity(
                incident_id=metadata.incident_id,
                mode=metadata.mode,
                simulation_id=metadata.simulation_id,
                code=code,
                source_id=uuid4().hex,
            ),
            "incident_id": metadata.incident_id,
            "code": code,
            "occurred_at": utc_now(),
            "mode": metadata.mode,
            "simulation_id": metadata.simulation_id,
            "detection_id": None,
        })

    def _tasks(self, session, incident_id):
        return list(session.scalars(
            select(AdvancedResponseTask).where(
                AdvancedResponseTask.incident_id == incident_id
            )
        ))

    def _serialize(self, session, incident, metadata, plan):
        rows = self._tasks(session, incident.id)
        active = [row for row in rows if row.active]
        completed = sum(row.completed for row in active)

        tasks = []

        for row in sorted(
            active,
            key=lambda item: (PRIORITIES[item.priority], item.task_id),
        ):
            tasks.append({
                "task_id": row.task_id,
                "title": row.title,
                "instructions": row.instructions,
                "priority": row.priority,
                "reason": row.reason,
                "completed": row.completed,
                "completed_at": (
                    row.completed_at.isoformat()
                    if row.completed_at else None
                ),
            })

        return {
            "schema_version": "1.0",
            "incident_id": incident.id,
            "public_id": metadata.public_id,
            "incident_status": incident.status,
            "category": incident.incident_category,
            "mode": metadata.mode,
            "simulation_id": metadata.simulation_id,
            "plan_exists": plan is not None,
            "severity": plan.severity if plan else "unassessed",
            "policy_version": plan.policy_version if plan else None,
            "answers": plan.answers if plan else {},
            "finding_ids": plan.finding_ids if plan else [],
            "limitations": plan.limitations if plan else [],
            "questions": QUESTIONS,
            "tasks": tasks,
            "progress": {
                "total": len(active),
                "completed": completed,
                "percentage": (
                    round(completed * 100 / len(active), 1)
                    if active else None
                ),
            },
        }

    def get_plan(self, incident_id, payload, *, authorize):
        with authorized_transaction(
            authorize, db_engine=self.engine, write=False
        ) as session:
            scope = FindingProvenance.model_validate(payload)
            incident, metadata = self._incident(session, incident_id, scope)
            plan = session.get(AdvancedResponsePlan, incident_id)

            return self._serialize(session, incident, metadata, plan)

    def generate(self, incident_id, payload, *, authorize):
        with authorized_transaction(
            authorize, db_engine=self.engine
        ) as session:
            answers = ResponseAnswers.model_validate(payload)

            incident, metadata = self._incident(
                session, incident_id, answers
            )

            if incident.status != "active":
                raise RepositoryError("incident_not_active")

            query = (
                select(DetectionRecord)
                .join(
                    ReviewedFindingAssignment,
                    ReviewedFindingAssignment.result_id == DetectionRecord.result_id,
                )
                .where(
                    ReviewedFindingAssignment.incident_id == incident_id,
                    DetectionRecord.incident_id == incident_id,
                    DetectionRecord.mode == metadata.mode,
                    DetectionRecord.simulation_id == metadata.simulation_id,
                )
                .order_by(DetectionRecord.result_id)
                .limit(501)
            )

            rows = list(session.scalars(query))

            if len(rows) > 500:
                raise RepositoryError("response_finding_limit")

            findings = [
                detection_payload(session, row)
                for row in rows
            ]

            result = build_response(
                incident.incident_category,
                findings,
                answers,
            )

            plan = session.get(AdvancedResponsePlan, incident_id)
            created = plan is None

            if created:
                plan = AdvancedResponsePlan(
                    incident_id=incident_id,
                    mode=metadata.mode,
                    simulation_id=metadata.simulation_id,
                )
                session.add(plan)

            saved_answers = answers.model_dump(
                mode="json",
                exclude={"schema_version", "mode", "simulation_id"},
            )

            changed = (
                created
                or plan.answers != saved_answers
                or plan.finding_ids != result["finding_ids"]
                or plan.severity != result["severity"]
                or plan.policy_version != result["policy_version"]
                or plan.limitations != result["limitations"]
            )

            plan.answers = saved_answers
            plan.finding_ids = result["finding_ids"]
            plan.severity = result["severity"]
            plan.policy_version = result["policy_version"]
            plan.limitations = result["limitations"]

            session.flush()

            existing = {
                row.task_id: row
                for row in self._tasks(session, incident_id)
            }

            current_ids = {
                task["task_id"] for task in result["tasks"]
            }

            for code, row in existing.items():
                if code not in current_ids and row.active:
                    row.active = False
                    changed = True

            for task in result["tasks"]:
                row = existing.get(task["task_id"])

                if row is None:
                    row = AdvancedResponseTask(
                        incident_id=incident_id,
                        **task,
                        active=True,
                        completed=False,
                    )
                    session.add(row)
                    changed = True
                else:
                    revised = (
                        not row.active
                        or row.instructions != task["instructions"]
                        or row.title != task["title"]
                        or row.priority != task["priority"]
                        or row.reason != task["reason"]
                    )

                    if revised:
                        row.completed = False
                        row.completed_at = None
                        changed = True

                    row.active = True

                    for key, value in task.items():
                        setattr(row, key, value)

            if changed:
                plan.updated_at = utc_now()

            session.flush()

            if created:
                self._event(
                    session, metadata, "RESPONSE_PLAN_CREATED"
                )

            return self._serialize(
                session, incident, metadata, plan
            )

    def update_task(self, incident_id, task_id, payload, *, authorize):
        with authorized_transaction(
            authorize, db_engine=self.engine
        ) as session:
            request = ResponseTaskUpdate.model_validate(payload)

            incident, metadata = self._incident(
                session, incident_id, request
            )

            if incident.status != "active":
                raise RepositoryError("incident_not_active")

            plan = session.get(AdvancedResponsePlan, incident_id)

            if plan is None:
                raise RepositoryError("response_plan_not_found")

            row = session.get(
                AdvancedResponseTask,
                (incident_id, task_id),
            )

            if row is None or not row.active:
                raise RepositoryError("response_task_not_found")

            if row.completed != request.completed:
                row.completed = request.completed
                row.completed_at = (
                    utc_now() if request.completed else None
                )

                plan.updated_at = utc_now()

                if request.completed:
                    self._event(
                        session,
                        metadata,
                        "RESPONSE_ACTION_COMPLETED",
                    )

            session.flush()

            return self._serialize(
                session, incident, metadata, plan
            )