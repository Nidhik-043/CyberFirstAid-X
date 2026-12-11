"""Authenticated platform request isolation."""

from contextvars import ContextVar

from fastapi.responses import JSONResponse
from sqlalchemy import event, select
from sqlalchemy.orm import Session, with_loader_criteria
from starlette.concurrency import run_in_threadpool

from backend.auth_service import AuthError
from backend.ownership_service import SessionService
from backend.ownership_models import IncidentOwnership, DetectionOwnership
from backend.models import Incident
from backend.incident_management_models import (
    ManagedIncident,
    ReviewedFindingAssignment,
)
from backend.platform_models import (
    DetectionRecord,
    DetectionEvidence,
    IncidentTimelineEvent,
    RestorationRecord,
)
from backend.emergency.models import RecoveryPlan, RecoveryTask
from backend.advanced_response_models import (
    AdvancedResponsePlan,
    AdvancedResponseTask,
)
from backend.platform_models import BackupVerificationRecord


current_principal = ContextVar(
    "cfa_current_principal", default=None
)

sessions = SessionService()


@event.listens_for(Session, "do_orm_execute")
def restrict_private_queries(state):
    principal = current_principal.get()

    if principal is None or not state.is_select:
        return

    owner = principal.owner_key

    incident_ids = select(
        IncidentOwnership.incident_id
    ).where(
        IncidentOwnership.owner_key == owner
    )

    detection_ids = select(
        DetectionOwnership.result_id
    ).where(
        DetectionOwnership.owner_key == owner
    )

    plan_ids = select(RecoveryPlan.id).where(
        RecoveryPlan.incident_id.in_(incident_ids)
    )

    verification_ids = select(
        RestorationRecord.verification_id
    ).where(
        RestorationRecord.incident_id.in_(incident_ids)
    )

    rules = (
        (
            AdvancedResponsePlan,
            AdvancedResponsePlan.incident_id.in_(incident_ids),
        ),
        (
            AdvancedResponseTask,
            AdvancedResponseTask.incident_id.in_(incident_ids),
        ),
        (
            BackupVerificationRecord,
            BackupVerificationRecord.verification_id.in_(verification_ids),
        ),
        (Incident, Incident.id.in_(incident_ids)),
        (
            ManagedIncident,
            ManagedIncident.incident_id.in_(incident_ids),
        ),
        (
            DetectionRecord,
            DetectionRecord.result_id.in_(detection_ids),
        ),
        (
            DetectionEvidence,
            DetectionEvidence.result_id.in_(detection_ids),
        ),
        (
            ReviewedFindingAssignment,
            ReviewedFindingAssignment.incident_id.in_(incident_ids)
            & ReviewedFindingAssignment.result_id.in_(detection_ids),
        ),
        (
            IncidentTimelineEvent,
            IncidentTimelineEvent.incident_id.in_(incident_ids),
        ),
        (
            RestorationRecord,
            RestorationRecord.incident_id.in_(incident_ids),
        ),
        (
            RecoveryPlan,
            RecoveryPlan.incident_id.in_(incident_ids),
        ),
        (
            RecoveryTask,
            RecoveryTask.plan_id.in_(plan_ids),
        ),
    )

    state.statement = state.statement.options(
        *[
            with_loader_criteria(
                model, condition, include_aliases=True
            )
            for model, condition in rules
        ]
    )


def private_response(status, detail):
    return JSONResponse(
        status_code=status,
        content={"detail": detail},
        headers={"Cache-Control": "no-store"},
    )


async def ownership_boundary(request, call_next):
    path = request.url.path.rstrip("/")

    if request.method == "OPTIONS":
        return await call_next(request)

    private_path = (
        (path.startswith("/api/threats/") and path != "/api/threats/health")
        or path == "/api/ransomware"
        or path.startswith("/api/ransomware/")
        or path == "/api/assessment"
        or path == "/api/incidents"
        or path.startswith("/api/incidents/")
        or path == "/api/emergency/action-plan"
        or path == "/api/recovery"
        or path.startswith("/api/recovery/")
        or path == "/api/platform"
        or path.startswith("/api/platform/")
    )

    if not private_path:
        return await call_next(request)

    header = request.headers.get("Authorization", "")
    scheme, _, token = header.partition(" ")

    if scheme.lower() != "bearer" or not token:
        return private_response(401, "authentication_required")

    try:
        principal = await run_in_threadpool(
            sessions.resolve, token
        )
    except (AuthError, ValueError):
        return private_response(401, "invalid_session")

    context_token = current_principal.set(principal)

    try:
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        return response
    finally:
        current_principal.reset(context_token)