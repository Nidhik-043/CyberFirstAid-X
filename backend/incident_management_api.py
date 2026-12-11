from backend.request_authorization import current_principal

"""Opt-in local development incident management routes."""

from fastapi import APIRouter, HTTPException, Request, Response

from backend.dashboard_api import local_dashboard_allowed
from backend.platform_repository import RepositoryError
from backend.incident_management_service import (
    IncidentManagementService,
)

from backend.incident_management_contracts import (
    IncidentCreate,
    IncidentAssignment,
    IncidentStatusChange,
)


router = APIRouter(
    prefix="/api/platform/incidents",
    tags=["Incident Management"],
)


def scope(mode, simulation_id):
    return {
        "schema_version": "1.0",
        "mode": mode,
        "simulation_id": simulation_id,
    }


def access(request, response, *, write=False):
    if not local_dashboard_allowed(request):
        raise HTTPException(
            status_code=403,
            detail="Local incident management disabled.",
        )

    if write:
        if request.headers.get("origin") not in {
            "http://localhost:3000",
            "http://127.0.0.1:3000",
        }:
            raise HTTPException(
                status_code=403,
                detail="Untrusted request origin.",
            )

        if request.headers.get("x-cfa-local-action") != "1":
            raise HTTPException(
                status_code=403,
                detail="Explicit local action required.",
            )

    response.headers["Cache-Control"] = "no-store"

    return lambda: local_dashboard_allowed(request)


def execute(operation):
    try:
        return operation()

    except RepositoryError as error:
        code = getattr(error, "code", "operation_failed")

        if code == "forbidden":
            status = 403
        elif code.endswith("not_found"):
            status = 404
        elif (
            "conflict" in code
            or code == "incident_not_active"
            or code == "existing_link_requires_review"
        ):
            status = 409
        elif code == "database_error":
            status = 500
        else:
            status = 422

        raise HTTPException(
            status_code=status,
            detail=code,
        ) from None


@router.get("")
def list_incidents(
    request: Request,
    response: Response,
    mode: str = "actual",
    simulation_id: str | None = None,
    status: str | None = None,
    offset: int = 0,
    limit: int = 100,
):
    authorize = access(request, response)

    return execute(lambda:
        IncidentManagementService().list_incidents(
            scope(mode, simulation_id),
            authorize=authorize,
            status=status,
            offset=offset,
            limit=limit,
        )
    )


@router.get("/available-findings")
def available_findings(
    request: Request,
    response: Response,
    mode: str = "actual",
    simulation_id: str | None = None,
):
    authorize = access(request, response)

    return execute(lambda:
        IncidentManagementService().available_findings(
            scope(mode, simulation_id),
            authorize=authorize,
        )
    )


@router.post("", status_code=201)
def create_incident(
    payload: IncidentCreate,
    request: Request,
    response: Response,
):
    authorize = access(request, response, write=True)

    return execute(lambda:
        IncidentManagementService().create(
            payload,
            authorize=authorize,
            principal=current_principal.get(),
        )
    )


@router.get("/{incident_id}")
def incident_detail(
    incident_id: int,
    request: Request,
    response: Response,
    mode: str = "actual",
    simulation_id: str | None = None,
):
    authorize = access(request, response)

    return execute(lambda:
        IncidentManagementService().detail(
            incident_id,
            scope(mode, simulation_id),
            authorize=authorize,
        )
    )


@router.post("/{incident_id}/assign")
def assign_finding(
    incident_id: int,
    payload: IncidentAssignment,
    request: Request,
    response: Response,
):
    authorize = access(request, response, write=True)

    # Temporary local operator confirmation only.
    # Replace with authenticated review verification in Step 13.
    def verify_review(target, result_id, reference):
        return (
            authorize()
            and payload.confirmed is True
            and target == incident_id
            and result_id == payload.result_id
            and reference == payload.review_reference
        )

    return execute(lambda:
        IncidentManagementService().assign(
            incident_id,
            payload,
            authorize=authorize,
            verify_review=verify_review,
        )
    )


@router.patch("/{incident_id}/status")
def change_status(
    incident_id: int,
    payload: IncidentStatusChange,
    request: Request,
    response: Response,
):
    authorize = access(request, response, write=True)

    return execute(lambda:
        IncidentManagementService().change_status(
            incident_id,
            payload,
            authorize=authorize,
        )
    )