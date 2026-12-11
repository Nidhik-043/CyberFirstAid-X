from fastapi import APIRouter, HTTPException, Request, Response

from backend.contracts import FindingProvenance
from backend.dashboard_api import local_dashboard_allowed
from backend.platform_repository import RepositoryError
from backend.advanced_response_contracts import (
    ResponseAnswers,
    ResponseTaskUpdate,
)
from backend.advanced_response_service import AdvancedResponseService


router = APIRouter(
    prefix="/api/platform/response",
    tags=["Advanced Emergency Response"],
)


def access(request, response, write=False):
    response.headers["Cache-Control"] = "no-store"

    if not local_dashboard_allowed(request):
        raise HTTPException(403, "Local development access required")

    if write:
        if request.headers.get("origin") not in {
            "http://localhost:3000",
            "http://127.0.0.1:3000",
        }:
            raise HTTPException(403, "Untrusted origin")

        if request.headers.get("x-cfa-local-action") != "1":
            raise HTTPException(403, "Local action confirmation required")

    return lambda: True


def execute(operation):
    try:
        return operation()
    except RepositoryError as exc:
        code = getattr(exc, "code", str(exc))

        if code == "forbidden":
            status = 403
        elif code.endswith("not_found"):
            status = 404
        elif code == "incident_not_active":
            status = 409
        elif code == "database_error":
            status = 500
        else:
            status = 422

        raise HTTPException(status, code) from None


@router.get("/{incident_id}")
def get_response(
    incident_id: int,
    request: Request,
    response: Response,
    mode: str = "actual",
    simulation_id: str | None = None,
):
    authorize = access(request, response)

    scope = {
        "schema_version": "1.0",
        "mode": mode,
        "simulation_id": simulation_id,
    }

    return execute(
        lambda: AdvancedResponseService().get_plan(
            incident_id, scope, authorize=authorize
        )
    )


@router.post("/{incident_id}/generate")
def generate_response(
    incident_id: int,
    payload: ResponseAnswers,
    request: Request,
    response: Response,
):
    authorize = access(request, response, write=True)

    return execute(
        lambda: AdvancedResponseService().generate(
            incident_id, payload, authorize=authorize
        )
    )


@router.patch("/{incident_id}/tasks/{task_id}")
def update_response_task(
    incident_id: int,
    task_id: str,
    payload: ResponseTaskUpdate,
    request: Request,
    response: Response,
):
    authorize = access(request, response, write=True)

    return execute(
        lambda: AdvancedResponseService().update_task(
            incident_id, task_id, payload, authorize=authorize
        )
    )