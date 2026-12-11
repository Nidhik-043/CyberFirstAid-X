"""Local development API for integrated recovery information."""

from typing import Literal

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import ValidationError

from backend.dashboard_api import local_dashboard_allowed
from backend.platform_repository import RepositoryError
from backend.recovery_integration_contracts import RecoveryTimelineSync
from backend.recovery_integration_service import RecoveryIntegrationService


router = APIRouter(
    prefix="/api/platform/recovery",
    tags=["Integrated Recovery"],
)

service = RecoveryIntegrationService()


def access(request, response, *, write=False):
    response.headers["Cache-Control"] = "no-store"

    if not local_dashboard_allowed(request):
        raise HTTPException(status_code=403, detail="forbidden")

    if write:
        if request.headers.get("origin") not in {
            "http://localhost:3000",
            "http://127.0.0.1:3000",
        }:
            raise HTTPException(status_code=403, detail="forbidden")

        if request.headers.get("X-CFA-Local-Action") != "1":
            raise HTTPException(status_code=403, detail="forbidden")


def execute(operation):
    try:
        return operation()

    except ValidationError:
        raise HTTPException(
            status_code=422, detail="invalid_payload"
        ) from None

    except RepositoryError as error:
        statuses = {
            "forbidden": 403,
            "incident_not_found": 404,
            "invalid_payload": 422,
            "database_error": 503,
            "timeline_event_conflict": 409,
        }

        raise HTTPException(
            status_code=statuses.get(error.code, 409),
            detail=error.code,
        ) from None


@router.get("/{incident_id}")
def get_recovery(
    incident_id: int,
    request: Request,
    response: Response,
    mode: Literal["actual", "simulated"] = "actual",
    simulation_id: str | None = None,
):
    access(request, response)

    return execute(lambda: service.get_summary(
        incident_id,
        {
            "schema_version": "1.0",
            "mode": mode,
            "simulation_id": simulation_id,
        },
        authorize=lambda: local_dashboard_allowed(request),
    ))


@router.post("/{incident_id}/sync-timeline")
def sync_recovery(
    incident_id: int,
    payload: RecoveryTimelineSync,
    request: Request,
    response: Response,
):
    access(request, response, write=True)

    return execute(lambda: service.sync_timeline(
        incident_id,
        payload,
        authorize=lambda: local_dashboard_allowed(request),
    ))