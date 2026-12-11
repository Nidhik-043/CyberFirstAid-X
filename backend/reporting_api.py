"""Local reporting API with scope-aware read access."""

from typing import Literal

from fastapi import (
    APIRouter,
    HTTPException,
    Request,
    Response,
    Query,
)
from pydantic import ValidationError

from backend.dashboard_api import local_dashboard_allowed
from backend.platform_repository import RepositoryError
from backend.reporting_service import SecurityReportingService
from backend.reporting_export import export_json, export_pdf


router = APIRouter(
    prefix="/api/platform/reports",
    tags=["Security Reports"],
)

service = SecurityReportingService()


def access(request, response):
    response.headers["Cache-Control"] = "no-store"

    if not local_dashboard_allowed(request):
        raise HTTPException(status_code=403, detail="forbidden")


def execute(operation):
    try:
        return operation()

    except ValidationError:
        raise HTTPException(
            status_code=422,
            detail="invalid_payload",
        ) from None

    except RepositoryError as error:
        statuses = {
            "forbidden": 403,
            "incident_not_found": 404,
            "invalid_payload": 422,
            "database_error": 503,
        }

        raise HTTPException(
            status_code=statuses.get(error.code, 409),
            detail=error.code,
        ) from None


def scope_payload(mode, simulation_id):
    return {
        "schema_version": "1.0",
        "mode": mode,
        "simulation_id": simulation_id,
    }


@router.get("/history")
def history(
    request: Request,
    response: Response,
    mode: Literal["actual", "simulated"] = "actual",
    simulation_id: str | None = None,
    search: str = Query(default="", max_length=160),
    category: str | None = None,
    status: str | None = None,
    severity: str | None = None,
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=20, ge=1, le=100),
    sort: Literal["newest", "oldest"] = "newest",
):
    access(request, response)

    return execute(lambda: service.history(
        {
            **scope_payload(mode, simulation_id),
            "search": search,
            "category": category,
            "status": status,
            "severity": severity,
            "offset": offset,
            "limit": limit,
            "sort": sort,
        },
        authorize=lambda: local_dashboard_allowed(request),
    ))


@router.get("/{incident_id}")
def get_report(
    incident_id: int,
    request: Request,
    response: Response,
    mode: Literal["actual", "simulated"] = "actual",
    simulation_id: str | None = None,
):
    access(request, response)

    return execute(lambda: service.generate_report(
        incident_id,
        scope_payload(mode, simulation_id),
        authorize=lambda: local_dashboard_allowed(request),
    ))


@router.get("/{incident_id}/download/{file_format}")
def download_report(
    incident_id: int,
    file_format: Literal["pdf", "json"],
    request: Request,
    response: Response,
    mode: Literal["actual", "simulated"] = "actual",
    simulation_id: str | None = None,
):
    access(request, response)

    report = execute(lambda: service.generate_report(
        incident_id,
        scope_payload(mode, simulation_id),
        authorize=lambda: local_dashboard_allowed(request),
    ))

    content = (
        export_pdf(report)
        if file_format == "pdf"
        else export_json(report)
    )

    media_type = (
        "application/pdf"
        if file_format == "pdf"
        else "application/json"
    )

    filename = (
        f"CyberFirstAid-X-{mode}-incident-"
        f"{incident_id}.{file_format}"
    )

    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )