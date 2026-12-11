"""Temporary opt-in local dashboard endpoint."""

import os

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import ValidationError

from backend.dashboard_service import SecurityDashboardService
from backend.platform_repository import RepositoryError


router = APIRouter(
    prefix="/api/platform/dashboard",
    tags=["Security Dashboard"],
)


def local_dashboard_allowed(request):
    if os.getenv("CFA_LOCAL_DASHBOARD") != "1":
        return False

    if request.client is None:
        return False

    if request.client.host not in {"127.0.0.1", "::1"}:
        return False

    if request.url.hostname not in {
        "127.0.0.1", "localhost", "::1"
    }:
        return False

    if any(
        header in request.headers
        for header in (
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-real-ip",
        )
    ):
        return False

    origin = request.headers.get("origin")

    if origin not in {
        None,
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    }:
        return False

    return True


@router.get("/summary")
def dashboard_summary(
    request: Request,
    response: Response,
    mode: str = "actual",
    simulation_id: str | None = None,
):
    if not local_dashboard_allowed(request):
        raise HTTPException(
            status_code=403,
            detail="Local dashboard access is disabled.",
        )

    response.headers["Cache-Control"] = "no-store"

    try:
        return SecurityDashboardService().get_summary(
            mode=mode,
            simulation_id=simulation_id,
            authorize=lambda: local_dashboard_allowed(request),
        )

    except ValidationError:
        raise HTTPException(
            status_code=422,
            detail="Invalid dashboard provenance scope.",
        ) from None

    except RepositoryError as error:
        code = getattr(error, "code", "")

        status = (
            403 if code == "forbidden"
            else 413 if code == "dashboard_scope_too_large"
            else 422
        )

        raise HTTPException(
            status_code=status,
            detail="Dashboard request could not be completed.",
        ) from None