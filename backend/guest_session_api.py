"""Temporary guest sessions without mandatory registration."""

from fastapi import APIRouter, Request, Response, HTTPException

from backend.auth_api import bearer_token, check_rate_limit
from backend.auth_service import AuthError
from backend.ownership_service import SessionService


router = APIRouter(
    prefix="/api/auth",
    tags=["Guest Sessions"],
)

service = SessionService()


def resolve_principal(request):
    try:
        return service.resolve(bearer_token(request))
    except AuthError:
        raise HTTPException(
            status_code=401,
            detail="invalid_session",
            headers={"Cache-Control": "no-store"},
        ) from None


@router.post("/guest", status_code=201)
def create_guest(request: Request, response: Response):
    check_rate_limit(request)
    response.headers["Cache-Control"] = "no-store"
    return service.create_guest()


@router.get("/session")
def current_session(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"

    principal = resolve_principal(request)

    return {
        "authenticated": principal.kind == "user",
        "session_type": principal.kind,
    }


@router.post("/guest/logout")
def logout_guest(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"

    try:
        return service.revoke_guest(bearer_token(request))
    except AuthError:
        raise HTTPException(
            status_code=401,
            detail="invalid_session",
        ) from None