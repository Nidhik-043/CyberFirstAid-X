"""Open account registration and authentication endpoints."""

from collections import OrderedDict, deque
from threading import Lock, BoundedSemaphore
import time

from fastapi import APIRouter, HTTPException, Request, Response

from backend.auth_contracts import RegisterRequest, LoginRequest
from backend.auth_service import AuthService, AuthError


router = APIRouter(
    prefix="/api/auth",
    tags=["Authentication"],
)

service = AuthService()

_attempts = OrderedDict()
_lock = Lock()
_hash_slots = BoundedSemaphore(2)

WINDOW_SECONDS = 60
MAX_ATTEMPTS = 8
MAX_BUCKETS = 4096


def check_rate_limit(request):
    client = request.client.host if request.client else "unknown"
    now = time.monotonic()

    with _lock:
        attempts = _attempts.setdefault(client, deque())

        while attempts and now - attempts[0] >= WINDOW_SECONDS:
            attempts.popleft()

        _attempts.move_to_end(client)

        while len(_attempts) > MAX_BUCKETS:
            _attempts.popitem(last=False)

        if len(attempts) >= MAX_ATTEMPTS:
            raise HTTPException(
                status_code=429,
                detail="too_many_attempts",
                headers={"Retry-After": "60"},
            )

        attempts.append(now)


def limited_operation(request, operation):
    check_rate_limit(request)

    if not _hash_slots.acquire(blocking=False):
        raise HTTPException(
            status_code=503,
            detail="authentication_busy",
            headers={"Retry-After": "2"},
        )

    try:
        return execute(operation)
    finally:
        _hash_slots.release()


def bearer_token(request):
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")

    if scheme.lower() != "bearer" or not token:
        raise HTTPException(
            status_code=401,
            detail="authentication_required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return token


def execute(operation):
    try:
        return operation()

    except AuthError as error:
        status = (
            409 if error.code == "registration_unavailable"
            else 401
        )

        raise HTTPException(
            status_code=status,
            detail=error.code,
            headers={"Cache-Control": "no-store"},
        ) from None


@router.post("/register", status_code=201)
def register(payload: RegisterRequest, request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"

    return limited_operation(
        request,
        lambda: service.register(payload),
    )


@router.post("/login")
def login(payload: LoginRequest, request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"

    return limited_operation(
        request,
        lambda: service.login(payload),
    )


@router.get("/me")
def current_account(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"

    return execute(
        lambda: service.authenticate(bearer_token(request))
    )


@router.post("/logout")
def logout(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"

    return execute(
        lambda: service.logout(bearer_token(request))
    )