from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from backend.member1_adapter import adapt_member1_result
from backend.threat_intelligence import UnifiedThreatIntelligence
from backend.request_authorization import current_principal
from backend.platform_repository import RepositoryError

from backend.unified_url_scanner import analyze_unified_url
from ai_module.email_intelligence import analyze_email
from ai_module.file_intelligence import analyze_file, MAX_FILE_SIZE


router = APIRouter(
    prefix="/api/threats",
    tags=["Threat Detection"],
)


class URLRequest(BaseModel):
    url: str = Field(min_length=1, max_length=8192)


class EmailRequest(BaseModel):
    email: str = Field(min_length=1, max_length=200000)


def success_response(result: dict) -> dict:
    principal = current_principal.get()

    if principal is None:
        raise HTTPException(
            status_code=401,
            detail="authentication_required",
        )

    try:
        normalized = adapt_member1_result(result)

        saved = UnifiedThreatIntelligence().ingest(
            normalized,
            authorize=lambda: current_principal.get() == principal,
            principal=principal,
        )

    except (ValueError, RepositoryError) as exc:
        raise HTTPException(
            status_code=500,
            detail="Finding could not be securely recorded.",
        ) from exc

    return {
        "success": True,
        "schema_version": "1.0",
        "data": result,
        "integration": {
            "persisted": True,
            "result_id": saved["result"]["result_id"],
            "category": saved["result"]["category"],
            "normalized_risk": saved["result"]["detector_risk"],
            "verdict": saved["result"]["verdict"],
        },
    }


@router.get("/health")
def health():
    return {
        "status": "operational",
        "modules": {
            "url_intelligence": True,
            "email_intelligence": True,
            "file_intelligence": True,
        },
        "analysis_mode": "static",
        "network_access": False,
        "file_execution": False,
        "max_file_size_bytes": MAX_FILE_SIZE,
    }


@router.post("/url")
def scan_url(payload: URLRequest):
    try:
        return success_response(analyze_unified_url(payload.url))
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc


@router.post("/email")
def scan_email(payload: EmailRequest):
    try:
        return success_response(analyze_email(payload.email))
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc


@router.post("/file")
async def scan_file(request: Request):
    filename = request.headers.get("x-filename", "")

    if not filename or len(filename) > 255:
        raise HTTPException(
            status_code=400,
            detail="A valid X-Filename header is required.",
        )

    content_type = request.headers.get(
        "content-type", ""
    ).split(";")[0].strip().lower()

    if content_type != "application/octet-stream":
        raise HTTPException(
            status_code=415,
            detail="Use application/octet-stream.",
        )

    content_length = request.headers.get("content-length")

    if content_length is not None:
        try:
            declared_size = int(content_length)
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail="Invalid Content-Length.",
            ) from exc

        if declared_size < 0:
            raise HTTPException(
                status_code=400,
                detail="Invalid Content-Length.",
            )

        if declared_size > MAX_FILE_SIZE:
            raise HTTPException(
                status_code=413,
                detail="File exceeds the 10 MB limit.",
            )

    content = bytearray()

    async for chunk in request.stream():
        if len(content) + len(chunk) > MAX_FILE_SIZE:
            raise HTTPException(
                status_code=413,
                detail="File exceeds the 10 MB limit.",
            )

        content.extend(chunk)

    try:
        return await run_in_threadpool(
            lambda: success_response(
                analyze_file(filename, bytes(content))
            )
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc
