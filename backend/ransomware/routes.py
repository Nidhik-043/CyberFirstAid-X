"""FastAPI endpoints for safe ransomware demonstrations."""

from typing import Literal
from starlette.concurrency import run_in_threadpool
from backend.ransomware.integration import persist_finding

from fastapi import APIRouter
from pydantic import BaseModel

from backend.ransomware.simulator import generate_activity
from backend.ransomware.detector import analyse_activity
from backend.ransomware.evidence_report import build_evidence_report
from backend.backup_recovery.recovery import run_recovery_demo
from backend.backup_recovery.integration import persist_restoration
from backend.backup_recovery.guidance import get_recovery_guidance


router = APIRouter(
    prefix="/api/ransomware",
    tags=["Ransomware and Recovery"]
)


class SimulationRequest(BaseModel):
    scenario: Literal["normal", "suspicious"] = "normal"


@router.get("/health")
def health():
    return {
        "status": "available",
        "module": "ransomware",
        "mode": "synthetic_demonstration"
    }


@router.post("/simulate")
def simulate(request: SimulationRequest):

    simulation = generate_activity(request.scenario)

    detection = analyse_activity(simulation)

    report = build_evidence_report(
        "ransomware_detection",
        detection
    )

    return {
        "simulation": simulation,
        "detection": detection,
        "evidence_report": report,
        "integration": persist_finding(detection, simulated=True)
    }


@router.post("/recover")
def recover():

    recovery = run_recovery_demo()

    report = build_evidence_report(
        "backup_recovery",
        recovery
    )

    return {
        "recovery": recovery,
        "evidence_report": report,
        "integration": persist_restoration(recovery)
    }


@router.get("/guidance")
def guidance():
    return get_recovery_guidance()


from fastapi import Request, HTTPException
from .file_analysis import analyse_file, MAX_SIZE


@router.post("/analyse-file")
async def analyse_uploaded_file(request: Request, filename: str):
    data = bytearray()

    async for chunk in request.stream():
        if len(data) + len(chunk) > MAX_SIZE:
            raise HTTPException(413, "Maximum file size is 10 MB")

        data.extend(chunk)

    try:
        result = await run_in_threadpool(analyse_file, filename, bytes(data))
        result["integration"] = await run_in_threadpool(persist_finding, result)
        return result
    except ValueError as error:
        raise HTTPException(400, str(error)) from error
