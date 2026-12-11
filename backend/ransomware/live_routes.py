from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, StrictBool

from .live_monitor import live_monitor
from .download_worker import download_worker
from .safe_test import run_safe_test
from .alert_history import alert_history
from .live_evidence import generate_live_evidence
from .live_detector import analyse_live_activity


router = APIRouter(
    prefix="/api/ransomware/live",
    tags=["Live Ransomware Monitoring"]
)


class MonitoringRequest(BaseModel):
    mode: str = "sandbox"
    folder: str | None = None
    consent: StrictBool = False
    scan_downloads: StrictBool = False


@router.post("/start")
def start_monitoring(config: MonitoringRequest = MonitoringRequest()):
    try:
        live_monitor.start(
            config.mode,
            config.folder,
            config.consent,
            config.scan_downloads
        )

        return {
            "success": True,
            "monitoring": live_monitor.is_running(),
            "message": "Folder monitoring started",
            "scope": live_monitor.mode
        }

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    except RuntimeError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail="Unable to start folder monitoring"
        ) from error


@router.post("/stop")
def stop_monitoring():
    live_monitor.stop()

    return {
        "success": True,
        "monitoring": False,
        "message": "Monitoring stopped"
    }


@router.get("/status")
def monitoring_status():
    running = live_monitor.is_running()

    result = analyse_live_activity(
        live_monitor.get_events() if running else []
    )

    return {
        "monitoring": running,
        "scope": live_monitor.mode,
        "detection": result if running else None
    }


@router.get("/events")
def monitoring_events():
    events = live_monitor.get_events()

    return {
        "monitoring": live_monitor.is_running(),
        "total_events": len(events),
        "events": events[-50:]
    }



@router.get("/alerts")
def monitoring_alerts():
    alerts = alert_history.get_alerts()

    return {
        "total_alerts": len(alerts),
        "latest_alert": alerts[-1] if alerts else None,
        "alerts": alerts
    }



@router.post("/evidence/{alert_id}")
def create_live_evidence(alert_id: str):

    alert = next(
        (
            item for item in alert_history.get_alerts()
            if item["alert_id"] == alert_id
        ),
        None
    )

    if alert is None:
        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    return {
        "success": True,
        "evidence_report": generate_live_evidence(alert)
    }


@router.post("/test/{scenario}")
def safe_activity_test(scenario: str):
    try:
        return run_safe_test(scenario)

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        ) from error

    except RuntimeError as error:
        raise HTTPException(
            status_code=409,
            detail=str(error)
        ) from error


@router.get("/downloads")
def download_results():
    results = download_worker.get_results()

    return {
        "enabled": live_monitor.scan_downloads,
        "total": len(results),
        "results": results
    }
