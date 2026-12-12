from fastapi import APIRouter, HTTPException

from .live_monitor import live_monitor
from .safe_test import run_safe_test
from .alert_history import alert_history
from .live_evidence import generate_live_evidence
from .live_detector import analyse_live_activity


router = APIRouter(
    prefix="/api/ransomware/live",
    tags=["Live Ransomware Monitoring"]
)


@router.post("/start")
def start_monitoring():
    try:
        live_monitor.start()

        return {
            "success": True,
            "monitoring": live_monitor.is_running(),
            "message": "Sandbox monitoring started",
            "scope": "Dedicated sandbox only"
        }

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail="Unable to start sandbox monitoring"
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
        "scope": "Dedicated sandbox only",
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
