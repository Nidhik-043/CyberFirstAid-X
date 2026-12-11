"""Bounded, authenticated sandbox monitoring demonstration."""

from collections import deque
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import RLock, Lock, Timer
from time import sleep
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from backend.request_authorization import current_principal
from .live_detector import analyse_live_activity
from .alert_history import AlertHistory

router = APIRouter(prefix="/api/ransomware/live", tags=["Secure monitoring"])

MAX_SESSIONS = 4
SESSION_SECONDS = 300

registry = {}
registry_lock = RLock()


class SandboxHandler(FileSystemEventHandler):

    def __init__(self, monitor):
        self.monitor = monitor

    def on_any_event(self, event):
        if event.is_directory:
            return

        if event.event_type not in {
            "created", "modified", "deleted", "moved"
        }:
            return

        activity = {
            "event_id": uuid4().hex,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "operation": event.event_type,
            "filename": Path(event.src_path).name,
            "scope": "sandbox",
            "simulated": False,
        }

        if event.event_type == "moved":
            activity["destination"] = Path(event.dest_path).name

        with self.monitor.event_lock:
            self.monitor.events.append(activity)
            self.monitor.alerts.evaluate(list(self.monitor.events))


class SandboxMonitor:

    def __init__(self):
        self.directory = TemporaryDirectory(prefix="cfa-monitor-")
        self.folder = Path(self.directory.name)
        self.events = deque(maxlen=500)
        self.alerts = AlertHistory()
        self.event_lock = Lock()
        self.operation_lock = RLock()
        self.observer = Observer()
        self.timer = None
        self.closed = False

    def start(self):
        self.observer.schedule(
            SandboxHandler(self),
            str(self.folder),
            recursive=False,
        )
        self.observer.start()

    def snapshot(self):
        with self.event_lock:
            events = list(self.events)

        return {
            "monitoring": not self.closed and self.observer.is_alive(),
            "scope": "sandbox",
            "demonstration": True,
            "detection": analyse_live_activity(events),
            "events": events[-50:],
            "alerts": self.alerts.get_alerts(),
            "limitations": [
                "Actual filesystem events from harmless sandbox files.",
                "Not evidence of an actual ransomware infection.",
                "No personal folder monitoring or malware execution.",
            ],
        }

    def test(self, scenario):
        if scenario not in {"normal", "suspicious"}:
            raise HTTPException(400, "Invalid scenario")

        with self.operation_lock:
            if self.closed:
                raise HTTPException(409, "Monitoring stopped")

            prefix = uuid4().hex
            count = 1 if scenario == "normal" else 5
            files = []

            for index in range(count):
                path = self.folder / f"demo_{prefix}_{index}.txt"

                with path.open("x", encoding="utf-8") as handle:
                    handle.write("Harmless demonstration content")

                files.append(path)

            sleep(0.5)

            for path in files:
                with path.open("a", encoding="utf-8") as handle:
                    handle.write("\nHarmless test modification")

            if scenario == "suspicious":
                sleep(0.5)

                for index, path in enumerate(files[:3]):
                    destination = path.with_suffix(".demo_locked")
                    path.rename(destination)
                    files[index] = destination

            sleep(1)

            result = self.snapshot()
            result["scenario"] = scenario

            for path in files:
                path.unlink(missing_ok=True)

            return result

    def close(self):
        with self.operation_lock:
            if self.closed:
                return

            self.closed = True

            if self.timer:
                self.timer.cancel()

            if self.observer.is_alive():
                self.observer.stop()
                self.observer.join()

            self.directory.cleanup()


def session_key(request):
    principal = current_principal.get()

    if principal is None:
        raise HTTPException(401, "authentication_required")

    token = request.headers.get("Authorization", "").partition(" ")[2]

    return (
        principal.owner_key,
        sha256(token.encode()).hexdigest(),
    )


def expire(key, expected):
    with registry_lock:
        if registry.get(key) is expected:
            registry.pop(key)
            expected.close()


def stop_all():
    with registry_lock:
        for monitor in list(registry.values()):
            monitor.close()

        registry.clear()


@router.post("/start")
def start(request: Request):
    key = session_key(request)

    with registry_lock:
        if key in registry:
            raise HTTPException(409, "Monitoring already running")

        if len(registry) >= MAX_SESSIONS:
            raise HTTPException(429, "Monitoring capacity reached")

        monitor = SandboxMonitor()

        try:
            monitor.start()
        except Exception:
            monitor.close()
            raise HTTPException(500, "Unable to start monitoring")

        registry[key] = monitor

        monitor.timer = Timer(
            SESSION_SECONDS,
            expire,
            args=(key, monitor),
        )
        monitor.timer.daemon = True
        monitor.timer.start()

        return {
            "monitoring": True,
            "scope": "sandbox",
            "expires_in": SESSION_SECONDS,
            "demonstration": True,
        }


@router.get("/status")
def status(request: Request):
    key = session_key(request)

    with registry_lock:
        monitor = registry.get(key)

        if monitor is None:
            return {
                "monitoring": False,
                "events": [],
                "alerts": [],
            }

        return monitor.snapshot()


@router.post("/stop")
def stop(request: Request):
    key = session_key(request)

    with registry_lock:
        monitor = registry.pop(key, None)

        if monitor:
            monitor.close()

    return {"monitoring": False}


@router.post("/test/{scenario}")
def test(request: Request, scenario: str):
    key = session_key(request)

    with registry_lock:
        monitor = registry.get(key)

    if monitor is None:
        raise HTTPException(409, "Start monitoring first")

    return monitor.test(scenario)
