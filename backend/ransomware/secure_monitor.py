"""Bounded, authenticated sandbox monitoring demonstration."""

from collections import deque
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import RLock, Lock, Timer, Event, Thread
from time import sleep
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from backend.request_authorization import current_principal, sessions
import os
from .live_detector import analyse_live_activity
from .alert_history import AlertHistory
from .authorized_scope import (
    authorize_local_monitoring,
    validate_monitoring_folder,
)
from .scoped_worker import ScopedWorker
from pydantic import BaseModel, StrictBool, Field, SecretStr, ConfigDict
from typing import Literal

router = APIRouter(prefix="/api/ransomware/live", tags=["Secure monitoring"])

MAX_SESSIONS = 4
SESSION_SECONDS = 300

registry = {}
registry_lock = RLock()


class MonitoringConfig(BaseModel):
    model_config = ConfigDict(hide_input_in_errors=True)
    mode: Literal["sandbox", "downloads", "custom"] = "sandbox"
    folder: str | None = Field(default=None, max_length=1024)
    consent: StrictBool = False
    scan_downloads: StrictBool = False
    account_password: SecretStr | None = None


class SandboxHandler(FileSystemEventHandler):

    def __init__(self, monitor):
        self.monitor = monitor

    def on_any_event(self, event):
        if self.monitor.closed:
            return

        if not self.monitor.folder_still_valid():
            return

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
            "scope": self.monitor.scope,
            "simulated": False,
        }

        if event.event_type == "moved":
            activity["destination"] = Path(event.dest_path).name

        with self.monitor.event_lock:
            self.monitor.events.append(activity)
            self.monitor.alerts.evaluate(list(self.monitor.events))

        if self.monitor.worker and event.event_type in {"created", "moved"}:
            candidate = Path(
                event.dest_path if event.event_type == "moved"
                else event.src_path
            )
            try:
                if self.monitor.scope != "sandbox":
                    return

                selected = self.monitor.folder.resolve(strict=True)
                if candidate.parent.resolve(strict=True) == selected:
                    self.monitor.worker.submit(selected / candidate.name)
            except (ValueError, OSError):
                return


class SandboxMonitor:

    def __init__(self, scope="sandbox", folder=None, scan_downloads=False):
        self.scope = scope
        self.directory = (
            TemporaryDirectory(prefix="cfa-monitor-")
            if scope == "sandbox" else None
        )
        self.folder = (
            Path(self.directory.name) if self.directory else folder
        )
        self.worker = None
        self.events = deque(maxlen=500)
        self.alerts = AlertHistory()
        self.event_lock = Lock()
        self.operation_lock = RLock()
        self.observer = Observer()
        self.timer = None
        self.closed = False
        self.guard_stop = Event()
        self.guard_thread = None
        self.folder_identity = None

        self.demo_samples = set()

        if self.scope == "sandbox" and scan_downloads:
            self.worker = ScopedWorker(
                self.folder,
                lambda: not self.closed
                and not self.guard_stop.is_set()
                and self.folder_still_valid(),
                lambda name: name in self.demo_samples,
            )

        if self.scope != "sandbox":
            info = self.folder.stat()
            self.folder_identity = (info.st_dev, info.st_ino)

    def folder_still_valid(self):
        if self.scope == "sandbox":
            return True

        try:
            selected = validate_monitoring_folder(
                self.scope, str(self.folder)
            )
            info = selected.stat()
            return (
                selected == self.folder
                and (info.st_dev, info.st_ino) == self.folder_identity
            )
        except (ValueError, OSError):
            return False

    def start_session_guard(self, key, token):
        def guard():
            while not self.guard_stop.wait(1):
                try:
                    principal = sessions.resolve(token)
                    valid = (
                        principal.owner_key == key[0]
                        and (
                            self.scope == "sandbox"
                            or (
                                principal.kind == "user"
                                and os.getenv("CFA_LOCAL_FOLDER_MONITORING") == "1"
                            )
                        )
                        and self.folder_still_valid()
                    )
                except Exception:
                    valid = False

                if not valid:
                    self.guard_stop.set()
                    expire(key, self)
                    return

        self.guard_thread = Thread(
            target=guard,
            daemon=True,
            name="cfa-monitor-session-guard",
        )
        self.guard_thread.start()

    def start(self):
        self.observer.schedule(
            SandboxHandler(self),
            str(self.folder),
            recursive=False,
        )
        if self.worker:
            self.worker.start()
        self.observer.start()

    def snapshot(self):
        with self.event_lock:
            events = list(self.events)

        return {
            "monitoring": not self.closed and self.observer.is_alive(),
            "scope": self.scope,
            "demonstration": self.scope == "sandbox",
            "scan_downloads": self.worker is not None,
            "download_results": (
                self.worker.get_results() if self.worker else []
            ),
            "detection": analyse_live_activity(events),
            "events": events[-50:],
            "alerts": self.alerts.get_alerts(),
            "limitations": [
                (
                    "Actual filesystem events from harmless sandbox files."
                    if self.scope == "sandbox"
                    else "Read-only activity monitoring of an authorized local folder."
                ),
                "Not evidence of an actual ransomware infection.",
                "No malware execution or automatic file remediation.",
                "Automatic content analysis is restricted to the sandbox.",
                "Personal folder monitoring observes activity metadata only.",
                "File analysis is heuristic and does not establish file safety.",
            ],
        }

    def test(self, scenario):
        if scenario not in {"normal", "suspicious"}:
            raise HTTPException(400, "Invalid scenario")

        with self.operation_lock:
            if self.closed:
                raise HTTPException(409, "Monitoring stopped")

            if self.scope != "sandbox":
                raise HTTPException(409, "Safe tests require sandbox mode.")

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

            sample_name = (
                f"demo_{prefix}_invoice.pdf.exe"
                if scenario == "suspicious"
                else f"demo_{prefix}_document.txt"
            )

            sample = self.folder / sample_name

            self.demo_samples.add(sample_name)

            with sample.open("xb") as handle:
                handle.write(
                    b"Harmless CyberFirstAid-X demonstration content."
                )

            files.append(sample)

            for _ in range(60):
                if self.closed or self.guard_stop.is_set() or not self.worker:
                    break

                if self.worker and any(
                    item["filename"] == sample_name
                    for item in self.worker.get_results()
                ):
                    break

                sleep(0.1)

            result = self.snapshot()
            result["automatic_sample"] = sample_name
            result["automatic_sample_analysed"] = bool(
                self.worker and any(
                    item["filename"] == sample_name
                    for item in result["download_results"]
                )
            )
            result["scenario"] = scenario

            for path in files:
                path.unlink(missing_ok=True)

            self.demo_samples.discard(sample_name)

            return result

    def close(self):
        with self.operation_lock:
            if self.closed:
                return

            self.closed = True
            self.guard_stop.set()

            if self.timer:
                self.timer.cancel()

            if self.observer.is_alive():
                self.observer.stop()
                self.observer.join()

            if self.worker:
                self.worker.stop()

            if self.directory:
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
def start(request: Request, config: MonitoringConfig = MonitoringConfig()):
    key = session_key(request)
    selected = None

    if config.mode != "sandbox":
        if config.consent is not True:
            raise HTTPException(403, "Explicit folder permission required.")

        authorize_local_monitoring(
            request,
            config.account_password.get_secret_value()
            if config.account_password is not None else None,
        )

        token = request.headers.get("Authorization", "").partition(" ")[2]

        try:
            verified_principal = sessions.resolve(token)
        except Exception:
            raise HTTPException(401, "invalid_session") from None

        if verified_principal.owner_key != key[0]:
            raise HTTPException(401, "invalid_session")

        try:
            selected = validate_monitoring_folder(config.mode, config.folder)
        except (ValueError, OSError):
            raise HTTPException(400, "Invalid or restricted folder.") from None

    if config.scan_downloads and config.mode != "sandbox":
        raise HTTPException(
            403,
            "Automatic content scanning is restricted to the demonstration sandbox."
        )

    with registry_lock:
        if key in registry:
            raise HTTPException(409, "Monitoring already running")

        if len(registry) >= MAX_SESSIONS:
            raise HTTPException(429, "Monitoring capacity reached")

        monitor = SandboxMonitor(
            scope=config.mode,
            folder=selected,
            scan_downloads=config.scan_downloads,
        )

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

        token = request.headers.get(
            "Authorization", ""
        ).partition(" ")[2]
        monitor.start_session_guard(key, token)

        return {
            "monitoring": True,
            "scope": config.mode,
            "expires_in": SESSION_SECONDS,
            "scan_downloads": monitor.worker is not None,
            "demonstration": config.mode == "sandbox",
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
