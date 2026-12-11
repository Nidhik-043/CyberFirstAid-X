from pathlib import Path
from datetime import datetime, timezone
from collections import deque
from threading import Lock, RLock
from uuid import uuid4

from .alert_history import alert_history
from .download_worker import download_worker
from .folder_scope import SANDBOX, validate_folder

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


class ActivityHandler(FileSystemEventHandler):

    def __init__(self, callback):
        self.callback = callback

    def on_any_event(self, event):

        if event.is_directory:
            return

        if event.event_type not in {
            "created", "modified", "deleted", "moved"
        }:
            return

        activity = {
            "event_id": str(uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "operation": event.event_type,
            "filename": Path(event.src_path).name,
            "simulated": False
        }

        if event.event_type == "moved":
            activity["destination"] = Path(event.dest_path).name

        self.callback(activity)


class LiveMonitor:

    def __init__(self):
        self.observer = None
        self.events = deque(maxlen=500)
        self.event_lock = Lock()
        self.lifecycle_lock = RLock()
        self.mode = "sandbox"
        self.folder = None
        self.scan_downloads = False

    def record_event(self, activity):
        with self.event_lock:
            activity["scope"] = self.mode
            self.events.append(activity)
            alert_history.evaluate(list(self.events))

            if self.scan_downloads and self.folder:
                if activity["operation"] in {"created", "moved"}:
                    name = activity.get("destination", activity["filename"])

                    if name and Path(name).name == name:
                        download_worker.submit(self.folder / name)

    def get_events(self):
        with self.event_lock:
            return [dict(event) for event in self.events]

    def is_running(self):
        with self.lifecycle_lock:
            return (
                self.observer is not None
                and self.observer.is_alive()
            )

    def start(self, mode="sandbox", folder=None, consent=False, scan_downloads=False):

        with self.lifecycle_lock:

            if self.observer is not None:
                raise RuntimeError("Stop existing monitoring first")

            if mode != "sandbox" and consent is not True:
                raise ValueError("User permission is required")

            if mode == "sandbox":
                SANDBOX.mkdir(exist_ok=True)

            selected = validate_folder(mode, folder)

            observer = Observer()

            observer.schedule(
                ActivityHandler(self.record_event),
                str(selected),
                recursive=False
            )

            with self.event_lock:
                self.events.clear()
                alert_history.reset()
                self.mode = mode
                self.folder = selected

            self.scan_downloads = (
                mode == "downloads" and scan_downloads is True
            )

            with download_worker.lock:
                download_worker.results.clear()

            if self.scan_downloads:
                download_worker.start()

            try:
                observer.start()
            except Exception:
                download_worker.stop()
                self.scan_downloads = False
                raise
            self.observer = observer

    def stop(self):
        with self.lifecycle_lock:

            if self.observer is not None:
                self.observer.stop()
                self.observer.join()
                self.observer = None

            self.scan_downloads = False
            download_worker.stop()


live_monitor = LiveMonitor()
