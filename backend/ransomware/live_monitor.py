import os
from pathlib import Path
from datetime import datetime, timezone
from collections import deque
from threading import Lock
from uuid import uuid4

from .alert_history import alert_history

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


SANDBOX = Path(os.environ["LOCALAPPDATA"]) / "CyberFirstAid-Sandbox"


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
        self.lifecycle_lock = Lock()

    def record_event(self, activity):
        with self.event_lock:
            self.events.append(activity)
            alert_history.evaluate(list(self.events))

    def get_events(self):
        with self.event_lock:
            return [dict(event) for event in self.events]

    def is_running(self):
        with self.lifecycle_lock:
            return (
                self.observer is not None
                and self.observer.is_alive()
            )

    def start(self):
        with self.lifecycle_lock:

            if self.observer is not None:
                return

            SANDBOX.mkdir(exist_ok=True)

            if (
                not SANDBOX.is_dir()
                or SANDBOX.is_symlink()
                or SANDBOX.is_junction()
            ):
                raise RuntimeError("Unsafe or missing sandbox folder")

            observer = Observer()

            observer.schedule(
                ActivityHandler(self.record_event),
                str(SANDBOX),
                recursive=False
            )

            with self.event_lock:
                self.events.clear()
                alert_history.reset()

            observer.start()
            self.observer = observer

    def stop(self):
        with self.lifecycle_lock:

            if self.observer is not None:
                self.observer.stop()
                self.observer.join()
                self.observer = None


live_monitor = LiveMonitor()
