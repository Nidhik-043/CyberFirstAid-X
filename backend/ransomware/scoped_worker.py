"""Isolated automatic file analysis for harmless demonstrations."""

from collections import deque
from threading import Thread, Event, Lock
from queue import Queue, Empty, Full
from datetime import datetime, timezone
from pathlib import Path

from .safe_file_reader import read_safe_file
from .download_monitor import is_eligible_download
from .file_analysis import analyse_file


class ScopedWorker:

    def __init__(self, folder, authorized, allowed_filename=lambda name: False):
        self.folder = Path(folder).resolve(strict=True)
        self.authorized = authorized
        self.allowed_filename = allowed_filename
        self.queue = Queue(maxsize=30)
        self.results = deque(maxlen=50)
        self.lock = Lock()
        self.stop_event = Event()
        self.thread = None

    def allowed(self):
        return (
            not self.stop_event.is_set()
            and self.authorized()
        )

    def start(self):
        if self.thread and self.thread.is_alive():
            return

        self.stop_event.clear()
        self.thread = Thread(target=self.run, daemon=True)
        self.thread.start()

    def submit(self, path):
        path = Path(path)

        if (
            not self.allowed()
            or path.parent != self.folder
            or not self.allowed_filename(path.name)
            or not is_eligible_download(path.name)
            or not self.thread
            or not self.thread.is_alive()
        ):
            return False

        try:
            self.queue.put_nowait(path.name)
            return True
        except Full:
            return False

    def run(self):
        while self.allowed():
            try:
                filename = self.queue.get(timeout=0.5)
            except Empty:
                continue

            try:
                if self.stop_event.wait(0.5):
                    continue

                data = read_safe_file(
                    self.folder,
                    filename,
                    lambda: self.allowed() and self.allowed_filename(filename),
                )

                if not data or not self.allowed():
                    continue

                analysis = analyse_file(filename, data)

                result = {
                    key: analysis[key]
                    for key in (
                        "filename",
                        "risk_score",
                        "risk_level",
                        "sha256",
                        "indicators",
                    )
                }

                result["timestamp"] = datetime.now(
                    timezone.utc
                ).isoformat()

                result["demonstration"] = True

                with self.lock:
                    if self.allowed():
                        self.results.append(result)

            except Exception:
                continue

            finally:
                self.queue.task_done()

    def get_results(self):
        with self.lock:
            return list(self.results)

    def stop(self):
        self.stop_event.set()

        if self.thread:
            self.thread.join(timeout=5)

        while True:
            try:
                self.queue.get_nowait()
                self.queue.task_done()
            except Empty:
                break
