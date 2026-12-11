from collections import deque
from queue import Queue, Empty, Full
from threading import Thread, Event, Lock
from datetime import datetime, timezone

from .download_monitor import analyse_download


class DownloadWorker:

    def __init__(self):
        self.queue = Queue(maxsize=30)
        self.results = deque(maxlen=50)
        self.lock = Lock()
        self.stop_event = Event()
        self.thread = None

    def start(self):
        if self.thread and self.thread.is_alive():
            return

        self.stop_event.clear()
        self.thread = Thread(target=self.run, daemon=True)
        self.thread.start()

    def submit(self, path):
        if self.stop_event.is_set():
            return False

        if not self.thread or not self.thread.is_alive():
            return False

        try:
            self.queue.put_nowait(path)
            return True
        except Full:
            return False

    def run(self):
        while not self.stop_event.is_set():
            try:
                path = self.queue.get(timeout=0.5)
            except Empty:
                continue

            try:
                result = analyse_download(path)

                if result and not self.stop_event.is_set():
                    result["timestamp"] = datetime.now(
                        timezone.utc
                    ).isoformat()

                    with self.lock:
                        self.results.append(result)

            except Exception:
                with self.lock:
                    self.results.append({
                        "filename": path.name,
                        "status": "Analysis failed"
                    })

            finally:
                self.queue.task_done()

    def get_results(self):
        with self.lock:
            return list(self.results)

    def stop(self):
        self.stop_event.set()

        if self.thread:
            self.thread.join()
            self.thread = None

        while True:
            try:
                self.queue.get_nowait()
                self.queue.task_done()
            except Empty:
                break


download_worker = DownloadWorker()
