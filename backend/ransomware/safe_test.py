
import time
from threading import Lock
from uuid import uuid4

from .live_monitor import SANDBOX, live_monitor

test_lock = Lock()


def run_safe_test(scenario):
    if scenario not in {"normal", "suspicious"}:
        raise ValueError("Invalid test scenario")

    if not test_lock.acquire(blocking=False):
        raise RuntimeError("A test is already running")

    try:
        with live_monitor.lifecycle_lock:
            if live_monitor.mode != "sandbox":
                raise RuntimeError("Safe tests require sandbox mode")

            if not live_monitor.is_running():
                raise RuntimeError("Start protection first")

            if (
                not SANDBOX.is_dir()
                or SANDBOX.is_symlink()
                or SANDBOX.is_junction()
            ):
                raise RuntimeError("Unsafe sandbox folder")

            prefix = "safe_test_" + uuid4().hex
            files = []
            count = 1 if scenario == "normal" else 5

            for i in range(count):
                file = SANDBOX / f"{prefix}_{i}.txt"

                with file.open("x", encoding="utf-8") as handle:
                    handle.write("Harmless CyberFirstAid test content")

                files.append(file)

            time.sleep(1)

            for file in files:
                with file.open("a", encoding="utf-8") as handle:
                    handle.write("\nSafe test modification")

            if scenario == "suspicious":
                time.sleep(1)

                for file in files[:3]:
                    file.rename(file.with_suffix(".demo_locked"))
                    time.sleep(0.5)

            return {
                "success": True,
                "scenario": scenario,
                "message": "Safe activity test completed",
                "files_created": count
            }

    finally:
        test_lock.release()
