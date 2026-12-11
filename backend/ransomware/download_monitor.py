import os
from pathlib import Path

MAX_SIZE = 10 * 1024 * 1024

TEMP_EXTENSIONS = {
    ".crdownload",
    ".part",
    ".tmp",
    ".download"
}


def is_eligible_download(filename):

    path = Path(filename)

    if path.suffix.lower() in TEMP_EXTENSIONS:
        return False

    if path.name.startswith("."):
        return False

    return True

import time
import stat


def is_ready_for_analysis(file_path):

    path = Path(file_path)

    if not is_eligible_download(path.name):
        return False

    try:
        first = path.lstat()

        if not stat.S_ISREG(first.st_mode):
            return False

        if getattr(first, "st_file_attributes", 0) & 1024:
            return False

        if not 0 < first.st_size <= MAX_SIZE:
            return False

        time.sleep(2)

        second = path.lstat()

        return (
            first.st_size == second.st_size
            and first.st_mtime_ns == second.st_mtime_ns
            and first.st_ino == second.st_ino
            and stat.S_ISREG(second.st_mode)
            and not (getattr(second, "st_file_attributes", 0) & 1024)
        )

    except OSError:
        return False

from .file_analysis import analyse_file


def analyse_download(file_path):

    path = Path(file_path)

    if not is_ready_for_analysis(path):
        return None

    try:
        before = path.lstat()

        if not stat.S_ISREG(before.st_mode):
            return None

        if getattr(before, "st_file_attributes", 0) & 1024:
            return None

        with path.open("rb") as handle:
            opened = os.fstat(handle.fileno())

            if not stat.S_ISREG(opened.st_mode):
                return None

            if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
                return None

            data = handle.read(MAX_SIZE + 1)
            after = os.fstat(handle.fileno())

        if opened.st_size != after.st_size:
            return None

        if opened.st_mtime_ns != after.st_mtime_ns:
            return None

    except OSError:
        return None

    if not data or len(data) > MAX_SIZE:
        return None

    result = analyse_file(path.name, data)

    return {
        "filename": path.name,
        "risk_score": result["risk_score"],
        "risk_level": result["risk_level"],
        "sha256": result["sha256"],
        "indicators": result["indicators"]
    }
