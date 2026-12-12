"""Explicit local-owner authorization for read-only folder monitoring."""

import os
import stat
from collections import deque
from threading import Lock, BoundedSemaphore
from time import monotonic

from backend.database import engine, transaction
from backend.auth_models import UserAccount
from backend.auth_security import verify_password
from backend.auth_service import DUMMY_HASH
from pathlib import Path

from fastapi import HTTPException

from backend.dashboard_api import local_dashboard_allowed
from backend.request_authorization import current_principal


_password_attempts = deque()
_password_lock = Lock()
_password_slots = BoundedSemaphore(1)


def verify_monitoring_password(principal, password):
    if not isinstance(password, str) or not 1 <= len(password) <= 128:
        raise HTTPException(403, "Account password verification failed.")

    with _password_lock:
        now = monotonic()

        while _password_attempts and now - _password_attempts[0] >= 60:
            _password_attempts.popleft()

        if len(_password_attempts) >= 5:
            raise HTTPException(
                429, "Too many verification attempts. Wait one minute."
            )

        _password_attempts.append(now)

    if not _password_slots.acquire(blocking=False):
        raise HTTPException(429, "Password verification is busy. Try again.")

    try:
        with transaction(engine, write=False) as db:
            account = db.get(UserAccount, principal.identifier)

            stored_hash = (
                account.password_hash if account else DUMMY_HASH
            )

        valid = verify_password(password, stored_hash)

        with transaction(engine, write=False) as db:
            account = db.get(UserAccount, principal.identifier)

            if (
                not valid
                or account is None
                or not account.active
                or account.password_hash != stored_hash
            ):
                raise HTTPException(
                    403, "Account password verification failed."
                )
    finally:
        _password_slots.release()


def authorize_local_monitoring(request, account_password):
    principal = current_principal.get()

    if principal is None or principal.kind != "user":
        raise HTTPException(403, "Registered user required.")

    if os.getenv("CFA_LOCAL_FOLDER_MONITORING") != "1":
        raise HTTPException(403, "Local folder monitoring is disabled.")

    if not local_dashboard_allowed(request):
        raise HTTPException(403, "Local access required.")

    if request.headers.get("x-cfa-local-action") != "1":
        raise HTTPException(403, "Local action required.")

    if request.headers.get("origin") not in {
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    }:
        raise HTTPException(403, "Origin rejected.")

    verify_monitoring_password(principal, account_password)


def validate_monitoring_folder(mode, folder=None):
    home = Path.home().resolve(strict=True)

    if mode == "downloads":
        candidate = home / "Downloads"
    elif mode == "custom":
        if not isinstance(folder, str) or not folder.strip():
            raise ValueError("Select a folder first.")
        candidate = Path(folder)
    else:
        raise ValueError("Unsupported personal folder scope.")

    if not candidate.is_absolute() or ".." in candidate.parts:
        raise ValueError("A valid absolute folder path is required.")

    if candidate.anchor.startswith("\\\\"):
        raise ValueError("Network folders are not supported.")

    for part in (candidate, *candidate.parents):
        info = part.lstat()

        if (
            stat.S_ISLNK(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & 1024
        ):
            raise ValueError("Linked folders are not supported.")

    selected = candidate.resolve(strict=True)

    if not selected.is_dir():
        raise ValueError("A directory is required.")

    if selected == home or not selected.is_relative_to(home):
        raise ValueError("Folder must be inside your user directory.")

    relative = selected.relative_to(home)

    blocked = {
        "appdata", ".ssh", ".gnupg", ".aws", ".azure",
        ".kube", ".config", ".git", "credentials",
        "secrets", "passwords",
    }

    if any(
        part.casefold() in blocked or part.startswith(".")
        for part in relative.parts
    ):
        raise ValueError("Sensitive folders are not supported.")

    allowed_roots = [
        home / "Downloads",
        home / "CyberFirstAid-Demo",
    ]

    if not any(
        selected.is_relative_to(root)
        for root in allowed_roots
    ):
        raise ValueError("Select an approved personal folder.")

    return selected
