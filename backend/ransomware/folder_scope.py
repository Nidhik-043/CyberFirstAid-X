import os
from pathlib import Path

SANDBOX = Path(os.environ["LOCALAPPDATA"]) / "CyberFirstAid-Sandbox"


def validate_folder(mode, folder=None):

    home = Path.home().resolve()

    if mode == "sandbox":
        path = SANDBOX

    elif mode == "downloads":
        path = home / "Downloads"

    elif mode == "custom":
        if not folder:
            raise ValueError("Select a folder first")

        path = Path(folder)

        if not path.is_absolute():
            raise ValueError("Enter an absolute folder path")

    else:
        raise ValueError("Invalid monitoring mode")

    if not path.is_dir():
        raise ValueError("Folder does not exist")

    for parent in (path, *path.parents):
        if parent.is_symlink() or parent.is_junction():
            raise ValueError("Linked folders are not supported")

    path = path.resolve(strict=True)

    if mode != "sandbox":

        if path == home or not path.is_relative_to(home):
            raise ValueError("Select a folder inside your user directory")

        blocked = [
            home / "AppData",
            home / ".ssh",
            home / ".gnupg"
        ]

        for restricted in blocked:
            if path.is_relative_to(restricted.resolve()):
                raise ValueError("Restricted folder")

    return path
