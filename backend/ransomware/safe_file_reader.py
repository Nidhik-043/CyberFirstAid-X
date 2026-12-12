"""Bounded read-only Windows file access for local monitoring."""

import os
import stat
import ctypes
from ctypes import wintypes
from pathlib import Path

MAX_SIZE = 10 * 1024 * 1024


class FileInformation(ctypes.Structure):
    _fields_ = [
        ("attributes", wintypes.DWORD),
        ("created", wintypes.FILETIME),
        ("accessed", wintypes.FILETIME),
        ("modified", wintypes.FILETIME),
        ("volume", wintypes.DWORD),
        ("size_high", wintypes.DWORD),
        ("size_low", wintypes.DWORD),
        ("links", wintypes.DWORD),
        ("index_high", wintypes.DWORD),
        ("index_low", wintypes.DWORD),
    ]


def read_safe_file(folder, filename, authorized=lambda: False):
    if os.name != "nt" or not authorized():
        return None

    if (
        not filename
        or filename in {".", ".."}
        or Path(filename).name != filename
        or any(char in filename for char in '\\/:')
        or filename.endswith((" ", "."))
        or filename.startswith(".")
    ):
        return None

    try:
        folder = Path(folder).resolve(strict=True)
        candidate = folder / filename

        for part in (folder, *folder.parents):
            info = part.lstat()
            if getattr(info, "st_file_attributes", 0) & 1024:
                return None

        before = candidate.lstat()

        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or getattr(before, "st_file_attributes", 0) & 1024
            or not 0 < before.st_size <= MAX_SIZE
        ):
            return None

    except OSError:
        return None

    api = ctypes.WinDLL("kernel32", use_last_error=True)

    api.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
        wintypes.HANDLE,
    ]
    api.CreateFileW.restype = wintypes.HANDLE

    api.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(FileInformation)
    ]
    api.GetFileInformationByHandle.restype = wintypes.BOOL

    api.GetFinalPathNameByHandleW.argtypes = [
        wintypes.HANDLE, wintypes.LPWSTR,
        wintypes.DWORD, wintypes.DWORD,
    ]
    api.GetFinalPathNameByHandleW.restype = wintypes.DWORD

    api.ReadFile.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
    ]
    api.ReadFile.restype = wintypes.BOOL

    api.CloseHandle.argtypes = [wintypes.HANDLE]
    api.CloseHandle.restype = wintypes.BOOL

    handle = api.CreateFileW(
        str(candidate),
        0x80000000,
        1,
        None,
        3,
        0x00200000,
        None,
    )

    if handle in (None, ctypes.c_void_p(-1).value):
        return None

    try:
        opened = FileInformation()

        if not api.GetFileInformationByHandle(
            handle, ctypes.byref(opened)
        ):
            return None

        size = (opened.size_high << 32) | opened.size_low

        if (
            opened.attributes & (1024 | 16)
            or opened.links != 1
            or not 0 < size <= MAX_SIZE
        ):
            return None

        buffer = ctypes.create_unicode_buffer(32768)

        length = api.GetFinalPathNameByHandleW(
            handle, buffer, len(buffer), 0
        )

        if not 0 < length < len(buffer):
            return None

        actual = buffer.value

        if actual.startswith("\\\\?\\"):
            actual = actual[4:]

        if os.path.normcase(actual) != os.path.normcase(str(candidate)):
            return None

        if not authorized():
            return None

        chunks = []
        remaining = size

        while remaining:
            if not authorized():
                return None

            count = min(remaining, 65536)
            chunk = ctypes.create_string_buffer(count)
            received = wintypes.DWORD()

            if not api.ReadFile(
                handle, chunk, count,
                ctypes.byref(received), None
            ):
                return None

            if received.value == 0:
                return None

            chunks.append(chunk.raw[:received.value])
            remaining -= received.value

        after = FileInformation()

        if not api.GetFileInformationByHandle(
            handle, ctypes.byref(after)
        ):
            return None

        if (
            after.links != 1
            or opened.volume != after.volume
            or opened.index_high != after.index_high
            or opened.index_low != after.index_low
            or opened.size_high != after.size_high
            or opened.size_low != after.size_low
            or opened.attributes != after.attributes
            or opened.modified.dwLowDateTime != after.modified.dwLowDateTime
            or opened.modified.dwHighDateTime != after.modified.dwHighDateTime
            or not authorized()
        ):
            return None

        return b"".join(chunks)

    finally:
        api.CloseHandle(handle)
