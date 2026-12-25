"""Locks between processes, held on an open file and gone when the process is."""

from __future__ import annotations

import contextlib
import os
import sys
import time
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


def try_lock(handle: int) -> bool:
    """Lock the open file *handle* until it is closed; ``False`` when another one has it."""
    platform: str = sys.platform
    try:
        if platform == "win32":
            import msvcrt  # noqa: PLC0415

            os.lseek(handle, 1 << 30, os.SEEK_SET)  # beyond the text, which stays readable
            msvcrt.locking(handle, msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined,unused-ignore]
        else:
            import fcntl  # noqa: PLC0415

            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


@contextlib.contextmanager
def file_lock(path: Path, *, timeout: float = 10) -> Iterator[None]:
    """Hold a lock on *path*, created when missing; ``TimeoutError`` if it stays taken."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline = time.monotonic() + timeout
        while not try_lock(handle):
            if time.monotonic() > deadline:
                raise TimeoutError(f"{path} is locked by another process")
            time.sleep(0.05)
        yield
    finally:
        os.close(handle)


__all__ = ["file_lock", "try_lock"]
