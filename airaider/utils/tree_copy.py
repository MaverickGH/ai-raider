"""Copy a directory tree, sharing the file contents where the disk can clone files.

APFS on macOS, and Btrfs and XFS on Linux, can make a second file that takes no space
until one of the two is changed. Everywhere else the contents are copied.
"""

from __future__ import annotations

import contextlib
import ctypes
import os
import shutil
import stat
import sys
from functools import cache
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from pathlib import Path

    #: Whether to leave out an entry, given its path below the source as ``a/b``.
    Skip = Callable[[os.DirEntry[str], str], bool]


_CLONE_NOFOLLOW = 0x0001
_CLONE_NOOWNERCOPY = 0x0002
_FICLONE = 0x40049409


def clone_file(source: str, target: str) -> bool:
    """Make *target*, which must not exist, share the contents of *source*, if possible."""
    # Through a variable, so that type checkers read both branches.
    platform: str = sys.platform
    if platform == "darwin":
        clonefile = _clonefile()
        flags = _CLONE_NOFOLLOW | _CLONE_NOOWNERCOPY
        return clonefile is not None and not clonefile(
            os.fsencode(source), os.fsencode(target), flags
        )
    if platform == "linux":
        return _reflink(source, target)
    return False


@cache
def _clonefile() -> Any:
    function = getattr(ctypes.CDLL(None, use_errno=True), "clonefile", None)
    if function is not None:
        function.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32]
    return function


def _reflink(source: str, target: str) -> bool:
    import fcntl  # noqa: PLC0415

    try:
        old = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return False
    try:
        new = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            fcntl.ioctl(new, _FICLONE, old)
        except OSError:
            os.unlink(target)  # noqa: PTH108
            return False
        finally:
            os.close(new)
        shutil.copystat(source, target)
    except OSError:
        return False
    finally:
        os.close(old)
    return True


def can_clone(directory: Path) -> bool:
    """Whether files on the disk of *directory*, which must be writable, can be cloned."""
    first, second = directory / ".clone-1", directory / ".clone-2"
    try:
        first.write_bytes(b"x")
        return clone_file(str(first), str(second))
    except OSError:
        return False
    finally:
        for path in (first, second):
            with contextlib.suppress(OSError):
                path.unlink()


def _entries(source: Path, skip: Skip) -> Iterator[tuple[os.DirEntry[str], str]]:
    """Every entry that a copy holds, parents first; unreadable ones are left out."""
    pending = [(str(source), "")]
    while pending:
        directory, prefix = pending.pop()
        try:
            with os.scandir(directory) as listing:
                entries = list(listing)
        except OSError:
            continue
        for entry in entries:
            name = f"{prefix}{entry.name}"
            if skip(entry, name):
                continue
            yield entry, name
            if entry.is_dir(follow_symlinks=False):
                pending.append((entry.path, f"{name}/"))


def sizes(source: Path, skip: Skip, *, cloned_device: int | None) -> dict[str, int]:
    """Bytes a copy takes, by first path component. Files on *cloned_device* count as free."""
    totals: dict[str, int] = {}
    for entry, name in _entries(source, skip):
        with contextlib.suppress(OSError):
            info = entry.stat(follow_symlinks=False)
            if stat.S_ISREG(info.st_mode) and info.st_dev != cloned_device:
                top = name.split("/", 1)[0]
                totals[top] = totals.get(top, 0) + info.st_size
    return totals


def copy_tree(source: Path, target: Path, skip: Skip, *, clone: bool) -> list[str]:
    """Copy *source* to *target*, which must not exist; returns what could not be read.

    Links are copied as links. Files that disappear meanwhile are left out silently: a
    project may be in use while it is scanned. A full disk and the like raise ``OSError``.
    """
    unreadable: list[str] = []
    # Permissions of directories come last, or read-only ones could not be filled.
    finished: list[tuple[str, str]] = []
    pending = [(str(source), str(target), "")]
    while pending:
        directory, copy, prefix = pending.pop()
        os.mkdir(copy, 0o700)  # noqa: PTH102
        try:
            with os.scandir(directory) as listing:
                entries = list(listing)
        except FileNotFoundError:
            continue
        except PermissionError:
            unreadable.append(prefix.rstrip("/") or ".")
            continue
        finished.append((directory, copy))
        for entry in entries:
            name = f"{prefix}{entry.name}"
            if skip(entry, name):
                continue
            destination = f"{copy}{os.sep}{entry.name}"
            try:
                if entry.is_dir(follow_symlinks=False):
                    pending.append((entry.path, destination, f"{name}/"))
                elif not (clone and not entry.is_symlink() and clone_file(entry.path, destination)):
                    shutil.copy2(entry.path, destination, follow_symlinks=False)
            except FileNotFoundError:
                continue
            except PermissionError:
                unreadable.append(name)
                with contextlib.suppress(OSError):
                    os.unlink(destination)  # noqa: PTH108
    for directory, copy in reversed(finished):
        with contextlib.suppress(OSError):
            shutil.copystat(directory, copy)
    return unreadable


__all__ = ["can_clone", "clone_file", "copy_tree", "sizes"]
