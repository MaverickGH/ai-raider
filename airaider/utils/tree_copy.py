"""Copy a directory tree, sharing the file contents where the disk can clone files.

APFS on macOS, and Btrfs and XFS on Linux, can make a second file that takes no space
until one of the two is changed. Everywhere else the contents are copied.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import os
import shutil
import stat
import sys
from functools import cache
from typing import TYPE_CHECKING, Any, cast


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from pathlib import Path

    #: Whether to leave out an entry, given its path below the source as ``a/b``.
    Skip = Callable[[os.DirEntry[str], str], bool]


_CLONE_NOFOLLOW = 0x0001
_CLONE_NOOWNERCOPY = 0x0002
_FICLONE = 0x40049409
_CURRENT_DIRECTORY = -2
# No permission, or a link where a file or directory was a moment ago.
_NOT_READ = frozenset({errno.EACCES, errno.EPERM, errno.ELOOP, errno.ENOTDIR})


def clone_file(source: str, target: str, *, within: int | None = None) -> bool:
    """Make *target*, which must not exist, share the contents of *source*, if possible.

    *source* is not followed if it is a link. It is looked up in the open directory *within*.
    """
    # Through a variable, so that type checkers read both branches.
    platform: str = sys.platform
    if platform == "darwin":
        return _clone(source, target, within)
    if platform == "linux":
        return _reflink(source, target, within)
    return False


def _clone(source: str, target: str, within: int | None) -> bool:
    function = _clonefileat()
    place = _CURRENT_DIRECTORY if within is None else within
    flags = _CLONE_NOFOLLOW | _CLONE_NOOWNERCOPY
    names = os.fsencode(source), os.fsencode(target)
    return function is not None and not function(
        place, names[0], _CURRENT_DIRECTORY, names[1], flags
    )


@cache
def _clonefileat() -> Any:
    function = getattr(ctypes.CDLL(None, use_errno=True), "clonefileat", None)
    if function is not None:
        text, number = ctypes.c_char_p, ctypes.c_int
        function.argtypes = [number, text, number, text, ctypes.c_uint32]
    return function


def _reflink(source: str, target: str, within: int | None) -> bool:
    import fcntl  # noqa: PLC0415

    try:
        old = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=within)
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
        shutil.copystat(cast("Any", old), target)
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


def _open_directory(source: Path, prefix: str) -> int | None:
    """An open directory below *source*, reached without following a link.

    Something else can work in the source, such as the agents of a live scan, and swap a
    directory for a link. ``None`` where Python cannot look up names in an open directory.
    """
    if os.open not in os.supports_dir_fd or os.scandir not in os.supports_fd:
        return None
    flags = os.O_RDONLY | os.O_DIRECTORY
    handle = os.open(source, flags)
    try:
        for part in prefix.split("/")[:-1]:
            following = os.open(part, flags | os.O_NOFOLLOW, dir_fd=handle)
            os.close(handle)
            handle = following
    except OSError:
        os.close(handle)
        raise
    return handle


def _copy_entry(
    entry: os.DirEntry[str], handle: int | None, destination: str, *, clone: bool
) -> None:
    """Copy one file or link; *handle* is its open directory."""
    name = entry.path if handle is None else entry.name
    if entry.is_symlink():
        os.symlink(os.readlink(name, dir_fd=handle), destination)  # noqa: PTH211
        return
    if clone and clone_file(name, destination, within=handle):
        return
    if handle is None:
        shutil.copy2(name, destination, follow_symlinks=False)
        return
    old = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=handle)
    with os.fdopen(old, "rb") as stream:
        if not stat.S_ISREG(os.fstat(old).st_mode):
            raise OSError(errno.ELOOP, "was replaced", name)
        with open(destination, "xb") as target:  # noqa: PTH123
            shutil.copyfileobj(stream, target, 1024 * 1024)
        shutil.copystat(cast("Any", old), destination)


def copy_tree(source: Path, target: Path, skip: Skip, *, clone: bool) -> list[str]:
    """Copy *source* to *target*, which must not exist; returns what could not be read.

    Links are copied as links. Files that disappear meanwhile are left out silently: a
    project may be in use while it is scanned. A directory or file that becomes a link
    meanwhile counts as unreadable. A full disk and the like raise ``OSError``.
    """
    unreadable: list[str] = []
    # Permissions of directories come last, or read-only ones could not be filled.
    finished: list[tuple[str, os.stat_result]] = []
    pending = [(str(target), "")]
    while pending:
        copy, prefix = pending.pop()
        os.mkdir(copy, 0o700)  # noqa: PTH102
        handle = None
        try:
            handle = _open_directory(source, prefix)
            place = f"{source}{os.sep}{prefix}" if handle is None else handle
            finished.append((copy, os.stat(place)))  # noqa: PTH116
            with os.scandir(place) as listing:
                entries = cast("list[os.DirEntry[str]]", list(listing))
            for entry in entries:
                name = f"{prefix}{entry.name}"
                if skip(entry, name):
                    continue
                destination = f"{copy}{os.sep}{entry.name}"
                if entry.is_dir(follow_symlinks=False):
                    pending.append((destination, f"{name}/"))
                elif not _copied(entry, handle, destination, clone=clone):
                    unreadable.append(name)
        except FileNotFoundError:
            continue
        except OSError as exc:
            if exc.errno not in _NOT_READ:
                raise
            unreadable.append(prefix.rstrip("/") or ".")
        finally:
            if handle is not None:
                os.close(handle)
    for copy, info in reversed(finished):
        with contextlib.suppress(OSError):
            os.chmod(copy, stat.S_IMODE(info.st_mode))  # noqa: PTH101
            os.utime(copy, ns=(info.st_atime_ns, info.st_mtime_ns))
    return unreadable


def _copied(entry: os.DirEntry[str], handle: int | None, destination: str, *, clone: bool) -> bool:
    """Whether the entry could be read; also ``True`` if it is gone."""
    try:
        _copy_entry(entry, handle, destination, clone=clone)
    except FileNotFoundError:
        return True
    except OSError as exc:
        if exc.errno not in _NOT_READ:
            raise
        with contextlib.suppress(OSError):
            os.unlink(destination)  # noqa: PTH108
        return False
    return True


def clone_tree(source: Path, target: Path) -> bool:
    """Make *target*, which must not exist, a clone of the whole directory *source*."""
    platform: str = sys.platform
    if platform == "darwin":
        # One call for all files, which is much faster than one for each.
        return _clone(str(source), str(target), None)
    try:
        return copy_tree(source, target, lambda *_: False, clone=True) == []
    except OSError:
        return False


__all__ = ["can_clone", "clone_file", "clone_tree", "copy_tree", "sizes"]
