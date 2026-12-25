"""Files of a run, written and read without following links.

The runs directory often lies in the scanned directory, and code in the sandbox may have
written there. A link planted at a file name would send a report, or text an agent chose,
to any file of the user. So the host uses these functions for everything it keeps in a run:

    make_dir(path)                 create a directory and its parents
    write_text(path, text)         replace a file in one step, readable by its owner only
    write_bytes(path, data)
    open_append(path)              a binary file object at the end of the file
    move(source, target)           rename a file
    remove(path)                   delete a file; no error when it is missing
    read_text(path)                FileNotFoundError when it is missing
    read_bytes(path)
    checked(path)                  the same path, for a library that opens it itself

They take ordinary paths. Below the runs directory no component may be a link, and only
regular files are opened; otherwise they raise :class:`UnsafePathError`, an ``OSError``.
:func:`pin_runs_dir`, called before a sandbox starts, keeps the runs directory open, so
that nobody can put another directory in its place, or in place of a parent, later.
"""

from __future__ import annotations

import contextlib
import errno
import os
import secrets
import stat
import sys
from pathlib import Path
from typing import IO, TYPE_CHECKING

from airaider.core.paths import RUNS_DIR_NAME, remember_runs_base, runs_base_dir


if TYPE_CHECKING:
    from collections.abc import Iterator


_MODE = 0o600
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_READ = os.O_RDONLY | _NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
_DIRECTORY = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
# Windows has no handles to directories. There every component is checked before the use.
_HANDLES = {os.open, os.mkdir, os.rename, os.stat, os.unlink} <= os.supports_dir_fd

_roots: set[Path] = set()
_pinned: tuple[Path, int] | None = None


class UnsafePathError(OSError):
    """A link or a special file where a run keeps a file or directory."""

    def __init__(self, path: Path, what: str) -> None:
        super().__init__(errno.ELOOP, f"refusing {what} in a run directory", str(path))


def pin_runs_dir() -> None:
    """Create the runs directory and hold on to it for the rest of the process."""
    global _pinned
    path = _absolute(runs_base_dir())
    path.mkdir(parents=True, exist_ok=True)
    if not _HANDLES:
        return
    handle = os.open(path, _DIRECTORY)
    previous, _pinned = _pinned, (path, handle)
    if previous is not None:
        os.close(previous[1])
    remember_runs_base(path)


def unpin_runs_dir() -> None:
    """Forget the pinned directory, for a process that goes on to another working directory."""
    global _pinned  # noqa: PLW0603
    if _pinned is not None:
        os.close(_pinned[1])
    _pinned = None
    remember_runs_base(None)


def replaced_runs_dir() -> tuple[Path, Path | None] | None:
    """The name of the pinned directory and where it is now, if the name leads elsewhere."""
    if _pinned is None:
        return None
    path, handle = _pinned
    with contextlib.suppress(OSError):
        if os.path.samestat(os.fstat(handle), path.stat()):
            return None
    return path, _path_of(handle)


def _path_of(handle: int) -> Path | None:
    platform: str = sys.platform
    with contextlib.suppress(OSError, ValueError):
        if platform == "darwin":
            import fcntl  # noqa: PLC0415

            found = fcntl.fcntl(handle, 50, b"\0" * 1024)  # F_GETPATH
            return Path(os.fsdecode(found.split(b"\0", 1)[0]))
        if platform == "linux":
            return Path(f"/proc/self/fd/{handle}").readlink()
    return None


def add_root(directory: Path) -> Path:
    """Protect a run directory that the user named by a path. Returns the path to use."""
    root = _absolute(directory)
    if RUNS_DIR_NAME not in root.parts:
        # The user may name it through a link. What lies below may not contain one.
        root = root.resolve()
        _roots.add(root)
    return root


def in_run_directory(path: Path) -> bool:
    absolute = _absolute(path)
    return RUNS_DIR_NAME in absolute.parts[:-1] or any(r in absolute.parents for r in _roots)


# --- writing ------------------------------------------------------------------------


def make_dir(path: Path) -> Path:
    base, parts = _split(path)
    with _directory(base, parts, create=True):
        return path


def write_text(path: Path, text: str) -> None:
    write_bytes(path, text.encode("utf-8"))


def write_bytes(path: Path, data: bytes) -> None:
    with _parent(path, create=True) as (at, name):
        temporary = f".{name}.{secrets.token_hex(8)}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | getattr(os, "O_BINARY", 0)
        handle = os.open(at.name(temporary), flags, _MODE, dir_fd=at.handle)
        try:
            with os.fdopen(handle, "wb") as file:
                file.write(data)
            # Renaming replaces a link at the target; it does not follow it.
            at.replace(temporary, at, name)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(at.name(temporary), dir_fd=at.handle)
            raise


def open_append(path: Path) -> IO[bytes]:
    """Open *path* for appending, creating it for its owner only."""
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | _NOFOLLOW
    flags |= getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with _parent(path, create=True) as (at, name):
        handle = _open_regular(path, at, name, flags)
    if hasattr(os, "fchmod"):
        os.fchmod(handle, _MODE)
    return os.fdopen(handle, "ab")


def move(source: Path, target: Path) -> None:
    with _parent(source) as (old, name), _parent(target, create=True) as (new, new_name):
        old.replace(name, new, new_name)


def remove(path: Path) -> None:
    with contextlib.suppress(FileNotFoundError), _parent(path) as (at, name):
        os.unlink(at.name(name), dir_fd=at.handle)


# --- reading ------------------------------------------------------------------------


def read_bytes(path: Path) -> bytes:
    with _parent(path) as (at, name):
        handle = _open_regular(path, at, name, _READ)
    with os.fdopen(handle, "rb") as file:
        return file.read()


def read_text(path: Path) -> str:
    # Line ends as Path.read_text gives them.
    return read_bytes(path).decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")


def checked(path: Path) -> Path:
    """Raise when *path* is not safe now. The file may be missing, its directory may not."""
    base, parts = _split(path)
    with _directory(base, parts[:-1]) as at:
        with contextlib.suppress(FileNotFoundError):
            info = os.stat(at.name(parts[-1]), dir_fd=at.handle, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                raise UnsafePathError(path, "a link or special file")
        # The library uses the path, not the handle, so both must lead to the same place.
        if at.handle is not None and not os.path.samestat(os.fstat(at.handle), path.parent.stat()):
            raise UnsafePathError(path, "a replaced directory")
    return path


# --- helpers ------------------------------------------------------------------------


class _At:
    """A directory: an open handle, or its path where handles are not supported."""

    def __init__(self, path: Path, handle: int | None) -> None:
        self.path, self.handle = path, handle

    def name(self, entry: str) -> str:
        return entry if self.handle is not None else str(self.path / entry)

    def replace(self, name: str, target: _At, target_name: str) -> None:
        os.replace(
            self.name(name),
            target.name(target_name),
            src_dir_fd=self.handle,
            dst_dir_fd=target.handle,
        )


def _absolute(path: Path) -> Path:
    # Not resolve(): that would follow the links this module has to notice.
    return Path(os.path.abspath(path))  # noqa: PTH100


def _split(path: Path) -> tuple[Path, tuple[str, ...]]:
    """The directory that is taken as it is, and the components below it to check."""
    absolute = _absolute(path)
    roots = [root for root in _roots if root in absolute.parents or root == absolute]
    if roots:
        base = max(roots, key=lambda root: len(root.parts))
    elif RUNS_DIR_NAME in absolute.parts:
        index = len(absolute.parts) - 1 - absolute.parts[::-1].index(RUNS_DIR_NAME)
        base = Path(*absolute.parts[: index + 1])
    else:
        base = absolute.parent
    return base, absolute.relative_to(base).parts


@contextlib.contextmanager
def _parent(path: Path, *, create: bool = False) -> Iterator[tuple[_At, str]]:
    base, parts = _split(path)
    if not parts:
        raise IsADirectoryError(errno.EISDIR, "is a directory", str(path))
    with _directory(base, parts[:-1], create=create) as at:
        yield at, parts[-1]


@contextlib.contextmanager
def _directory(base: Path, parts: tuple[str, ...], *, create: bool = False) -> Iterator[_At]:
    if not _HANDLES:
        yield _At(_checked_directory(base, parts, create=create), None)
        return
    if _pinned is not None and _pinned[0] == base:
        handle = os.dup(_pinned[1])
    else:
        if create:
            base.mkdir(parents=True, exist_ok=True)
        handle = os.open(base, _DIRECTORY)
    path = base
    try:
        for part in parts:
            path /= part
            if create:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(part, dir_fd=handle)
            try:
                following = os.open(part, _DIRECTORY | _NOFOLLOW, dir_fd=handle)
            except FileNotFoundError:
                raise
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EMLINK):
                    raise UnsafePathError(path, "a link or file in place of a directory") from exc
                raise
            os.close(handle)
            handle = following
        yield _At(path, handle)
    finally:
        os.close(handle)


def _checked_directory(base: Path, parts: tuple[str, ...], *, create: bool) -> Path:
    path = base
    if create:
        path.mkdir(parents=True, exist_ok=True)
    for part in parts:
        path /= part
        if create:
            path.mkdir(exist_ok=True)
        if path.is_symlink() or path.is_junction() or not stat.S_ISDIR(path.lstat().st_mode):
            raise UnsafePathError(path, "a link or file in place of a directory")
    return path


def _open_regular(path: Path, at: _At, name: str, flags: int) -> int:
    if at.handle is None and (at.path / name).is_symlink():
        raise UnsafePathError(path, "a link")
    try:
        handle = os.open(at.name(name), flags, _MODE, dir_fd=at.handle)
    except OSError as exc:
        # A pipe without a reader answers ENXIO, a link ELOOP (EMLINK on FreeBSD).
        if exc.errno in (errno.ELOOP, errno.EMLINK, errno.ENXIO, errno.EOPNOTSUPP):
            raise UnsafePathError(path, "a link or special file") from exc
        raise
    if stat.S_ISREG(os.fstat(handle).st_mode):
        return handle
    os.close(handle)
    raise UnsafePathError(path, "a special file")


__all__ = [
    "UnsafePathError",
    "add_root",
    "checked",
    "in_run_directory",
    "make_dir",
    "move",
    "open_append",
    "pin_runs_dir",
    "read_bytes",
    "read_text",
    "remove",
    "replaced_runs_dir",
    "unpin_runs_dir",
    "write_bytes",
    "write_text",
]
