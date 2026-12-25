"""Where the disposable copy of a target goes, and what happens to it after a crash.

A copy takes almost no space where files can be cloned, which needs the disk of the
target. So that comes first, and the temporary directory second. A record in
``~/.ai-raider/checkout-copies`` names every copy in use and is locked by its scan. When
a scan was killed, the next one finds the record unlocked and deletes the copy.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import shlex
import shutil
import stat
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from airaider.interface.triage_guard import within
from airaider.utils.file_lock import try_lock
from airaider.utils.tree_copy import can_clone, sizes


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from airaider.utils.tree_copy import Skip


logger = logging.getLogger(__name__)

PREFIX = "ai-raider-checkout-"
# Left free beside a copy that shares nothing, up to the size of the copy.
_RESERVE = 1024**3
_LOCK_TIMEOUT = 10.0


@dataclass
class Place:
    """A new private directory for one copy."""

    root: Path
    clones: bool
    record: Path | None = None
    lock: int | None = None

    def release(self) -> None:
        """Forget the record, once the directory is gone."""
        if self.record is not None:
            with contextlib.suppress(OSError):
                self.record.unlink(missing_ok=True)
        if self.lock is not None:
            os.close(self.lock)
        self.record = self.lock = None


def make_place(original: Path, reachable: list[Path], skip: Skip) -> Place:
    """Make a directory where a copy of *original* fits, outside of all *reachable* ones.

    Raises ``ValueError`` when there is none; its text says how much space is missing.
    """
    problem = f"every place for it lies inside {original}; set TMPDIR to a directory outside"
    for parent in _candidates(original):
        if any(within(parent, directory) for directory in reachable):
            continue
        try:
            root = Path(tempfile.mkdtemp(prefix=PREFIX, dir=parent)).resolve()
        except OSError:
            continue
        place = Place(root, can_clone(root))
        try:
            shortage = _shortage(original, place, skip)
            if shortage is None:
                _remember(place, original)
                return place
        except BaseException:
            shutil.rmtree(root, ignore_errors=True)
            raise
        problem = shortage
        shutil.rmtree(root, ignore_errors=True)
    raise ValueError(problem)


def _candidates(original: Path) -> Iterator[Path]:
    temporary = Path(tempfile.gettempdir()).resolve()
    device = original.stat().st_dev
    if temporary.stat().st_dev == device:
        yield temporary
    # From the top, to stay out of the repository that may surround the target.
    for parent in reversed(original.parents):
        info = parent.stat()
        shared = info.st_mode & stat.S_IWOTH and not info.st_mode & stat.S_ISVTX
        own = not hasattr(os, "geteuid") or info.st_uid == os.geteuid()
        if info.st_dev == device and own and not shared and os.access(parent, os.W_OK):
            yield parent
            break
    yield temporary


def _shortage(original: Path, place: Place, skip: Skip) -> str | None:
    device = place.root.stat().st_dev if place.clones else None
    needed = sizes(original, skip, cloned_device=device)
    total, free = sum(needed.values()), shutil.disk_usage(place.root).free
    if total + min(total, _RESERVE) <= free:
        return None
    largest = sorted(needed.items(), key=lambda item: -item[1])[:3]
    names = ", ".join(
        f"{json.dumps(name, ensure_ascii=False)} {_gb(size)}" for name, size in largest
    )
    return (
        f"it needs {_gb(total)} and {place.root.parent} has {_gb(free)} free, of which up to 1 GB "
        f"is kept. Largest entries: {names}"
    )


def _gb(size: int) -> str:
    return f"{size / 1024**3:.1f} GB" if size >= 1024**3 / 10 else f"{size / 1024**2:.1f} MB"


# --- after a crash ------------------------------------------------------------------


def _records() -> Path:
    return Path.home() / ".ai-raider" / "checkout-copies"


def _remember(place: Place, original: Path) -> None:
    info = place.root.stat()
    data = {"root": str(place.root), "inode": info.st_ino, "original": str(original)}
    path = _records() / f"{place.root.name}.json"
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        handle = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as exc:
        # Only the cleanup after a crash depends on it.
        logger.warning("the copy %s is not recorded: %s", place.root, exc)
        return
    # Another scan that looks at the new record holds its lock for a moment. Without the lock
    # a later scan would take this copy for one that was left behind.
    deadline = time.monotonic() + _LOCK_TIMEOUT
    while not try_lock(handle):
        if time.monotonic() > deadline:
            logger.warning("the copy %s is not recorded: its record stays locked", place.root)
            os.close(handle)
            path.unlink(missing_ok=True)
            return
        time.sleep(0.02)
    place.record, place.lock = path, handle
    os.lseek(handle, 0, os.SEEK_SET)
    os.write(handle, json.dumps(data).encode())


def left_behind(root: Path, original: str) -> str:
    """The warning about a copy that is still on the disk."""
    return (
        f"WARNING: the copy of {original} could not be deleted completely. What is left can hold "
        "secrets such as .env. The next scan tries again. To delete it yourself, if needed as "
        f"administrator: rm -rf {shlex.quote(str(root))}"
    )


def remove_leftovers(remove: Callable[[Path], bool]) -> list[str]:
    """Delete the copies of scans that were killed; returns what to tell the user.

    A copy that cannot be deleted must not keep the next scan from starting.
    """
    messages = []
    try:
        paths = sorted(_records().glob(f"{PREFIX}*.json"))
    except OSError:
        return []
    for path in paths:
        try:
            handle = os.open(path, os.O_RDWR)
        except OSError:
            continue
        try:
            if try_lock(handle) and (message := _leftover(path, handle, remove)):
                messages.append(message)
        except Exception:
            logger.exception("the copy recorded in %s could not be deleted", path)
        finally:
            os.close(handle)
    return messages


def _leftover(path: Path, handle: int, remove: Callable[[Path], bool]) -> str | None:
    try:
        os.lseek(handle, 0, os.SEEK_SET)
        data = json.loads(os.read(handle, 65536))
        root, inode, original = Path(data["root"]), data["inode"], str(data["original"])
    except (OSError, ValueError, TypeError, KeyError):
        # Being written right now, unless it is old.
        if time.time() - path.stat().st_mtime > 24 * 3600:
            path.unlink(missing_ok=True)
        return None
    if not root.parent.is_dir():
        # Its disk is not connected.
        return None
    message = None
    named = root.name == path.stem and not root.is_symlink() and root.is_dir()
    if named and root.stat().st_ino == inode:
        if not remove(root):
            return left_behind(root, original)
        message = (
            f"Deleted the copy of {original} that an interrupted scan left behind. Edits its "
            "agents made there are lost."
        )
    path.unlink(missing_ok=True)
    return message


__all__ = ["PREFIX", "Place", "left_behind", "make_place", "remove_leftovers"]
