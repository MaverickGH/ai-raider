"""Read and delete a disposable copy, whatever permissions the agents left in it.

A test suite, or an agent on purpose, can take all permissions from files and directories.
On macOS there are also access control lists, such as "deny delete", and flags that lock a
file. Links are never followed, so nothing outside of the copy is changed.
"""

from __future__ import annotations

import contextlib
import ctypes
import logging
import os
import shutil
import stat
import sys
from functools import cache
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


logger = logging.getLogger(__name__)

_ACL_TYPE_EXTENDED = 0x100
_FILESEC_ACL = 5
_REMOVE_ACL = 1


def make_readable(tree: Path) -> None:
    """Give the user the permissions that reading *tree* needs, where they are missing."""
    for path, is_directory in _walk(tree):
        needed = os.R_OK | (os.W_OK | os.X_OK if is_directory else 0)
        # A rule can deny the attributes alone.
        if not os.path.lexists(path) or not os.access(path, needed):
            _unlock(path)


def delete_tree(root: Path) -> bool:
    """Delete *root*; ``False`` if something is left. Never raises an ``Exception``."""
    for attempt in range(2):
        try:
            if attempt:
                for path, _ in _walk(root):
                    _unlock(path)
            shutil.rmtree(root, onexc=lambda *_: None)
        except Exception:
            logger.exception("deleting %s failed", root)
        if not os.path.lexists(root):
            return True
    logger.warning("the disposable copy %s could not be deleted completely", root)
    return False


def _walk(root: Path) -> Iterator[tuple[str, bool]]:
    """All files and directories, each before what is in it; the caller may unlock it first."""
    pending = [str(root)]
    if os.path.islink(root):  # noqa: PTH114
        return
    while pending:
        directory = pending.pop()
        yield directory, True
        try:
            with os.scandir(directory) as listing:
                entries = list(listing)
        except OSError:
            continue
        for entry in entries:
            with contextlib.suppress(OSError):
                if entry.is_dir(follow_symlinks=False):
                    pending.append(entry.path)
                elif not entry.is_symlink():
                    yield entry.path, False


def _unlock(path: str) -> None:
    # First, because a rule can also keep the attributes from being read.
    _clear_acl(path)
    if hasattr(os, "lchflags"):
        with contextlib.suppress(OSError):
            os.lchflags(path, 0)
    with contextlib.suppress(OSError):
        mode = os.lstat(path).st_mode
        if stat.S_ISLNK(mode):
            return
        wanted = stat.S_IMODE(mode) | (0o700 if stat.S_ISDIR(mode) else 0o600)
        follow = os.chmod not in os.supports_follow_symlinks
        os.chmod(path, wanted, follow_symlinks=follow)  # noqa: PTH101


def _clear_acl(path: str) -> None:
    library = _acl_library()
    if library is None:
        return
    name = os.fsencode(path)
    empty = library.acl_init(1)
    failed = library.acl_set_link_np(name, _ACL_TYPE_EXTENDED, empty)
    library.acl_free(empty)
    if failed:
        # That call reads the attributes first, which a rule can deny. This one does not, but
        # it follows links; the listing in _walk said that this is none.
        security = library.filesec_init()
        library.filesec_set_property(security, _FILESEC_ACL, _REMOVE_ACL)
        library.chmodx_np(name, security)
        library.filesec_free(security)


@cache
def _acl_library() -> Any:
    platform: str = sys.platform
    if platform != "darwin":
        return None
    library = ctypes.CDLL(None)
    text, number, pointer = ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p
    library.acl_init.restype = library.filesec_init.restype = pointer
    library.acl_init.argtypes = [number]
    library.acl_set_link_np.argtypes = [text, number, pointer]
    library.acl_free.argtypes = library.filesec_free.argtypes = [pointer]
    library.filesec_set_property.argtypes = [pointer, number, pointer]
    library.chmodx_np.argtypes = [text, pointer]
    return library


__all__ = ["delete_tree", "make_readable"]
