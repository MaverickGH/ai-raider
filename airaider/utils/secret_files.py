from __future__ import annotations

import os
import tempfile
from pathlib import Path


SECRET_FILE_MODE = 0o600


def write_secret_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)

    # A name of its own for every writer: two processes may save the same file at once.
    # mkstemp creates the file with mode 0600.
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
    except BaseException as exc:
        _cleanup_tmp(tmp, exc)
        raise

    try:
        tmp.replace(path)
    except BaseException as exc:
        _cleanup_tmp(tmp, exc)
        raise


def make_private(path: Path) -> None:
    """Make sure *path* exists and only its owner can read it, before data goes into it."""
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT, SECRET_FILE_MODE))
    if path.is_file():
        path.chmod(SECRET_FILE_MODE)


def _cleanup_tmp(tmp: Path, cause: BaseException) -> None:
    """Delete the temporary secret file. A failed delete must not stay silent."""
    try:
        tmp.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        message = (
            f"could not store the secret, and the temporary file {tmp} "
            f"still holds it. Delete the file manually."
        )
        raise OSError(message) from cause
