"""Notice when ``ai-raider_runs`` is no longer the directory that scans of this user wrote.

In a live checkout the agents can replace a link to the runs directory, or rename one of its
parents, and put forged runs in its place. ``--resume`` would then mount directories and
read files that the forged record names. So every scan notes its runs directory and its
name in ``~/.ai-raider/runs-dirs.json``, before the sandbox starts.

The device number of an external disk changes when it is connected again. So a random
identifier is kept in the runs directory too. The sandbox never sees that directory.

For runs that worked in a copy of the checkout, the entry also lists the user's files that
were placed in the sandbox. ``--resume`` places exactly these again without asking.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Any

from airaider.core.paths import run_record_path, runs_base_dir
from airaider.core.run_files import read_text, write_text
from airaider.utils.file_lock import file_lock
from airaider.utils.git_command import run_git
from airaider.utils.secret_files import write_secret_text


logger = logging.getLogger(__name__)

IDENTIFIER_NAME = ".id"


def registry_path() -> Path:
    return Path.home() / ".ai-raider" / "runs-dirs.json"


def record_run(
    run_name: str, *, copy_files: list[dict[str, str]] | None = None, resumed: bool = False
) -> list[str]:
    """Note the run that starts now; returns warnings. Raises ``OSError`` when it cannot.

    *copy_files* are the workspace files of a run in a copy, ``None`` in a live checkout. A
    run that was live once, or whose start is unknown, stays without them when resumed.
    """
    base = _base()
    path = registry_path()
    with file_lock(path.with_suffix(".lock")):
        entries = _load()
        entry = entries.get(str(base))
        present = _run_names(base) - {run_name}
        warnings: list[str] = []
        copies: dict[str, Any] = {}
        if entry is None:
            # Runs of earlier versions. No agent of this scan is at work yet.
            shipped = _tracked_by_git(base, present)
            names = present - shipped
            if shipped:
                warnings.append(
                    f"WARNING: Git tracks these runs in {base}, so they came with the project and "
                    f"are not taken for yours: {json.dumps(sorted(shipped)[:10])[1:-1]}"
                )
        elif _matches(entry, base):
            names = set(entry["runs"])
            copies = _copies(entry)
        else:
            names = set()
            if present:
                warnings.append(
                    f"WARNING: {base} is not the directory your earlier scans used. The other runs "
                    f"in it cannot be resumed: {json.dumps(sorted(present)[:10])[1:-1]}"
                )
        earlier = copies.pop(run_name, None)
        if copy_files is not None and (earlier is not None or not resumed):
            files = {(item["source_path"], item["workspace_path"]) for item in copy_files}
            copies[run_name] = sorted({*files, *(_pairs(earlier) if resumed else ())})
        identifier = _identifier(base)
        if not identifier:
            identifier = secrets.token_hex(16)
            write_text(base / IDENTIFIER_NAME, identifier)
        info = base.stat()
        entries[str(base)] = {
            "device": info.st_dev,
            "inode": info.st_ino,
            "id": identifier,
            "runs": sorted({*names, run_name}),
            "copies": copies,
        }
        write_secret_text(path, json.dumps(entries, indent=2))
    return warnings


def run_problem(run_dir: Path) -> str | None:
    """Why the run in *run_dir* may not be one of this user, or ``None``.

    ``None`` also when nothing is known: runs of earlier versions, unless Git tracks them, or
    a directory elsewhere that the user named by its path.
    """
    base = _base()
    try:
        if not run_dir.parent.samefile(base):
            return None
    except OSError:
        return None
    entry = _load().get(str(base))
    if entry is None:
        if not _tracked_by_git(base, {run_dir.name}):
            return None
        return (
            f"Git tracks the run {json.dumps(run_dir.name)}, so it came with the project. Its "
            "content can be forged. If it is yours, take it out of the index with "
            "'git rm -r --cached'"
        )
    if not _matches(entry, base):
        problem = (
            f"{base} is not the directory your scans used. Something replaced it, possibly the "
            "agents of a scan with --live-checkout"
        )
    elif run_dir.name not in entry["runs"]:
        problem = (
            f"no scan of yours on this machine started the run {json.dumps(run_dir.name)} in {base}"
        )
    else:
        return None
    return (
        f"{problem}. Its content can be forged. If you put it there yourself, delete the entry "
        f"{base} from {registry_path()}"
    )


def placed_files(run_dir: Path) -> set[tuple[str, str]]:
    """The (source, workspace path) pairs that the run in *run_dir* may place again unasked."""
    base = _base()
    try:
        if not run_dir.parent.samefile(base):
            return set()
    except OSError:
        return set()
    entry = _load().get(str(base))
    if entry is None or run_dir.name not in entry["runs"] or not _matches(entry, base):
        return set()
    return _pairs(_copies(entry).get(run_dir.name))


def warn_about_run(run_dir: Path) -> None:
    if problem := run_problem(run_dir):
        sys.stderr.write(f"WARNING: {problem}\n")


def _copies(entry: dict[str, Any]) -> dict[str, Any]:
    # Earlier versions wrote entries without it.
    copies = entry.get("copies")
    return dict(copies) if isinstance(copies, dict) else {}


def _pairs(files: Any) -> set[tuple[str, str]]:
    return {
        (item[0], item[1])
        for item in (files if isinstance(files, list) else ())
        if isinstance(item, list) and len(item) == 2 and all(isinstance(part, str) for part in item)
    }


def _base() -> Path:
    return Path(os.path.abspath(runs_base_dir()))  # noqa: PTH100 - links must stay


def _run_names(base: Path) -> set[str]:
    with contextlib.suppress(OSError):
        return {child.name for child in base.iterdir() if run_record_path(child).is_file()}
    return set()


def _tracked_by_git(base: Path, names: set[str]) -> set[str]:
    """Those of the runs *names* that have a file in the index of a repository around *base*."""
    if not names or not base.is_dir():
        return set()
    real = base.resolve()
    if not any((place / ".git").exists() for place in (real, *real.parents)):
        return set()
    try:
        result = run_git(base, "ls-files", "-z", env={"LC_ALL": "C"})
    except FileNotFoundError:
        # Without Git nobody cloned this directory.
        return set()
    except (OSError, subprocess.SubprocessError):
        return names
    if result.returncode != 0:
        # Any other failure says nothing about the runs.
        return set() if b"not a git repository" in result.stderr else names
    tracked = {os.fsdecode(path).split("/", 1)[0] for path in result.stdout.split(b"\0") if path}
    return names & tracked


def _identifier(base: Path) -> str:
    with contextlib.suppress(OSError, ValueError):
        return read_text(base / IDENTIFIER_NAME).strip()
    return ""


def _matches(entry: dict[str, Any], base: Path) -> bool:
    if entry["id"] == _identifier(base):
        return True
    try:
        info = base.stat()
    except OSError:
        return False
    return (info.st_dev, info.st_ino) == (entry["device"], entry["inode"])


def _load() -> dict[str, dict[str, Any]]:
    try:
        data = json.loads(registry_path().read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        logger.warning("%s cannot be read: %s", registry_path(), exc)
        return {}
    return {
        str(path): entry
        for path, entry in (data.items() if isinstance(data, dict) else ())
        if isinstance(entry, dict)
        and isinstance(entry.get("id"), str)
        and entry["id"]
        and isinstance(entry.get("runs"), list)
        and {"device", "inode"} <= entry.keys()
    }


__all__ = [
    "IDENTIFIER_NAME",
    "placed_files",
    "record_run",
    "registry_path",
    "run_problem",
    "warn_about_run",
]
