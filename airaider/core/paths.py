"""Run directory path helpers."""

from __future__ import annotations

import os
from pathlib import Path


RUNS_DIR_NAME = "ai-raider_runs"
RUNTIME_STATE_DIR_NAME = ".state"
RUN_RECORD_FILENAME = "run.json"


# The runs directory of the current scan, and the directory it was named from.
_remembered: tuple[Path, os.stat_result] | None = None


def run_dir_for(run_name: str, *, cwd: Path | None = None) -> Path:
    return runs_base_dir(cwd=cwd) / run_name


def runtime_state_dir(run_dir: Path) -> Path:
    return run_dir / RUNTIME_STATE_DIR_NAME


def run_record_path(run_dir: Path) -> Path:
    return run_dir / RUN_RECORD_FILENAME


def runs_base_dir(*, cwd: Path | None = None) -> Path:
    if cwd is not None:
        return cwd / RUNS_DIR_NAME
    # The name of the current directory can change while the scan runs in it.
    if _remembered is not None and os.path.samestat(_remembered[1], os.stat(".")):  # noqa: PTH116
        return _remembered[0]
    return Path.cwd() / RUNS_DIR_NAME


def remember_runs_base(path: Path | None) -> None:
    global _remembered  # noqa: PLW0603
    _remembered = (path, os.stat(".")) if path is not None else None  # noqa: PTH116


def latest_run_dir(*, cwd: Path | None = None) -> Path | None:
    base = runs_base_dir(cwd=cwd)
    if not base.is_dir():
        return None
    candidates = [
        child
        for child in base.iterdir()
        if not child.is_symlink() and run_record_path(child).is_file()
    ]
    if not candidates:
        return None
    # run.json is rewritten on status/end changes, so its mtime tracks activity
    # more reliably than the directory mtime (a live run sorts to the top).
    return max(candidates, key=lambda child: run_record_path(child).stat().st_mtime)
