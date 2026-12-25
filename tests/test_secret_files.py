from __future__ import annotations

import json
import multiprocessing
import os
import stat
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import pytest

from airaider.utils.secret_files import SECRET_FILE_MODE, write_secret_text


posix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="POSIX permission bits are not modelled on Windows"
)


def test_content_round_trips(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "auth.json"
    payload = json.dumps({"token": "s3cret", "refresh": "r3fresh"})
    write_secret_text(target, payload)
    assert json.loads(target.read_text(encoding="utf-8"))["token"] == "s3cret"  # noqa: S105


@posix_only
def test_file_is_owner_only(tmp_path: Path) -> None:
    target = tmp_path / "auth.json"
    write_secret_text(target, "{}")
    assert stat.S_IMODE(target.stat().st_mode) == SECRET_FILE_MODE


@posix_only
def test_a_permissive_umask_cannot_widen_the_file(tmp_path: Path) -> None:
    previous = os.umask(0)
    try:
        target = tmp_path / "auth.json"
        write_secret_text(target, "{}")
        assert stat.S_IMODE(target.stat().st_mode) == SECRET_FILE_MODE
    finally:
        os.umask(previous)


def _save_often(path: str, number: int) -> list[str]:
    errors = []
    for _ in range(100):
        try:
            write_secret_text(Path(path), json.dumps({"k": str(number) * 20_000}))
            json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            errors.append(type(exc).__name__)
    return errors


def test_two_processes_can_save_the_same_file(tmp_path: Path) -> None:
    """With one shared temporary name, runs starting together broke each other's config."""
    target = tmp_path / "cli-config.json"
    with ProcessPoolExecutor(2, mp_context=multiprocessing.get_context("spawn")) as pool:
        jobs = [pool.submit(_save_often, str(target), number) for number in (1, 2)]
        assert [job.result() for job in jobs] == [[], []]
    assert [path.name for path in tmp_path.iterdir()] == [target.name]


def test_overwriting_an_existing_record_keeps_it_restricted(tmp_path: Path) -> None:
    target = tmp_path / "auth.json"
    write_secret_text(target, json.dumps({"v": 1}))
    write_secret_text(target, json.dumps({"v": 2}))
    assert json.loads(target.read_text(encoding="utf-8"))["v"] == 2
    if sys.platform != "win32":
        assert stat.S_IMODE(target.stat().st_mode) == SECRET_FILE_MODE
