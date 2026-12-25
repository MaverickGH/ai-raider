"""The suite must never write run directories into the checkout it runs from."""

from __future__ import annotations

from pathlib import Path

import pytest

from airaider.core.paths import RUNS_DIR_NAME, latest_run_dir, run_dir_for, runs_base_dir
from airaider.report.state import (
    ReportState,
    get_global_report_state,
    set_global_report_state,
)


def _entries(base: Path) -> set[str]:
    return {child.name for child in base.iterdir()} if base.is_dir() else set()


def test_saving_a_run_without_chdir_leaves_the_checkout_alone() -> None:
    checkout_runs = Path.cwd() / RUNS_DIR_NAME
    before = _entries(checkout_runs)

    state = ReportState()
    state.save_run_data()

    run_dir = state.get_run_dir()
    assert (run_dir / "run.json").is_file()
    assert run_dir.parent == runs_base_dir()
    assert not run_dir.is_relative_to(Path.cwd())
    assert run_dir.name not in _entries(checkout_runs) - before
    assert latest_run_dir() == run_dir


def test_chdir_still_decides_where_runs_go(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)

    assert run_dir_for("mine") == tmp_path / RUNS_DIR_NAME / "mine"


def test_explicit_cwd_is_respected(tmp_path: Path) -> None:
    assert run_dir_for("mine", cwd=tmp_path) == tmp_path / RUNS_DIR_NAME / "mine"


@pytest.mark.parametrize("attempt", [1, 2])
def test_global_report_state_does_not_leak_between_tests(attempt: int) -> None:
    assert get_global_report_state() is None, f"leaked into attempt {attempt}"
    set_global_report_state(ReportState(run_name="leaky"))
