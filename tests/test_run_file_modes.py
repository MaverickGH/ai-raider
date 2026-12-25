"""Everything a run writes is readable by its owner only."""

from __future__ import annotations

import logging
import os
import sys
from typing import TYPE_CHECKING

import pytest

from airaider.core.sessions import open_agent_session
from airaider.report.state import ReportState
from airaider.report.writer import write_executive_report
from airaider.telemetry.logging import setup_scan_logging


if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
async def test_run_files_are_private(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    before = os.umask(0o022)
    try:
        run_dir = tmp_path / "ai-raider_runs" / "run"
        teardown = setup_scan_logging(run_dir)
        logging.getLogger("airaider.test").info("line")
        state = ReportState("run")
        state.set_scan_config({"targets": []})
        state.add_vulnerability_report(title="a", severity="low")
        state.update_scan_final_fields("a", "b", "c", "d")
        session = open_agent_session("root", run_dir / ".state" / "agents.db")
        await session.add_items([{"role": "user", "content": "x"}])
        session.close()
        teardown()
        modes = {p.name: p.stat().st_mode & 0o777 for p in run_dir.rglob("*") if p.is_file()}
        write_executive_report(run_dir, "text")
        plain = (run_dir / "penetration_test_report.md").stat().st_mode & 0o777
    finally:
        os.umask(before)
    assert {"ai-raider.log", "agents.db", "report.html", "findings.sarif", "run.json"} <= set(modes)
    assert {name: oct(mode) for name, mode in modes.items() if mode != 0o600} == {}
    assert plain == 0o600
