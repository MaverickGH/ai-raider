"""Text from a model or a target must neither break the reports nor drive the terminal."""

from __future__ import annotations

import argparse
import io
import json
from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock

import pytest
from rich.console import Console
from rich.panel import Panel

from airaider.interface import cli
from airaider.interface.utils import format_vulnerability_report
from airaider.report.state import ReportState, get_global_report_state, set_global_report_state
from airaider.utils.surrogates import replace_surrogates, writable


if TYPE_CHECKING:
    from pathlib import Path


HALF = "\ud83d"
EVIL = "x\x1b[2J\x1b]52;c;ZXZpbA==\x07\x1b[8m\x9b2Jy"


def test_half_a_character_does_not_stop_the_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = ReportState("run")
    state.set_scan_config({"targets": [], "user_instructions": f"go {HALF}"})
    first = state.add_vulnerability_report(title=f"a{HALF}", severity="high", evidence=HALF)
    second = state.add_vulnerability_report(
        title="b", severity="low", code_locations=[{"file": "a.py", "snippet": HALF}]
    )
    state.update_vulnerability_report(first, {"impact": HALF}, update_reason=HALF)
    state.delete_vulnerability_report(second, delete_reason=HALF)
    state.update_scan_final_fields(HALF, "b", "c", "d")

    run_dir = tmp_path / "ai-raider_runs" / "run"
    assert json.loads((run_dir / "run.json").read_text("utf-8"))["status"] == "completed"
    [report] = json.loads((run_dir / "vulnerabilities.json").read_text("utf-8"))
    assert report["title"] == "a\ufffd"
    assert report["evidence"] == report["impact"] == "\ufffd"
    for name in ("report.html", "penetration_test_report.md", "findings.sarif"):
        assert (run_dir / name).read_text("utf-8")


def test_whole_characters_are_kept() -> None:
    assert replace_surrogates("\ud83d\ude00 ok") == "\U0001f600 ok"
    assert writable({"a": ["ü", 1, None, HALF]}) == {"a": ["ü", 1, None, "\ufffd"]}


def _fill(value: Any) -> dict[str, Any]:
    text = ("title", "severity", "target", "endpoint", "method", "cve", "description", "impact")
    more = ("technical_analysis", "poc_description", "poc_script_code", "remediation_steps")
    location = dict.fromkeys(("file", "label", "snippet", "fix_before", "fix_after"), value)
    return {
        **dict.fromkeys((*text, *more), value),
        "code_locations": [{**location, "start_line": 1}],
        "cvss_breakdown": {"attack_vector": value, "scope": value},
        "dependency_metadata": {
            "contextual_cvss_vector": value,
            "contextual_cvss_reasoning": value,
        },
    }


@pytest.mark.parametrize("terminal", [True, False])
def test_a_finding_cannot_control_the_terminal(terminal: bool) -> None:
    screen = io.StringIO()
    console = Console(file=screen, force_terminal=terminal, width=200)
    console.print(Panel(format_vulnerability_report(_fill(EVIL))))
    output = screen.getvalue()
    for sequence in ("\x1b[2J", "\x1b]52", "\x1b[8m", "\x07", "\x9b"):
        assert sequence not in output
    assert "\\x1b[2J" in output


def test_line_breaks_stay_in_prose_and_code_only() -> None:
    text = format_vulnerability_report(_fill("one\n\ttwo")).plain
    assert "Description\none\n\ttwo" in text
    assert "Title: one\\x0a\\x09two" in text


async def test_the_headless_console_shows_no_control_codes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The panels of a whole run: a finding, its withdrawal, the summary, an error."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli.atexit, "register", lambda *_a: None)
    monkeypatch.setattr(cli.signal, "signal", lambda *_a: None)
    monkeypatch.setattr(cli, "_resolve_sandbox_image", lambda: "image")
    monkeypatch.setattr(cli.session_manager, "cleanup", AsyncMock())

    async def scan(**_kwargs: Any) -> None:
        state = get_global_report_state()
        assert state is not None
        report = state.add_vulnerability_report(title=EVIL, severity="low", description=EVIL)
        state.delete_vulnerability_report(
            report, delete_reason=EVIL, deleted_by_agent_id="a", deleted_by_agent_name=EVIL
        )
        state.update_scan_final_fields(EVIL, "b", "c", "d")
        raise RuntimeError(EVIL)

    monkeypatch.setattr(cli, "run_airaider_scan", scan)
    args = argparse.Namespace(run_name="run", targets_info=[], instruction="")
    with pytest.raises(RuntimeError):
        await cli.run_cli(args)
    set_global_report_state(None)  # type: ignore[arg-type]

    output = capsys.readouterr().out
    assert "Error during penetration test" in output
    for sequence in ("\x1b[2J", "\x1b]52", "\x1b[8m", "\x07", "\x9b"):
        assert sequence not in output
