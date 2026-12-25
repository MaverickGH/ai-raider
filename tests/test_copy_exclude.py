"""What is missing in the disposable copy, and who gets to know it."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from airaider.core.inputs import build_root_task
from airaider.core.paths import run_dir_for
from airaider.interface import checkout_copy, scan_setup
from airaider.interface.cli_args import parse_arguments
from airaider.report.audit import AuditContext, coverage_blocks, engagement_blocks
from airaider.report.coverage import build_coverage_document
from airaider.report.i18n import set_report_lang
from airaider.report.standards import WSTG, catalog
from airaider.report.state import ReportState


if TYPE_CHECKING:
    import argparse


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "Project"
    for name in ("app.py", ".env", "data/x.pem", "data/raw/y.pem"):
        (directory / name).parent.mkdir(parents=True, exist_ok=True)
        (directory / name).write_text("SECRET\n", encoding="utf-8")
    monkeypatch.chdir(directory)
    return directory


def _prepare(monkeypatch: pytest.MonkeyPatch, *options: str) -> argparse.Namespace:
    monkeypatch.setattr(sys, "argv", ["ai-raider", "-t", ".", *options])
    args = parse_arguments()
    scan_setup.prepare_run(args)
    return args


def _names(args: argparse.Namespace) -> set[str]:
    copy = Path(args.local_sources[0]["source_path"])
    return {path.relative_to(copy).as_posix() for path in copy.rglob("*") if path.is_file()}


ALL = {"app.py", ".env", "data/x.pem", "data/raw/y.pem"}


@pytest.mark.parametrize(
    ("pattern", "missing"),
    [
        ("./.env", {".env"}),
        (".env", {".env"}),
        ("./data", {"data/x.pem", "data/raw/y.pem"}),
        ("data/", {"data/x.pem", "data/raw/y.pem"}),
        ("/data/x.pem", {"data/x.pem"}),
        ("data/../.env", {".env"}),
        ("{project}/.env", {".env"}),
        ("{link}/data/raw", {"data/raw/y.pem"}),
    ],
)
def test_all_ways_to_write_a_path_work(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pattern: str, missing: set[str]
) -> None:
    (tmp_path / "link").symlink_to(project)
    pattern = pattern.format(project=project, link=tmp_path / "link")
    assert _names(_prepare(monkeypatch, "-n", "--copy-exclude", pattern)) == ALL - missing


def test_case_counts_only_where_it_does_on_the_disk(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    options = ("-n", "--copy-exclude", ".ENV", "--copy-exclude", "DATA/*.PEM")
    if (project / ".ENV").exists():
        assert _names(_prepare(monkeypatch, *options)) == {"app.py"}
    else:
        with pytest.raises(ValueError, match="matches nothing"):
            _prepare(monkeypatch, *options)


def test_a_pattern_without_a_match_stops_a_headless_scan(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValueError, match=r'matches nothing for: "\.envv"') as stopped:
        _prepare(monkeypatch, "-n", "--copy-exclude", ".env", "--copy-exclude", ".envv")
    assert "The scan did not start" in str(stopped.value)
    assert checkout_copy._active == []

    args = _prepare(monkeypatch, "--copy-exclude", ".envv")
    assert any("WARNING" in note and ".envv" in note for note in args.notices)
    assert _names(args) == ALL
    assert project.is_dir()


@pytest.mark.usefixtures("project")
def test_a_pattern_inside_of_what_another_one_leaves_out_matches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    options = [part for name in ("data", "data/raw", "*.pem") for part in ("--copy-exclude", name)]
    assert _names(_prepare(monkeypatch, "-n", *options)) == {"app.py", ".env"}


def test_a_resumed_run_may_have_lost_what_it_left_out(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    args = _prepare(monkeypatch, "-n", "--copy-exclude", ".env")
    (run_dir_for(args.run_name) / ".state").mkdir(exist_ok=True)
    (run_dir_for(args.run_name) / ".state/agents.json").write_text("{}", encoding="utf-8")
    (project / ".env").unlink()
    monkeypatch.setattr(sys, "argv", ["ai-raider", "-n", "--resume", args.run_name])
    resumed = parse_arguments()
    capsys.readouterr()
    scan_setup.prepare_run(resumed)
    assert "matches nothing" in capsys.readouterr().out


@pytest.mark.usefixtures("project")
def test_live_mode_cannot_leave_anything_out(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit):
        _prepare(monkeypatch, "-n", "--live-checkout", "--copy-exclude", ".env")
    assert "Cannot combine --live-checkout with --copy-exclude" in capsys.readouterr().err
    monkeypatch.setenv("AIRAIDER_LIVE_CHECKOUT", "true")
    monkeypatch.setattr("airaider.config.loader._cached", None)
    with pytest.raises(ValueError, match="needs the disposable copy"):
        _prepare(monkeypatch, "-n", "--copy-exclude", ".env")


# --- who is told --------------------------------------------------------------------


@pytest.fixture
def scanned(project: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[argparse.Namespace, Path]:
    (project / "locked\n.py").write_text("x", encoding="utf-8")
    (project / "locked\n.py").chmod(0)
    args = _prepare(monkeypatch, "-n", "--copy-exclude", "data")
    return args, run_dir_for(args.run_name)


needs_modes = pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root reads all"
)


def _config(args: argparse.Namespace) -> dict[str, object]:
    return {"targets": args.targets_info, "local_sources": args.local_sources}


@needs_modes
def test_the_record_and_the_root_agent_name_what_is_missing(
    scanned: tuple[argparse.Namespace, Path],
) -> None:
    args, run_dir = scanned
    [part] = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))["not_tested"]
    assert part["unreadable"] == ["locked\n.py"]
    assert part["excluded"] == {"data": 1}
    task = build_root_task(_config(args))
    assert '"locked\\n.py"' in task
    assert 'left out by the user: ["data"]' in task
    assert "Never record them as covered" in task
    del args.local_sources[0]["not_tested"]
    assert "Missing From Your Copy" not in build_root_task(_config(args))


@needs_modes
@pytest.mark.parametrize("lang", ["en", "ru"])
def test_every_report_names_what_is_missing(
    scanned: tuple[argparse.Namespace, Path], lang: str
) -> None:
    args, run_dir = scanned
    set_report_lang(lang)
    state = ReportState(args.run_name)
    state.hydrate_from_run_dir()
    state.set_scan_config({**_config(args), "report_lang": lang})
    state.update_scan_final_fields("s", "m", "t", "r")
    state.save_run_data(mark_complete=True)
    for name in ("penetration_test_report.md", "report.html"):
        text = (run_dir / name).read_text(encoding="utf-8")
        assert "locked" in text, name
        assert "--copy-exclude" in text.replace("\\", ""), name
    sarif = json.loads((run_dir / "findings.sarif").read_text(encoding="utf-8"))
    [invocation] = sarif["runs"][0]["invocations"]
    notes = [note["message"]["text"] for note in invocation["toolExecutionNotifications"]]
    assert any("locked" in note for note in notes)
    # A part that a later one of the same run could read was still missing in the first.
    sources = [{key: value for key, value in args.local_sources[0].items() if key != "not_tested"}]
    state.set_scan_config({**_config(args), "local_sources": sources})
    assert len(state.run_record["not_tested"]) == 1


def test_no_category_is_tested_when_a_part_is_missing() -> None:
    tests = [test for test in catalog(WSTG)["items"] if test.startswith("WSTG-ATHN-")]
    entries = [
        {"risk_area": test, "outcome": "no_issue_found", "evidence": "Tried.", "surface": "s"}
        for test in tests
    ]
    coverage = {"entries": entries, "completeness": {"complete": True}}
    part = {"target": "/p", "unreadable": [], "excluded": {"src/legacy": 1}}

    def status(record: dict[str, object]) -> str:
        context = AuditContext({"status": "completed", **record}, [], coverage)
        return next(row.status for row in context.matrix.rows if row.id == "WSTG-ATHN")

    assert status({}) == "tested"
    assert status({"not_tested": [part]}) == "partly_tested"
    context = AuditContext({"status": "completed", "not_tested": [part]}, [], coverage)
    assert "src/legacy" in str(engagement_blocks(context))
    assert "Parts of the target were not tested" in str(coverage_blocks(context))


def test_the_coverage_record_lists_the_missing_part_as_a_gap() -> None:
    record = {"status": "completed", "not_tested": [{"target": "/p", "excluded": {"old": 1}}]}
    document = build_coverage_document(
        run_record=record, entries=[], agent_graph={}, vulnerability_reports=[]
    )
    assert [gap["kind"] for gap in document["gaps"]] == ["not_in_copy"]
    assert document["completeness"]["complete"] is True
    assert "old" in document["completeness"]["caveats"][0]
