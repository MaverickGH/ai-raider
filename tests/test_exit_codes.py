"""One table for the headless exit code: triage, --fail-on, pause, retest, lost logins."""

from __future__ import annotations

import argparse
import html
import importlib
from datetime import date
from typing import TYPE_CHECKING, Any, NamedTuple

import pytest

from airaider.interface.pause_notice import resume_command, stop_notice
from airaider.report.fingerprint import identify_all
from airaider.report.i18n import LABELS, set_report_lang
from airaider.report.lifecycle import (
    RunFilesError,
    compare_runs,
    findings_counting_for_exit,
    load_run,
    set_active_triage,
)
from airaider.report.retest import RetestSession, set_active_retest
from airaider.report.state import ReportState
from airaider.report.triage import TriageEntry, TriageStore
from airaider.report.unfinished import unfinished_line
from tests.lifecycle_helpers import make_run, route


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


# The package re-exports the function ``main``, which hides the module of that name.
main = importlib.import_module("airaider.interface.main")


@pytest.fixture(autouse=True)
def _reset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.chdir(tmp_path)
    yield
    set_active_triage(None)
    set_active_retest(None)


class Case(NamedTuple):
    name: str
    code: int
    #: Findings filed by this run, as "severity" or "severity:triage state".
    #: The state "withdrawn" means an agent withdrew the report.
    findings: tuple[str, ...] = ()
    fail_on: str | None = None
    status: str = "completed"
    #: Findings under retest, as "severity[:triage state]" to the agent's verdict.
    retest: tuple[tuple[str, str], ...] = ()
    enforcement_lost: bool = False
    #: A test identity of the --auth-profile did not work for all or a part of the scan.
    login_lost: bool = False
    #: Results recorded in a time without a session: "open", or "repeated" since then.
    gap: str = ""


FIXED, VULNERABLE, OPEN = "fixed", "still_vulnerable", "inconclusive"

#: Every status a run can end with, or be left in, without a final report.
UNFINISHED = ("stopped", "failed", "interrupted", "running", "something-new")

CASES = [
    # Ordinary scans.
    Case("clean", 0),
    Case("finding", 2, ("low",)),
    Case("below the threshold", 0, ("low",), "high"),
    Case("at the threshold", 2, ("high",), "high"),
    Case("false positive", 0, ("critical:false_positive",)),
    Case("accepted risk", 0, ("critical:accepted_risk",)),
    Case("expired risk", 2, ("critical:expired",)),
    Case("reported again after a fix", 2, ("critical:fixed",)),
    Case(
        "triage removes the severe one, threshold the other",
        0,
        ("critical:false_positive", "low"),
        "high",
    ),
    Case("triage leaves a severe one", 2, ("critical:false_positive", "high"), "high"),
    Case("withdrawn", 0, ("critical:withdrawn",)),
    Case("withdrawn beside a real one", 2, ("critical:withdrawn", "low")),
    Case("withdrawn beside a minor one", 0, ("critical:withdrawn", "low"), "high"),
    # Paused scans.
    Case("paused, clean", 1, status="paused"),
    Case("paused, finding", 2, ("low",), status="paused"),
    Case("paused, below the threshold", 1, ("low",), "high", "paused"),
    Case("paused, triaged out", 1, ("critical:false_positive",), status="paused"),
    Case("paused, withdrawn", 1, ("critical:withdrawn",), status="paused"),
    # Scans that ended before the final report, for whatever reason.
    *[Case(f"{status}, clean", 1, status=status) for status in UNFINISHED],
    *[Case(f"{status}, finding", 2, ("low",), status=status) for status in UNFINISHED],
    *[Case(f"{status}, below", 1, ("low",), "high", status) for status in UNFINISHED],
    *[
        Case(f"{status}, triaged out", 1, ("critical:false_positive",), status=status)
        for status in UNFINISHED
    ],
    # Retests.
    Case("retest fixed", 0, retest=(("high", FIXED),)),
    Case("retest reproduced", 2, retest=(("high", VULNERABLE),)),
    Case(
        "retest reproduced below the threshold", 0, (), "critical", retest=(("high", VULNERABLE),)
    ),
    Case("retest reproduced, accepted", 0, retest=(("high:accepted_risk", VULNERABLE),)),
    Case("retest open", 3, retest=(("high", OPEN),)),
    Case("retest open below the threshold", 3, (), "critical", retest=(("low", OPEN),)),
    Case("retest without a verdict", 3, retest=(("high", ""),)),
    Case("retest reproduced beats open", 2, retest=(("high", VULNERABLE), ("low", OPEN))),
    Case(
        "retest minor reproduced, one open",
        3,
        (),
        "high",
        retest=(("low", VULNERABLE), ("low", OPEN)),
    ),
    Case("retest fixed, new finding", 2, ("high",), retest=(("high", FIXED),)),
    Case("retest fixed, new one withdrawn", 0, ("high:withdrawn",), retest=(("high", FIXED),)),
    # A paused or stopped retest proves no fix.
    Case("paused retest, claimed fixed", 3, status="paused", retest=(("high", FIXED),)),
    Case("stopped retest, claimed fixed", 3, status="stopped", retest=(("high", FIXED),)),
    Case("paused retest, reproduced", 2, status="paused", retest=(("high", VULNERABLE),)),
    Case("paused retest, all decided", 1, (), "high", "paused", (("low", VULNERABLE),)),
    Case("stopped retest, all decided", 1, (), "high", "stopped", (("low", VULNERABLE),)),
    # Lost network enforcement beats everything.
    Case("enforcement lost, clean", 1, enforcement_lost=True),
    Case("enforcement lost, finding", 1, ("critical",), enforcement_lost=True),
    Case("enforcement lost, paused", 1, ("low",), status="paused", enforcement_lost=True),
    Case("enforcement lost, fixed", 1, retest=(("high", FIXED),), enforcement_lost=True),
    Case("enforcement lost, reproduced", 1, retest=(("high", VULNERABLE),), enforcement_lost=True),
    Case("enforcement lost, open", 1, retest=(("high", OPEN),), enforcement_lost=True),
    Case("enforcement lost, below", 1, ("low",), "high", enforcement_lost=True),
    Case("enforcement lost, triaged", 1, ("low:false_positive",), enforcement_lost=True),
    *[
        Case(
            f"enforcement lost, {status}, finding",
            1,
            ("critical",),
            status=status,
            enforcement_lost=True,
        )
        for status in UNFINISHED
    ],
    *[
        Case(
            f"enforcement lost, {status} retest",
            1,
            status=status,
            retest=(("high", FIXED),),
            enforcement_lost=True,
        )
        for status in ("paused", *UNFINISHED)
    ],
    # A test identity that did not work: never a clean result.
    Case("login lost, clean", 1, login_lost=True),
    Case("login lost, finding", 2, ("low",), login_lost=True),
    Case("login lost, below the threshold", 1, ("low",), "high", login_lost=True),
    Case("login lost, triaged out", 1, ("critical:false_positive",), login_lost=True),
    Case("login lost, withdrawn", 1, ("critical:withdrawn",), login_lost=True),
    Case("login lost, paused", 1, ("low",), "high", "paused", login_lost=True),
    Case("login lost, retest claimed fixed", 3, retest=(("high", FIXED),), login_lost=True),
    Case("login lost, retest reproduced", 2, retest=(("high", VULNERABLE),), login_lost=True),
    Case(
        "login lost, retest reproduced below the threshold",
        1,
        (),
        "critical",
        retest=(("high", VULNERABLE),),
        login_lost=True,
    ),
    Case("login lost, budget stop or refusal", 1, status="stopped", login_lost=True),
    # Results from a time without a working session, alone and with every other ending.
    Case("open gap, clean", 1, gap="open"),
    Case("open gap, finding", 2, ("low",), gap="open"),
    Case("open gap, below the threshold", 1, ("low",), "high", gap="open"),
    Case("repeated gap, clean", 0, gap="repeated"),
    Case("repeated gap, finding", 2, ("low",), gap="repeated"),
    *[
        Case(
            f"{gap} gap, {status}{', finding' * bool(findings)}",
            code,
            findings,
            None,
            status,
            gap=gap,
        )
        for gap in ("open", "repeated")
        for status in ("stopped", "paused", "failed", "interrupted")
        for code, findings in ((1, ()), (2, ("low",)))
    ],
    Case("open gap, retest claimed fixed", 3, retest=(("high", FIXED),), gap="open"),
    Case("repeated gap, retest fixed later", 0, retest=(("high", FIXED),), gap="repeated"),
    Case("open gap, retest reproduced", 2, retest=(("high", VULNERABLE),), gap="open"),
    Case(
        "open gap, retest reproduced below the threshold",
        1,
        (),
        "critical",
        retest=(("high", VULNERABLE),),
        gap="open",
    ),
    Case(
        "repeated gap, stopped retest claimed fixed",
        3,
        status="stopped",
        retest=(("high", FIXED),),
        gap="repeated",
    ),
]


#: The verdicts of a retest are recorded now: inside the first period, after the second.
GAPS: dict[str, dict[str, Any]] = {
    "open": {
        "identity": "user_a", "kind": "expired", "from": "2020-01-01T00:00:00+00:00", "to": None,
        "unrepeated": 1,
    },
    "repeated": {
        "identity": "user_a", "kind": "expired", "from": "2020-01-01T00:00:00+00:00",
        "to": "2020-01-01T00:10:00+00:00", "unrepeated": 0,
    },
}  # fmt: skip


def _build(specs: list[str], prefix: str) -> tuple[list[dict[str, Any]], list[TriageEntry], str]:
    """Findings at different places, the decisions about them, and the withdrawn id."""
    parts = [(*spec.split(":"), "")[:2] for spec in specs]
    findings = [
        route(f"{prefix}-{n:04d}", severity=severity, endpoint=f"/{prefix}/{'abc'[n - 1]}")
        for n, (severity, _) in enumerate(parts, 1)
    ]
    entries: list[TriageEntry] = []
    withdrawn = ""
    for finding, identity, (_, state) in zip(findings, identify_all(findings), parts, strict=True):
        if state == "withdrawn":
            withdrawn = finding["id"]
        elif state:
            expires = {"expired": date(2020, 1, 1), "accepted_risk": date(2999, 1, 1)}.get(state)
            entries.append(
                TriageEntry(
                    fingerprint=identity.fingerprint,
                    state="accepted_risk" if state == "expired" else state,
                    reason="decided",
                    author="tester",
                    decided=date(2020, 1, 1),
                    identity=identity,
                    expires=expires,
                    severity=finding["severity"],
                )
            )
    return findings, entries, withdrawn


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
def test_exit_code(case: Case, tmp_path: Path) -> None:
    state = ReportState("run")
    state.vulnerability_reports, entries, withdrawn = _build(list(case.findings), "vuln")
    old, old_entries, _ = _build([spec for spec, _ in case.retest], "old")

    store = TriageStore(tmp_path / "triage.yaml")
    for entry in [*entries, *old_entries]:
        store.put(entry)
    set_active_triage(store)

    if old:
        session = RetestSession(original_run={"run_name": "orig"}, findings=old, run_name="run")
        for finding, (_, verdict) in zip(old, case.retest, strict=True):
            if verdict:
                recorded = session.record(
                    finding["id"],
                    verdict=verdict,
                    evidence="repeated the proof of concept",
                    control_evidence="normal use still works",
                    target_reached=True,
                )
                assert recorded["success"], recorded
        set_active_retest(session)
    if withdrawn:
        assert state.delete_vulnerability_report(withdrawn, delete_reason="disproved")
    if case.enforcement_lost:
        state.mark_untrustworthy("network_enforcement_lost", "the gateway is gone")
    if case.login_lost:
        state.run_record["authentication"] = {"complete": False}
    if case.gap:
        state.run_record["authentication"] = {
            "complete": case.gap == "repeated",
            "gaps": [GAPS[case.gap]],
        }
    state.save_run_data(status=case.status)

    assert main._scan_exit_code(state, case.fail_on) == case.code


@pytest.mark.parametrize("lang", ["en", "ru"])
@pytest.mark.parametrize(
    ("reason", "text"),
    [
        ("budget_exceeded", "--max-budget"),
        ("budget_unknown", "--max-budget"),
        ("rate_limited", "LLM"),
        ("refused", ""),
        ("max_turns", ""),
        ("no_final_report", ""),
        ("error", ""),
        ("testing_window_closed", ""),
    ],
)
def test_console_and_every_report_give_the_same_reason(
    lang: str, reason: str, text: str, tmp_path: Path
) -> None:
    set_report_lang(lang)
    state = ReportState("run")
    state.set_scan_config({"targets": []})
    state.mark_stopped(reason, "detail of the cause")
    state.cleanup(status="stopped")

    line = unfinished_line(state.run_record)
    assert line is not None
    assert LABELS[f"unfinished_{reason}"][lang] in line
    assert text in line
    assert line in (stop_notice(state.run_record) or "")
    run_dir = tmp_path / "ai-raider_runs" / "run"
    assert line in (run_dir / "penetration_test_report.md").read_text("utf-8")
    assert html.escape(line) in (run_dir / "report.html").read_text("utf-8")


@pytest.mark.parametrize(
    ("status", "reason"),
    [("stopped", "no_final_report"), ("failed", "error"), ("interrupted", "interrupted")],
)
def test_an_unexplained_end_still_gets_a_reason(status: str, reason: str) -> None:
    state = ReportState("run")
    state.cleanup(status=status)
    state.cleanup(status="stopped")

    assert state.run_record["stop"]["reason"] == reason


@pytest.mark.parametrize("lang", ["en", "ru"])
def test_a_lost_safeguard_is_named_even_when_the_agent_had_finished(
    lang: str, tmp_path: Path
) -> None:
    set_report_lang(lang)
    report = tmp_path / "ai-raider_runs" / "run" / "penetration_test_report.md"
    state = ReportState("run")
    state.set_scan_config({"targets": []})
    state.save_run_data(mark_complete=True)

    state.mark_unrecorded("the disk is full")
    state.cleanup()
    line = unfinished_line(state.run_record)
    assert LABELS["unfinished_audit_log_failed"][lang] in (line or "")
    assert "the disk is full" in (stop_notice(state.run_record) or "")
    assert line in report.read_text("utf-8")
    assert main._scan_exit_code(state) == 1

    state.mark_untrustworthy("network_enforcement_lost", "the gateway is gone")
    # As after a resume that reached the end.
    state.save_run_data(mark_complete=True)
    line = unfinished_line(state.run_record)
    assert LABELS["unfinished_network_enforcement_lost"][lang] in (line or "")
    assert line in report.read_text("utf-8")
    assert main._scan_exit_code(state) == 1


def test_a_finished_scan_has_no_reason_to_give() -> None:
    state = ReportState("run")
    state.save_run_data(mark_complete=True)
    state.mark_stopped("budget_exceeded", "the limit was reached after the final report")
    state.cleanup()

    assert unfinished_line(state.run_record) is None
    assert stop_notice(state.run_record) is None
    assert main._scan_exit_code(state) == 0


def _withdrawn_run(tmp_path: Path, name: str, findings: list[dict[str, Any]]) -> Path:
    deleted = {"id": "vuln-0009", "title": "Not a bug", "reason": "the input is escaped"}
    return make_run(tmp_path, name, findings, record={"deleted_vulnerability_reports": [deleted]})


def test_withdrawn_report_in_a_stale_index_is_not_a_finding(tmp_path: Path) -> None:
    run = load_run(_withdrawn_run(tmp_path, "orig", [route(), route("vuln-0009")]))

    assert [finding["id"] for finding in run.findings] == ["vuln-0001"]
    assert [finding["id"] for finding in findings_counting_for_exit(run.findings)] == ["vuln-0001"]


def test_compare_names_what_was_withdrawn_instead_of_calling_it_gone(tmp_path: Path) -> None:
    old = load_run(make_run(tmp_path, "old", [route()]))
    new = load_run(_withdrawn_run(tmp_path, "new", [route(), route("vuln-0009", endpoint="/x")]))

    result = compare_runs(old, new)

    assert result["summary"] == {
        "new": 0,
        "still_present": 1,
        "possible_match": 0,
        "not_observed": 0,
    }
    [caveat] = [text for text in result["caveats"] if "withdrew" in text]
    assert "new run" in caveat
    assert "vuln-0009" in caveat
    assert "the input is escaped" in caveat


def test_withdrawn_report_cannot_be_retested(tmp_path: Path) -> None:
    run = load_run(_withdrawn_run(tmp_path, "orig", [route()]))

    assert [finding["id"] for finding in RetestSession.plan(run).findings] == ["vuln-0001"]
    with pytest.raises(RunFilesError, match="withdrew vuln-0009 as disproved"):
        RetestSession.plan(run, ["vuln-0009"])


def test_run_whose_only_report_was_withdrawn_has_nothing_to_retest(tmp_path: Path) -> None:
    state = ReportState("orig")
    state.vulnerability_reports = [route()]
    state.save_run_data()
    state.delete_vulnerability_report("vuln-0001", delete_reason="disproved")

    with pytest.raises(RunFilesError, match="no recorded findings"):
        RetestSession.plan(load_run(tmp_path / "ai-raider_runs" / "orig"))


def test_resume_command_keeps_the_gate(tmp_path: Path) -> None:
    args = argparse.Namespace(run_name="r", fail_on="high", triage_file=str(tmp_path / "t.yaml"))

    command = resume_command(args, "provider_quota")

    assert "--fail-on high" in command
    assert f"--triage-file {tmp_path / 't.yaml'}" in command
