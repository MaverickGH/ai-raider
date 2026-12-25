"""Results from a time without a working session are open until the work is repeated."""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

from airaider.authn import active_auth, set_active_auth, set_sandbox_auth, totp
from airaider.authn.manager import AuthManager
from airaider.authn.profile import load_profile
from airaider.authn.redaction import clear_secrets
from airaider.interface.main import _scan_exit_code, display_completion_message
from airaider.report.audit import AuditContext, authentication_blocks
from airaider.report.authentication import authentication_notice, in_gap
from airaider.report.i18n import set_report_lang
from airaider.report.retest import RetestSession, judge, set_active_retest
from airaider.report.state import ReportState, get_global_report_state, set_global_report_state
from airaider.tools.coverage.tools import (
    _record_impl,
    _update_impl,
    get_coverage_entries,
    hydrate_coverage_from_disk,
)
from tests.auth_app import PASSWORDS, SEED, AuthApp, check, hold
from tests.test_authn_run import _args, _call, _finish, _scan, _write_profile, activate_auth


if TYPE_CHECKING:
    from collections.abc import Iterator


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    clear_secrets()
    for name, password in PASSWORDS.items():
        monkeypatch.setenv(f"PW_{name.upper()}", password)
    monkeypatch.setenv("SEED", SEED)
    monkeypatch.setenv("AIRAIDER_LLM", "openai/gpt-4o")
    monkeypatch.setattr(totp, "_wait", lambda _seconds: None)
    monkeypatch.setattr(totp, "_MARGIN", 0.0)
    monkeypatch.setattr("airaider.agents.factory._EXTRA_TOOLS", [])
    monkeypatch.chdir(tmp_path)
    hydrate_coverage_from_disk(tmp_path / "nothing")
    yield
    clear_secrets()
    set_report_lang("en")
    set_active_auth(None)
    set_active_retest(None)
    set_sandbox_auth(None)
    set_global_report_state(None)
    hydrate_coverage_from_disk(tmp_path / "nothing")


@pytest.fixture
def app() -> Iterator[AuthApp]:
    with AuthApp() as application:
        yield application


def _manager(app: AuthApp, tmp_path: Path) -> AuthManager:
    manager = AuthManager(load_profile(_write_profile(app, tmp_path, method="form")))
    manager.check_all()
    hold(manager, *manager.states)
    set_active_auth(manager)
    return manager


def _record(surface: str, **extra: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "surface": surface, "risk_area": "IDOR", "outcome": "no_issue_found",
        "evidence": "refused", "agent_id": "a", "agent_name": "tester", "identities": ["user_a"],
    }  # fmt: skip
    return _record_impl(**{**entry, **extra})


def _state(name: str = "gap-run") -> ReportState:
    state = ReportState(name)
    set_global_report_state(state)
    _finish(state)
    return state


def _coverage(state: ReportState) -> dict[str, Any]:
    document = json.loads((state.get_run_dir() / "coverage.json").read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    return document


@pytest.mark.parametrize("kind", ["expired", "unverified"])
def test_result_from_a_gap_is_open_until_it_is_repeated(
    app: AuthApp, tmp_path: Path, kind: str
) -> None:
    manager = _manager(app, tmp_path)
    _record("GET /before", at=manager.state("user_a").verified_at - 1)
    entry = _record("GET /orders/{id}")
    other = _record("GET /admin", identities=["admin"])
    unnamed = _record("GET /unnamed", identities=None)
    if kind == "expired":
        app.expire_sessions()
        check(manager, "user_a")
    else:
        app.status_override = 503
        check(manager, "user_a")
        app.status_override = None
        check(manager, "user_a")
    assert manager.state("user_a").status == "ok"
    _record("GET /after")

    state = _state()
    block = state.run_record["authentication"]
    assert block["complete"] is False
    assert [(g["identity"], g["kind"], g["unrepeated"]) for g in block["gaps"]] == [
        ("user_a", kind, 2)
    ]
    assert _scan_exit_code(state) == 1
    coverage = _coverage(state)
    outcomes = {row["surface"]: row["outcome"] for row in coverage["entries"]}
    assert outcomes == {
        "GET /before": "no_issue_found",
        "GET /orders/{id}": "needs_follow_up",
        "GET /admin": "no_issue_found",
        "GET /unnamed": "needs_follow_up",
        "GET /after": "no_issue_found",
    }
    assert coverage["completeness"]["complete"] is False
    assert coverage["entries"][1]["recorded_outcome"] == "no_issue_found"
    assert other["success"] is True

    for entry_id in (entry["entry_id"], unnamed["entry_id"]):
        _update_impl(
            entry_id=entry_id, outcome="no_issue_found", evidence="again", agent_id=None,
            agent_name=None, identities=["user_a"],
        )  # fmt: skip
    state.save_run_data()
    block = state.run_record["authentication"]
    assert (block["complete"], block["gaps"][0]["unrepeated"]) == (True, 0)
    assert _scan_exit_code(state) == 0
    # Still visible, as a caveat that makes nothing incomplete.
    coverage = _coverage(state)
    assert coverage["completeness"]["complete"] is True
    assert "No recorded result rests on this period" in coverage["completeness"]["caveats"][0]


@pytest.mark.parametrize("lang", ["en", "ru"])
def test_gap_that_touched_nothing_is_shown_everywhere(
    app: AuthApp, tmp_path: Path, lang: str
) -> None:
    set_report_lang(lang)
    title = {
        "en": "Periods without a confirmed session",
        "ru": "Периоды без подтверждённой сессии",
    }[lang]
    manager = _manager(app, tmp_path)
    app.expire_sessions()
    check(manager, "user_a")
    state = _state()
    assert _scan_exit_code(state) == 0
    run_dir = state.get_run_dir()
    for name in ("penetration_test_report.md", "report.html"):
        assert title in (run_dir / name).read_text(encoding="utf-8"), name
    assert "did not work for a part" in (run_dir / "findings.sarif").read_text(encoding="utf-8")
    assert "did not work for a part" in (run_dir / "coverage.json").read_text(encoding="utf-8")
    # The PDF report is drawn from these blocks, the plain report from this text.
    blocks = authentication_blocks(AuditContext(state.run_record, []))
    assert any(title in block.text for block in blocks)
    assert title in authentication_notice(state.run_record)


def test_gap_without_a_user_of_the_session_is_not_recorded(app: AuthApp, tmp_path: Path) -> None:
    manager = AuthManager(load_profile(_write_profile(app, tmp_path, method="form")))
    manager.check_all()
    app.expire_sessions()
    check(manager, "user_a")
    assert manager.record()["gaps"] == []


def test_planned_renewal_does_not_hide_a_dead_session(app: AuthApp, tmp_path: Path) -> None:
    app.token_lifetime = 20
    manager = _manager(app, tmp_path)
    admin = manager.state("admin")
    admin.verified_at -= 40
    check(manager, "admin")
    assert manager.record()["gaps"] == []
    app.expire_sessions()
    admin.verified_at -= 40
    check(manager, "admin")
    assert [gap["identity"] for gap in manager.record()["gaps"]] == ["admin"]


async def test_agent_is_told_to_repeat_before_a_result_is_recorded(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, app: AuthApp
) -> None:
    args = _args(_write_profile(app, tmp_path), app)
    activate_auth(args)
    row = {
        "surface": "GET /orders/{id}", "risk_area": "IDOR", "outcome": "no_issue_found",
        "evidence": "refused", "identities": ["user_a"],
    }  # fmt: skip

    async def work(agent: Any, _session: Any) -> None:
        await _call(agent, "get_session", identity="user_a")
        app.expire_sessions()
        first = json.loads(await _call(agent, "record_coverage", **row))
        assert first["success"] is False
        assert "Repeat everything you tested" in first["error"]
        assert get_coverage_entries() == []
        second = json.loads(await _call(agent, "record_coverage", **row))
        assert second["success"] is True
        state = get_global_report_state()
        assert state is not None
        _finish(state)

    state, _ = await _scan(monkeypatch, tmp_path, args, work)
    gaps = state.run_record["authentication"]["gaps"]
    assert [(gap["identity"], gap["unrepeated"]) for gap in gaps] == [("user_a", 0)]
    assert _scan_exit_code(state) == 0


async def test_session_that_dies_unnoticed_is_not_a_clean_scan(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, app: AuthApp
) -> None:
    """The scenario of the review: only the last check notices, and it can log in again."""
    args = _args(_write_profile(app, tmp_path), app)
    activate_auth(args)

    async def work(agent: Any, _session: Any) -> None:
        await _call(agent, "get_session", identity="user_a")
        app.expire_sessions()
        _record("GET /orders/{id}")
        state = get_global_report_state()
        assert state is not None
        _finish(state)

    state, _ = await _scan(monkeypatch, tmp_path, args, work)
    assert state.run_record["status"] == "completed"
    assert _scan_exit_code(state) == 1
    assert _coverage(state)["entries"][0]["outcome"] == "needs_follow_up"


@pytest.mark.parametrize("login", ["ok", "lost", "gap"])
@pytest.mark.parametrize("ending", ["completed", "window_closed", "enforcement_lost"])
@pytest.mark.parametrize("finding", [False, True])
def test_exit_code_when_login_and_policy_both_matter(
    finding: bool, ending: str, login: str
) -> None:
    """The rows of the table in docs/usage/cli.mdx, in its order."""
    record: dict[str, Any] = {
        "status": "completed" if ending == "completed" else "stopped",
        "authentication": {"complete": login == "ok"},
    }
    if ending == "window_closed":
        record["stop"] = {"reason": "testing_window_closed", "detail": ""}
    if ending == "enforcement_lost":
        # Also when the agents had already finished.
        record |= {"status": "completed", "enforcement_lost": True}
    reports = [{"id": "vuln-0001", "title": "T", "severity": "high"}] if finding else []
    state = SimpleNamespace(run_record=record, run_name="x", vulnerability_reports=reports)
    clean = ending == "completed" and login == "ok"
    expected = 1 if ending == "enforcement_lost" else 2 if finding else 0 if clean else 1
    assert _scan_exit_code(state) == expected


def test_fix_seen_during_a_gap_is_not_proven(app: AuthApp, tmp_path: Path) -> None:
    manager = _manager(app, tmp_path)
    old = {"id": "vuln-0001", "title": "Old", "severity": "high", "endpoint": "/orders/1"}
    retest = RetestSession(original_run={"run_name": "o"}, findings=[old], run_name="gap-run")
    set_active_retest(retest)
    verdict: dict[str, Any] = {
        "verdict": "fixed", "evidence": "refused", "control_evidence": "works",
        "target_reached": True, "authentication": "succeeded",
    }  # fmt: skip
    retest.record("vuln-0001", **verdict)
    app.expire_sessions()
    check(manager, "user_a")
    state = _state()
    result = retest.results(completed=True)[0]
    assert (result["verdict"], result["reason"]) == ("inconclusive", "session_gap")
    assert _scan_exit_code(state) == 3
    retest.record("vuln-0001", **verdict)
    state.save_run_data()
    assert retest.results(completed=True)[0]["verdict"] == "fixed"
    assert _scan_exit_code(state) == 0


def test_time_decides_and_an_unreadable_one_counts_as_inside() -> None:
    gap = {"identity": "a", "from": "2026-01-01T10:00:00+00:00", "to": "2026-01-01T10:05:00+00:00"}
    assert in_gap({"created_at": "2026-01-01 10:01:00 UTC"}, [gap]) is gap
    assert in_gap({"created_at": "2026-01-01 10:06:00 UTC"}, [gap]) is None
    assert in_gap({"created_at": "2026-01-01 09:59:00 UTC"}, [gap]) is None
    assert in_gap({"created_at": "2026-01-01 10:06:00 UTC"}, [{**gap, "to": None}]) is not None
    assert in_gap({"created_at": "yesterday"}, [gap]) is gap
    assert in_gap({"created_at": "2026-01-01 10:01:00 UTC", "identities": ["b"]}, [gap]) is None
    claim = {
        "verdict": "fixed", "target_reached": True, "evidence": "x", "control_evidence": "y",
        "authentication": "not_required", "date": "2026-01-01 10:01:00 UTC",
    }  # fmt: skip
    assert judge(claim, completed=True, gaps=[gap]) == ("inconclusive", "session_gap")


def test_resume_ends_the_gap_and_keeps_the_attempt_counter(
    app: AuthApp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manager = _manager(app, tmp_path)
    _record("GET /orders/{id}")
    app.expire_sessions()
    monkeypatch.setitem(app.failures, "alice", 99)
    check(manager, "user_a")
    record = manager.record()
    assert record["gaps"][0]["to"] is None
    assert record["identities"][1]["failed_attempts"] == 1
    run_dir = tmp_path / "ai-raider_runs" / "old"
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(json.dumps({"authentication": record}), encoding="utf-8")

    app.failures["alice"] = 0
    activate_auth(_args(_write_profile(app, tmp_path), app, resume="old"))
    resumed = active_auth()
    assert resumed is not None
    # The login alone does not help the agents.
    assert {gap["to"] for gap in resumed.record()["gaps"]} == {None}
    hold(resumed, "admin", "user_a")
    state = _state()
    block = state.run_record["authentication"]
    assert block["earlier_problems"] == []
    assert block["gaps"][0]["to"] is not None
    gaps = {gap["identity"]: (gap["kind"], gap["unrepeated"]) for gap in block["gaps"]}
    # Nobody knows how long the session of admin worked after its last check.
    assert gaps == {"admin": ("unverified", 0), "user_a": ("expired", 1)}
    assert _scan_exit_code(state) == 1


def test_resume_does_not_give_new_attempts(
    app: AuthApp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PW_ALICE", "wrong-password")
    record: dict[str, Any] = {}
    for _ in range(4):
        manager = AuthManager(load_profile(_write_profile(app, tmp_path)))
        manager.restore(record)
        manager.check_all()
        record = manager.record()
    assert app.failures["alice"] == 2
    assert manager.state("user_a").status == "locked"


# --- the short summaries --------------------------------------------------


def _lost(app: AuthApp, tmp_path: Path) -> ReportState:
    manager = _manager(app, tmp_path)
    app.expire_sessions()
    app.failures["alice"] = 99
    check(manager, "user_a")
    return _state()


def test_terminal_does_not_look_clean_after_a_lost_login(
    app: AuthApp, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state = _lost(app, tmp_path)
    args = argparse.Namespace(
        targets_info=[{"original": app.url}], run_name="gap-run", non_interactive=True
    )
    display_completion_message(args, state.get_run_dir())
    output = " ".join(capsys.readouterr().out.replace("│", " ").split())
    assert "Authenticated coverage is incomplete" in output
    assert "user_a: the session was lost during the scan" in output


def test_notification_does_not_look_clean_after_a_lost_login(app: AuthApp, tmp_path: Path) -> None:
    file = Path(__file__).parents[1] / "scripts" / "notify.py"
    spec = importlib.util.spec_from_file_location("notify", file)
    assert spec is not None
    assert spec.loader is not None
    notify = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(notify)
    state = _lost(app, tmp_path)
    text = notify.render_text(notify.summarize(state.get_run_dir()))
    assert "Authenticated coverage is INCOMPLETE (user_a)" in text
    (state.get_run_dir() / "run.json").write_text('{"status": "completed"}', encoding="utf-8")
    assert "INCOMPLETE" not in notify.render_text(notify.summarize(state.get_run_dir()))
