"""A headless run that pauses must end, say why, and continue on resume."""

from __future__ import annotations

import asyncio
import importlib
import json
import sys
import types
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import httpx
import pytest
from agents import ModelSettings
from agents.exceptions import MaxTurnsExceeded
from openai import RateLimitError

from airaider.config.settings import ActionApprovalSettings
from airaider.core import execution, runner
from airaider.core.agents import AgentCoordinator
from airaider.core.execution import ProviderRefusalError
from airaider.core.hooks import BudgetExceededError
from airaider.core.pause import ScanPausedError, run_until_paused
from airaider.interface.pause_notice import is_paused, pause_notice, resume_command
from airaider.report.state import ReportState, set_global_report_state
from airaider.runtime import session_manager


if TYPE_CHECKING:
    from collections.abc import AsyncIterator
    from pathlib import Path


cli_main: Any = importlib.import_module("airaider.interface.main")


def _rate_limit(code: str) -> RateLimitError:
    request = httpx.Request("POST", "https://llm.test/v1/responses")
    body = {"code": code, "message": "check your plan"}
    return RateLimitError(
        f"Error code: 429 - {body}", response=httpx.Response(429, request=request), body=body
    )


# --- run_until_paused -------------------------------------------------------


async def _pair() -> AgentCoordinator:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    return coordinator


async def test_ends_once_every_agent_is_parked() -> None:
    coordinator = await _pair()
    cancelled = asyncio.Event()

    async def loop() -> None:
        # The root listens for the child that just hit the provider limit.
        await coordinator.park_waiting("root", wait_kind="agents")
        await coordinator.pause_for_provider("child", "provider_quota", "no credits left")
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.set()

    with pytest.raises(ScanPausedError) as caught:
        await asyncio.wait_for(run_until_paused(coordinator, loop()), 10)

    assert caught.value.reason == "provider_quota"
    assert caught.value.detail == "no credits left"
    assert cancelled.is_set()


async def test_waits_for_an_agent_that_is_still_working() -> None:
    coordinator = await _pair()

    async def loop() -> str:
        await coordinator.pause_for_provider("child", "provider_quota", "no credits left")
        await asyncio.sleep(1.5)  # root is mid-tool, then finishes the scan
        return "finished"

    assert await asyncio.wait_for(run_until_paused(coordinator, loop()), 10) == "finished"


async def test_loop_errors_pass_through() -> None:
    async def loop() -> None:
        raise ValueError("boom")

    with pytest.raises(ValueError, match="boom"):
        await run_until_paused(await _pair(), loop())


# --- the whole runner, with a scripted model --------------------------------


class _Provider:
    """Scripted model: fails with ``error`` until it is cleared, then finishes."""

    def __init__(self) -> None:
        self.error: Exception | None = None
        self.calls = 0


class _Stream:
    final_output = json.dumps({"scan_completed": True})

    def __init__(self, provider: _Provider, hooks: Any, context: dict[str, Any]) -> None:
        self._provider = provider
        self._hooks = hooks
        self._context = context
        self.run_loop_exception: BaseException | None = None

    async def stream_events(self) -> AsyncIterator[Any]:
        wrapper = MagicMock()
        wrapper.context = self._context
        try:
            await self._hooks.on_llm_start(wrapper, MagicMock(), None, [])
            self._provider.calls += 1
            if self._provider.error is not None:
                raise self._provider.error  # noqa: TRY301
        except Exception as exc:  # noqa: BLE001
            self.run_loop_exception = exc
            return
        await self._context["coordinator"].set_status(self._context["agent_id"], "completed")
        for event in ():
            yield event

    def cancel(self, mode: str = "immediate") -> None:
        del mode


@pytest.fixture
def provider(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> _Provider:
    scripted = _Provider()
    monkeypatch.chdir(tmp_path)
    settings = types.SimpleNamespace(
        action_approvals=ActionApprovalSettings(),
        llm=types.SimpleNamespace(
            model="openai/gpt-4o",
            effort_models=[],
            reasoning_effort="high",
            force_required_tool_choice=False,
            timeout=300,
            prompt_cache=True,
            extra_headers=None,
        ),
        runtime=types.SimpleNamespace(max_context_images=3),
    )
    monkeypatch.setattr(runner, "load_settings", lambda: settings)
    monkeypatch.setattr(runner, "configure_sdk_model_defaults", lambda _settings: None)
    monkeypatch.setattr(runner, "uses_chat_completions_tool_schema", lambda *_args: False)
    monkeypatch.setattr(runner, "make_model_settings", lambda *_a, **_k: ModelSettings())
    monkeypatch.setattr(runner, "build_airaider_agent", lambda **_kwargs: MagicMock())
    monkeypatch.setattr(runner, "make_child_factory", lambda **_kwargs: lambda **_k: MagicMock())

    async def create(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"client": object(), "session": object(), "caido_client": None}

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(session_manager, "create_or_reuse", create)
    monkeypatch.setattr(session_manager, "cleanup", cleanup)

    class _Runner:
        @staticmethod
        def run_streamed(*_args: Any, context: dict[str, Any], hooks: Any, **_kw: Any) -> _Stream:
            return _Stream(scripted, hooks, context)

    async def no_compaction(*_args: Any, **_kwargs: Any) -> bool:
        return False

    monkeypatch.setattr(execution, "Runner", _Runner)
    monkeypatch.setattr(execution, "_compact_session", no_compaction)
    monkeypatch.setattr(execution, "_transient_model_retry_delay", lambda _attempt: 0.0)
    return scripted


@pytest.fixture
def report_state(provider: _Provider) -> Any:  # noqa: ARG001
    state = ReportState("paused-run")
    set_global_report_state(state)
    yield state
    set_global_report_state(None)  # type: ignore[arg-type]


async def _scan(state: ReportState, **kwargs: Any) -> AgentCoordinator:
    coordinator = AgentCoordinator()
    state.set_scan_config({"targets": []})
    await asyncio.wait_for(
        runner.run_airaider_scan(
            scan_config={"targets": [], "scan_mode": "deep"},
            scan_id="paused-run",
            image="img",
            coordinator=coordinator,
            exit_when_paused=True,
            **kwargs,
        ),
        120,  # the engine imports its dependencies on first use
    )
    return coordinator


def _saved_record(state: ReportState) -> dict[str, Any]:
    record: dict[str, Any] = json.loads((state.get_run_dir() / "run.json").read_text("utf-8"))
    return record


async def test_quota_ends_the_run_paused_and_resume_finishes_it(
    provider: _Provider, report_state: ReportState
) -> None:
    provider.error = _rate_limit("insufficient_quota")
    await _scan(report_state)

    assert provider.calls == 1  # an exhausted account is not retried
    record = _saved_record(report_state)
    assert record["status"] == "paused"
    assert record["end_time"]
    assert record["pause"]["reason"] == "provider_quota"
    assert "check your plan" in record["pause"]["detail"]

    # The process exit path must not relabel the run.
    report_state.cleanup(status="stopped")
    assert _saved_record(report_state)["status"] == "paused"

    provider.error = None
    coordinator = await _scan(report_state)

    assert set(coordinator.statuses.values()) == {"completed"}
    assert coordinator.pause_reason is None
    assert "pause" not in report_state.run_record


async def test_budget_pause_ends_the_run_and_a_higher_limit_continues_it(
    provider: _Provider, report_state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(report_state, "get_total_llm_cost", lambda: 5.0)

    await _scan(report_state, budget_policy="pause", max_budget_usd=5.0)
    assert provider.calls == 0
    assert _saved_record(report_state)["pause"]["reason"] == "budget"

    # The same limit pauses again instead of hanging or spending.
    await _scan(report_state, budget_policy="pause", max_budget_usd=5.0)
    assert provider.calls == 0

    coordinator = await _scan(report_state, budget_policy="pause", max_budget_usd=9.0)
    assert provider.calls == 1
    assert set(coordinator.statuses.values()) == {"completed"}


async def test_persistent_throttling_ends_the_run_paused(
    provider: _Provider, report_state: ReportState
) -> None:
    provider.error = _rate_limit("rate_limit_exceeded")
    await _scan(report_state)

    assert provider.calls > 1
    assert _saved_record(report_state)["pause"]["reason"] == "rate_limited"


# --- scans that end without a final report ------------------------------------


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (ProviderRefusalError("I cannot help with that"), "refused"),
        (BudgetExceededError("Budget of $1.00 exceeded"), "budget_exceeded"),
    ],
)
async def test_an_unfinished_scan_exits_1_and_says_why(
    provider: _Provider, report_state: ReportState, error: Exception, reason: str
) -> None:
    provider.error = error
    await _scan(report_state, max_budget_usd=1.0)
    report_state.cleanup(status="stopped")

    record = _saved_record(report_state)
    assert record["status"] == "stopped"
    assert record["stop"]["reason"] == reason
    assert str(error) in record["stop"]["detail"]
    assert cli_main._scan_exit_code(report_state) == 1


async def test_a_text_only_end_is_not_a_finished_scan(
    provider: _Provider,  # noqa: ARG001
    report_state: ReportState,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(_Stream, "final_output", "All done, nothing found.")
    await _scan(report_state)
    report_state.cleanup(status="stopped")

    assert _saved_record(report_state)["stop"]["reason"] == "no_final_report"
    assert cli_main._scan_exit_code(report_state) == 1


async def test_a_failing_scan_records_the_error(
    provider: _Provider, report_state: ReportState
) -> None:
    provider.error = MaxTurnsExceeded("Max turns (5) exceeded")
    with pytest.raises(MaxTurnsExceeded):
        await _scan(report_state)
    assert _saved_record(report_state)["stop"]["reason"] == "max_turns"


# --- operator resume in the TUI ---------------------------------------------


async def test_user_message_after_a_budget_pause_raises_the_limit() -> None:
    coordinator = await _pair()
    coordinator.set_budget_policy("pause")
    extended: list[bool] = []
    coordinator.set_budget_extender(lambda: extended.append(True))
    assert await coordinator.park_for_budget("child")
    parked = asyncio.create_task(
        coordinator.wait_for_budget_resume("child", parked_epoch=coordinator.resume_epoch)
    )
    await asyncio.sleep(0)

    await coordinator.send("root", {"from": "child", "content": "peer mail does not resume"})
    assert not extended
    await coordinator.send("root", {"from": "user", "content": "go on"})

    await asyncio.wait_for(parked, 5)
    assert extended == [True]
    assert coordinator.statuses["child"] == "running"


async def test_user_message_does_not_lift_an_operator_pause() -> None:
    coordinator = await _pair()
    coordinator.set_budget_policy("pause")
    extended: list[bool] = []
    coordinator.set_budget_extender(lambda: extended.append(True))
    await coordinator.pause_budget()
    assert await coordinator.park_for_budget("child")

    await coordinator.send("child", {"from": "user", "content": "hello"})

    assert not extended
    assert coordinator.operator_paused


# --- what the operator sees ---------------------------------------------------


def _args(**overrides: Any) -> Any:
    values = {
        "run_name": "run one",
        "max_budget_usd": 12.5,
        "budget_policy": "stop",
        "fail_on": None,
        "skills_dir": None,
    }
    return types.SimpleNamespace(**{**values, **overrides})


def test_resume_command_repeats_options_a_resume_does_not_restore() -> None:
    assert resume_command(_args(), "provider_quota") == (
        "ai-raider -n --resume 'run one' --max-budget 12.5"
    )
    assert resume_command(
        _args(budget_policy="pause", fail_on="high", skills_dir=["./packs"]), "budget"
    ) == (
        "ai-raider -n --resume 'run one' --max-budget <higher limit> --budget-policy pause "
        "--fail-on high --skills-dir ./packs"
    )


def test_notice_names_the_cause_and_survives_a_damaged_record() -> None:
    notice = pause_notice(
        _args(), {"status": "paused", "pause": {"reason": "provider_quota", "detail": "no\ncash"}}
    )
    assert "out of quota or credits" in notice
    assert "Provider message: no cash" in notice
    assert "The scan is paused." in pause_notice(_args(), {"status": "paused", "pause": "?"})
    assert not is_paused({"status": "stopped"})


_REPORT = {
    "id": "vuln-0001",
    "title": "Verbose error page",
    "severity": "low",
    "timestamp": "2026-12-25 10:00:00 UTC",
}


@pytest.mark.parametrize(
    ("reports", "fail_on", "code"),
    [
        ([], None, 1),
        ([_REPORT], "high", 1),
        ([_REPORT], None, 2),
    ],
)
def test_a_paused_headless_run_never_exits_clean(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    reports: list[dict[str, Any]],
    fail_on: str | None,
    code: int,
) -> None:
    monkeypatch.chdir(tmp_path)
    state = ReportState("paused-run")
    state.vulnerability_reports = reports
    args = _args(
        run_name="paused-run",
        resume=None,
        non_interactive=True,
        fail_on=fail_on,
        report_lang="en",
        targets_info=[{"original": "https://t.test"}],
    )

    async def run_cli(_args: Any) -> None:
        state.mark_paused("provider_quota", "no credits left")

    noop = lambda *_a, **_k: None  # noqa: E731
    for name in (
        "configure_dependency_logging",
        "start_import_warmup",
        "start_background_check",
        "check_docker_installed",
        "pull_docker_image",
        "validate_environment",
        "wait_for_import_warmup",
        "_bootstrap_scan",
    ):
        monkeypatch.setattr(cli_main, name, noop)
    monkeypatch.setattr(cli_main, "parse_arguments", lambda: args)
    monkeypatch.setattr("airaider.interface.cli.run_cli", run_cli)
    monkeypatch.setattr("airaider.report.state.get_global_report_state", lambda: state)
    monkeypatch.setattr(sys, "argv", ["ai-raider"])

    with pytest.raises(SystemExit) as caught:
        cli_main.main()

    assert caught.value.code == code
    assert "SCAN PAUSED" in capsys.readouterr().out


def test_budget_policy_pause_needs_a_budget(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    argv = ["ai-raider", "-n", "-t", "https://t.test", "--budget-policy", "pause"]
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit):
        cli_main.parse_arguments()
    assert "add --max-budget" in capsys.readouterr().err

    monkeypatch.setattr(sys, "argv", [*argv, "--max-budget", "5"])
    assert cli_main.parse_arguments().budget_policy == "pause"

    monkeypatch.setattr(sys, "argv", argv[:4])
    assert cli_main.parse_arguments().budget_policy == "stop"
