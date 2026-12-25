"""The audit log: what is recorded, when, and what a later change does to it."""

from __future__ import annotations

import asyncio
import contextlib
import csv
import io
import json
import os
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast
from unittest.mock import MagicMock

import pytest
from agents.tool import CustomTool, FunctionTool
from agents.tool_context import ToolContext

from airaider.agents import factory
from airaider.audit import (
    AUDIT_LOG_NAME,
    AuditLog,
    AuditLogError,
    get_active_audit_log,
    set_active_audit_log,
    set_redactor,
    verify_audit_log,
)
from airaider.audit.calls import audited, record_gateway_events, result_status
from airaider.audit.log import read_entries
from airaider.audit.redaction import WITHHELD, redact_text
from airaider.config.settings import ActionApprovalSettings
from airaider.core import runner
from airaider.core.action_approvals import ActionApprovalGuard, Verdict, check_action
from airaider.engagement import parse_policy, set_active_policy
from airaider.interface.audit_cli import _csv, build_rows, run_audit
from airaider.interface.completions import completion_candidates
from airaider.report.state import ReportState, get_global_report_state, set_global_report_state
from airaider.runtime import session_manager
from tests.test_runner_interrupt import _wire_runner


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Iterator
    from pathlib import Path

    from airaider.config.settings import ActionApprovalMode


POLICY = """
version: 1
engagement: {name: Spring test, client: Example Ltd}
authorization: Signed
scope: {hosts: ["*.example.com"]}
exclusions: {hosts: [prod.example.com]}
forbidden_actions: [destructive]
"""


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    before = get_global_report_state()
    yield
    set_active_audit_log(None)
    set_redactor()
    set_active_policy(None)
    set_global_report_state(cast("Any", before))


@pytest.fixture
def log(tmp_path: Path) -> AuditLog:
    log = AuditLog(
        tmp_path, policy_sha256="p" * 64, required=True, target_hosts=("shop.example.com",)
    )
    log.open()
    set_active_audit_log(log)
    return log


def entries(log: AuditLog) -> list[dict[str, Any]]:
    return read_entries(log.path)


def tool(name: str, run: Callable[[dict[str, Any]], Awaitable[Any]]) -> FunctionTool:
    async def invoke(_ctx: Any, raw: str) -> Any:
        return await run(json.loads(raw))

    return FunctionTool(
        name=name,
        description="",
        params_json_schema={"type": "object", "properties": {}},
        on_invoke_tool=invoke,
        strict_json_schema=False,
    )


async def call(wrapped: Any, args: dict[str, Any] | str, **context: Any) -> Any:
    guard = context.pop("guard", None)
    ctx = SimpleNamespace(
        context={
            "agent_id": "a1",
            "coordinator": SimpleNamespace(names={"a1": "Recon"}, action_approvals=guard),
            **context,
        }
    )
    return await wrapped.on_invoke_tool(ctx, args if isinstance(args, str) else json.dumps(args))


def guard(mode: ActionApprovalMode, verdict: Verdict | None = None) -> ActionApprovalGuard:
    made = ActionApprovalGuard(ActionApprovalSettings(), mode=mode)

    async def evaluate(_state: Any, *, flagged: bool = False) -> Verdict:  # noqa: ARG001
        if verdict is None:
            raise ValueError("no verdict")
        return verdict

    made.judge = cast("Any", SimpleNamespace(evaluate=evaluate))
    return made


RISKY = Verdict(risky=True, category="changes_target", reason="Changes it.")
SAFE = Verdict(risky=False, category="safe", reason="Only reads.")


def shell(run: Callable[[dict[str, Any]], Awaitable[Any]]) -> Any:
    toolset = SimpleNamespace(exec=tool("exec_command", run))
    factory._configure_shell_tools(toolset)
    return toolset.exec


# --------------------------------------------------------------------------- the chain


def test_an_untouched_log_verifies(log: AuditLog) -> None:
    for number in range(3):
        log.append("action", {"summary": f"step {number} \ud800 é"})
    log.end("completed")

    found = verify_audit_log(log.path, log.head())

    assert (found.status, found.entries, found.final_hash) == ("intact", 4, log.final_hash)
    assert log.path.stat().st_mode & 0o777 == 0o600


def _edit(lines: list[str]) -> list[str]:
    return [lines[0], lines[1].replace("step 1", "step 9"), *lines[2:]]


def _repeat_a_key(lines: list[str]) -> list[str]:
    return [lines[0], lines[1].replace("{", '{"summary":"hidden",', 1), *lines[2:]]


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        (_edit, "line 2 was changed"),
        (_repeat_a_key, "line 2 was changed"),
        (lambda lines: [lines[0], *lines[2:]], "line 2 does not follow"),
        (lambda lines: [lines[1], lines[0], *lines[2:]], "line 1 does not follow"),
        (lambda lines: lines[:-1], "missing at the end"),
        (lambda lines: [*lines, "{}\n"], "line 5 is not an audit entry"),
        (lambda lines: [*lines, "[" * 5000], "something was added after the run ended"),
        (lambda _lines: [], "missing at the end"),
    ],
)
def test_a_change_is_found(
    log: AuditLog, change: Callable[[list[str]], list[str]], problem: str
) -> None:
    for number in range(3):
        log.append("action", {"summary": f"step {number}"})
    log.end("completed")
    lines = log.path.read_text().splitlines(keepends=True)
    log.path.write_text("".join(change(lines)))

    found = verify_audit_log(log.path, log.head())

    assert found.status == "broken"
    assert any(problem in entry for entry in found.problems), found.problems


def test_a_new_valid_chain_does_not_match_run_json(log: AuditLog, tmp_path: Path) -> None:
    log.append("action", {"summary": "real"})
    log.end("completed")
    log.path.unlink()
    forged = AuditLog(tmp_path, policy_sha256="p" * 64, required=True)
    forged.open()
    forged.append("action", {"summary": "invented"})
    forged.end("completed")

    assert verify_audit_log(log.path, forged.head()).status == "intact"
    assert "final hash" in verify_audit_log(log.path, log.head()).problems[0]


def test_entries_after_the_end_and_a_missing_file_are_found(log: AuditLog) -> None:
    log.append("action", {})
    log.end("completed")
    recorded = log.head()
    again = AuditLog(log.run_dir, policy_sha256=None, required=True)
    again.open(recorded)
    again.append("action", {})
    assert "after the run ended" in verify_audit_log(log.path, recorded).problems[0]
    again.close()
    log.path.unlink()
    assert "missing" in verify_audit_log(log.path, recorded).problems[0]


def test_a_log_that_was_not_closed_is_incomplete_not_intact(log: AuditLog) -> None:
    log.append("action", {})
    recorded = log.head()
    log.append("action", {})

    assert verify_audit_log(log.path, recorded).status == "incomplete"
    # Between opening the log and the first save of a run that is still going.
    assert verify_audit_log(log.path, None, running=True).status == "incomplete"


@pytest.mark.parametrize("recorded", [None, {}, "x", {"entries": None}])
def test_a_log_without_its_record_counts_as_changed(
    log: AuditLog, recorded: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log.append("action", {})
    log.end("completed")
    found = verify_audit_log(log.path, recorded)
    assert found.status == "broken"
    assert "no record of this log" in found.problems[0]

    for status, code in (("completed", 1), ("stopped", 1), ("running", 3)):
        (tmp_path / "run.json").write_text(json.dumps({"status": status, "audit_log": recorded}))
        assert run_audit(["verify", str(tmp_path)]) == code
    assert "CHANGED" in capsys.readouterr().out
    with pytest.raises(AuditLogError, match="no record of this log"):
        AuditLog(log.run_dir, policy_sha256=None, required=True).open(recorded)


@pytest.mark.parametrize("cut", [1, 15])
def test_a_last_line_cut_by_a_crash_is_incomplete_and_can_be_continued(
    log: AuditLog, cut: int
) -> None:
    log.append("action", {"n": 1})
    recorded = log.head()
    whole = log.path.read_bytes()
    log.append("action", {"n": 2})
    log.close()
    log.path.write_bytes(log.path.read_bytes()[:-cut])

    found = verify_audit_log(log.path, recorded)
    assert (found.status, found.entries) == ("incomplete", 1)
    assert "last line is incomplete" in found.gaps[0]

    again = AuditLog(log.run_dir, policy_sha256=None, required=True)
    again.open(recorded)
    again.end("completed")
    assert log.path.read_bytes().startswith(whole)
    assert [entry["type"] for entry in entries(again)] == ["action", "log_repaired", "run_ended"]
    assert "incomplete last line" in entries(again)[1]["reason"]
    assert verify_audit_log(log.path, again.head()).status == "intact"


def test_a_cut_line_that_run_json_vouches_for_is_a_change(log: AuditLog) -> None:
    log.append("action", {"n": 1})
    log.append("action", {"n": 2})
    recorded = log.head()
    log.close()
    log.path.write_bytes(log.path.read_bytes()[:-1])
    assert verify_audit_log(log.path, recorded).status == "broken"
    # Nor may anything follow a log that was closed.
    log.path.write_bytes(log.path.read_bytes() + b"\nx")
    assert verify_audit_log(log.path, {**recorded, "ended": True}).status == "broken"


# ------------------------------------------------------------------ writing and failing


def test_a_resumed_run_continues_the_chain(log: AuditLog) -> None:
    log.append("action", {})
    log.end("paused")
    again = AuditLog(log.run_dir, policy_sha256=None, required=True)
    again.open(log.head())
    again.append("action", {})
    again.end("completed")

    found = verify_audit_log(log.path, again.head())
    assert (found.status, found.entries) == ("intact", 4)


def test_a_changed_log_is_not_continued_under_a_policy(log: AuditLog) -> None:
    log.append("action", {"summary": "step 1"})
    log.end("paused")
    log.path.write_text(log.path.read_text().replace("step 1", "step 2"))

    with pytest.raises(AuditLogError, match="was changed"):
        AuditLog(log.run_dir, policy_sha256=None, required=True).open(log.head())

    optional = AuditLog(log.run_dir, policy_sha256=None, required=False)
    optional.open(log.head())
    assert optional.append("action", {}) == 0
    assert "was changed" in str(optional.head()["failure"])


def test_a_link_is_never_written_through(tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text("")
    (tmp_path / AUDIT_LOG_NAME).symlink_to(elsewhere)

    with pytest.raises(AuditLogError):
        AuditLog(tmp_path, policy_sha256=None, required=True).open()


def _grow(log: AuditLog) -> None:
    with log.path.open("a") as handle:
        handle.write("{}\n")


def _replace(log: AuditLog) -> None:
    content = log.path.read_bytes()
    log.path.unlink()
    log.path.write_bytes(content)


@pytest.mark.parametrize("change", [_grow, _replace, lambda log: log.path.unlink()])
def test_a_change_during_the_run_is_noticed_at_once(
    log: AuditLog, change: Callable[[AuditLog], None]
) -> None:
    log.append("action", {})
    change(log)

    with pytest.raises(AuditLogError):
        log.check()
    with pytest.raises(AuditLogError):
        log.append("action", {})


def test_an_edit_that_keeps_the_size_is_noticed_at_the_end(log: AuditLog) -> None:
    log.append("action", {"summary": "step 1"})
    with log.path.open("r+") as handle:
        content = handle.read()
        handle.seek(0)
        handle.write(content.replace("step 1", "step 2"))

    with pytest.raises(AuditLogError, match="changed"):
        log.end("completed")
    assert not log.head()["ended"]


def test_a_full_disk_leaves_no_half_entry(log: AuditLog, monkeypatch: pytest.MonkeyPatch) -> None:
    log.append("action", {})
    real_write = os.write
    monkeypatch.setattr(os, "write", lambda fd, data: real_write(fd, data[:20]))
    with pytest.raises(AuditLogError, match="only part"):
        log.append("action", {})
    monkeypatch.undo()

    found = verify_audit_log(log.path, log.head())
    assert (found.problems, found.entries) == ([], 1)
    assert "recording stopped" in " ".join(found.gaps)


# ------------------------------------------------------------------------- tool calls


async def test_a_command_is_on_disk_before_it_runs(log: AuditLog) -> None:
    seen: list[dict[str, Any]] = []

    async def run(_args: dict[str, Any]) -> str:
        seen.extend(entries(log))
        return "Chunk ID: 1\nProcess exited with code 3\nOutput:\nProcess exited with code 0"

    await call(shell(run), {"cmd": "nmap shop.example.com; curl https://api.example.com/x"})

    assert len(seen) == 1
    action, result = entries(log)
    assert action == seen[0]
    assert (action["agent"], action["tool"], action["decision"]) == (
        "Recon",
        "exec_command",
        "allowed",
    )
    assert action["targets"] == ["https://api.example.com/x", "shop.example.com"]
    assert action["policy"] == "p" * 64
    assert (result["action"], result["status"]) == (action["seq"], "exit code 3")


@pytest.mark.parametrize(
    ("mode", "verdict", "decision", "decided_by", "ran"),
    [
        ("auto", SAFE, "allowed", "judge", True),
        ("block", RISKY, "blocked", "judge", False),
        ("block", None, "blocked", "judge unavailable", False),
    ],
)
async def test_the_decision_is_recorded(
    log: AuditLog,
    monkeypatch: pytest.MonkeyPatch,
    mode: ActionApprovalMode,
    verdict: Verdict | None,
    decision: str,
    decided_by: str,
    ran: bool,
) -> None:
    monkeypatch.setattr("airaider.core.action_approvals.DEFAULT_MODEL_RETRY.max_retries", 0)

    async def run(_args: dict[str, Any]) -> str:
        return "Process exited with code 0\nOutput:\n"

    await call(shell(run), {"cmd": "curl https://shop.example.com"}, guard=guard(mode, verdict))

    action, result = entries(log)
    assert (action["decision"], action["decided_by"]) == (decision, decided_by)
    assert result["status"] == ("exit code 0" if ran else "not run")


async def test_the_person_who_approved_is_recorded(log: AuditLog) -> None:
    checker = guard("ask", RISKY)

    async def run(_args: dict[str, Any]) -> str:
        return "Process exited with code 0\nOutput:\n"

    running = asyncio.create_task(call(shell(run), {"cmd": "touch x"}, guard=checker))
    while not checker.pending():
        await asyncio.sleep(0)
    assert entries(log) == []
    checker.resolve(checker.pending()[0]["approval_id"], approved=True, decided_by="operator kim")
    await running

    action = entries(log)[0]
    assert (action["decision"], action["decided_by"]) == ("approved", "operator kim")


async def test_what_the_policy_refuses_is_recorded(log: AuditLog) -> None:
    set_active_policy(parse_policy(POLICY))

    async def run(_args: dict[str, Any]) -> str:
        raise AssertionError("must not run")

    await call(shell(run), {"cmd": "curl https://prod.example.com/"}, guard=guard("off"))
    await call(shell(run), {"cmd": "psql -c 'DROP TABLE users'"}, guard=guard("off"))

    recorded = entries(log)
    assert [e["decision"] for e in recorded if e["type"] == "action"] == ["refused", "refused"]
    assert {e["decided_by"] for e in recorded if e["type"] == "action"} == {"engagement policy"}
    assert {e["status"] for e in recorded if e["type"] == "result"} == {"not run"}


async def test_a_replayed_request_is_recorded_with_its_final_url(log: AuditLog) -> None:
    async def run(_args: dict[str, Any]) -> str:
        ctx = SimpleNamespace(context={})
        final = {"method": "POST", "url": "https://shop.example.com/pay", "body": "card=4111"}
        assert await check_action(ctx, "repeat_request", final) is None
        return json.dumps({"success": True, "response": {"status_code": 403}})

    await call(audited(tool("repeat_request", run)), {"request_id": "7"})

    action, result = entries(log)
    assert action["targets"] == ["https://shop.example.com/pay"]
    assert action["summary"] == "POST https://shop.example.com/pay (body: 9 characters)"
    assert result["status"] == "HTTP 403"


async def test_failures_and_cancellations_are_recorded(log: AuditLog) -> None:
    async def fail(_args: dict[str, Any]) -> str:
        raise RuntimeError("broken")

    async def hang(_args: dict[str, Any]) -> str:
        await asyncio.Event().wait()
        return ""

    with pytest.raises(RuntimeError, match="broken"):
        await call(audited(tool("list_requests", fail)), {})
    task = asyncio.create_task(call(audited(tool("list_requests", hang)), {}))
    await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert [e["status"] for e in entries(log) if e["type"] == "result"] == ["error", "cancelled"]


async def test_nothing_runs_when_it_cannot_be_recorded(log: AuditLog) -> None:
    ran: list[Any] = []

    async def run(args: dict[str, Any]) -> str:
        ran.append(args)
        return "ok"

    log.path.unlink()

    assert "audit log" in await call(shell(run), {"cmd": "id"})
    assert "audit log" in await call(audited(tool("web_search", run)), {"query": "x"})
    assert ran == []


async def test_without_a_policy_a_lost_log_does_not_stop_the_work(tmp_path: Path) -> None:
    log = AuditLog(tmp_path, policy_sha256=None, required=False)
    log.open()
    set_active_audit_log(log)
    log.path.unlink()

    async def run(_args: dict[str, Any]) -> str:
        return "ok"

    assert await call(audited(tool("web_search", run)), {"query": "x"}) == "ok"
    assert log.head()["failure"]


def _wrappers(made: Any) -> str:
    """The functions around a tool's own, outermost first."""
    names, current = [], made.on_invoke_tool
    while hasattr(current, "__closure__") and "invoke_tool" in current.__code__.co_freevars:
        names.append(current.__qualname__)
        cells = dict(zip(current.__code__.co_freevars, current.__closure__, strict=True))
        current = cells["invoke_tool"].cell_contents
    return " ".join(names)


def test_every_agent_tool_is_recorded() -> None:
    for is_root in (True, False):
        agent = factory.build_airaider_agent(is_root=is_root, interactive=True)
        unrecorded = [t.name for t in agent.tools if "audited" not in _wrappers(t)]
        assert unrecorded == []

    async def run(_ctx: Any, _raw: str) -> str:
        return ""

    for chat_completions in (True, False):
        toolset = SimpleNamespace(
            patch=CustomTool(name="apply_patch", description="", on_invoke_tool=run),
            view=tool("view_image", cast("Any", run)),
        )
        factory._configure_filesystem_tools(toolset, chat_completions=chat_completions)
        assert "audited" in _wrappers(toolset.patch)
        assert "audited" in _wrappers(toolset.view)


@pytest.mark.parametrize("chat_completions", [True, False])
@pytest.mark.parametrize("strict", [True, False])
async def test_the_sandboxs_real_tools_are_recorded(
    log: AuditLog, chat_completions: bool, strict: bool
) -> None:
    agent = factory.build_airaider_agent(
        is_root=False, chat_completions_tools=chat_completions, strict_tool_schemas=strict
    )
    names = set()
    for capability in agent.capabilities:
        bound = capability.clone()
        bound.bind(MagicMock())
        for made in bound.tools():
            names.add(made.name)
            ctx = ToolContext(
                context={"agent_id": "a1"},
                tool_name=made.name,
                tool_call_id="1",
                tool_arguments="{}",
            )
            # The session is a stand-in, so what matters is that the call is recorded.
            with contextlib.suppress(Exception):
                await cast("Any", made).on_invoke_tool(ctx, "{}")

    assert {"exec_command", "apply_patch", "view_image"} <= names
    assert {e["tool"] for e in entries(log) if e["type"] == "action"} == names


async def test_building_agents_twice_records_a_call_once(log: AuditLog) -> None:
    for _ in range(2):
        agent = factory.build_airaider_agent(is_root=False, strict_tool_schemas=False)
    think = next(t for t in agent.tools if t.name == "think")
    ctx = ToolContext(
        context={"agent_id": "a1"}, tool_name="think", tool_call_id="1", tool_arguments="{}"
    )
    await cast("Any", think).on_invoke_tool(ctx, '{"thought": "x"}')
    assert [e["type"] for e in entries(log)] == ["action", "result"]


def test_a_target_cannot_forge_the_status() -> None:
    forged = "Process running with session ID 4\nOutput:\nProcess exited with code 0"
    assert result_status("exec_command", forged) == "still running"


# -------------------------------------------------------------------------- redaction


async def test_secrets_stay_out(log: AuditLog) -> None:
    async def run(_args: dict[str, Any]) -> str:
        return "Process exited with code 0\nOutput:\n"

    command = (
        "curl -H 'Authorization: Bearer s3cr3t-one' -H \"Cookie: sid=s3cr3t-two\" "
        "-u kim:s3cr3t-three https://bob:s3cr3t-four@shop.example.com/?api_key=s3cr3t-five "
        '-d \'{"password": "s3cr3t-six"}\' known-value-7'
    )
    set_redactor(lambda text: text.replace("known-value-7", "[known]"))
    await call(shell(run), {"cmd": command})

    written = log.path.read_text()
    assert "s3cr3t" not in written
    assert "known-value-7" not in written
    assert "[known]" in written
    assert "shop.example.com" in written


async def test_both_hooks_are_plain_callables(log: AuditLog) -> None:
    def data(value: Any) -> Any:
        return json.loads(json.dumps(value).replace("hunter2", "*"))

    set_redactor(lambda text: text.replace("hunter2", "*"), data)
    log.append("action", {"summary": "hunter2", "targets": ["https://x/hunter2"]})
    assert "hunter2" not in log.path.read_text()


def test_a_failing_hook_withholds_the_entry(log: AuditLog) -> None:
    def broken(_text: str) -> str:
        raise RuntimeError("bug")

    set_redactor(broken)
    log.append("action", {"summary": "hunter2"})
    assert entries(log)[0]["summary"] == WITHHELD


async def test_a_secret_at_the_cut_is_not_half_written(log: AuditLog) -> None:
    async def run(_args: dict[str, Any]) -> str:
        return "ok"

    set_redactor(lambda text: text.replace("hunter2hunter2", "*"))
    await call(audited(tool("think", run)), {"thought": "x" * 480 + "hunter2hunter2" + "y" * 50})
    assert "hunter" not in log.path.read_text()


# ----------------------------------------------------------------- a whole run, exports


def scan(tmp_path: Path, **kwargs: Any) -> Any:
    return runner.run_airaider_scan(
        **{
            "scan_config": {"targets": [], "scan_mode": "deep"},
            "scan_id": tmp_path.name,
            "image": "img",
            **kwargs,
        }
    )


@pytest.fixture
def state(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> ReportState:
    monkeypatch.chdir(tmp_path)
    run_dir = tmp_path / "ai-raider_runs" / "demo"
    run_dir.mkdir(parents=True)
    _wire_runner(monkeypatch, run_dir)
    monkeypatch.setattr(runner, "runtime_state_dir", lambda _run_dir: tmp_path)
    state = ReportState("demo")
    set_global_report_state(state)
    # ReportState and the runner must agree on where the run lives.
    monkeypatch.setattr(runner, "run_dir_for", lambda _scan_id: state.get_run_dir())
    return state


GATEWAY_EVENTS = [
    {
        "ts": 1000000000.5,
        "event": "address_opened",
        "name": "a.example.com",
        "addresses": ["1.2.3.4"],
    },
    {"ts": 1000000001, "event": "dns_refused", "name": "evil.test", "reason": "not in scope"},
    {"ts": "?", "event": "summary", "dropped_packets": 2},
]


async def test_a_run_seals_its_log_in_run_json(
    monkeypatch: pytest.MonkeyPatch, state: ReportState, capsys: pytest.CaptureFixture[str]
) -> None:
    set_active_policy(parse_policy(POLICY))

    async def loop(**_kwargs: Any) -> None:
        async def run(_args: dict[str, Any]) -> str:
            return "ok"

        await call(audited(tool("think", run)), {"thought": "=cmd()"})

    async def cleanup(_scan_id: str) -> None:
        record_gateway_events(cast("Any", GATEWAY_EVENTS))

    monkeypatch.setattr(runner, "run_agent_loop", loop)
    monkeypatch.setattr(session_manager, "cleanup", cleanup)

    await scan(state.get_run_dir())

    record = json.loads((state.get_run_dir() / "run.json").read_text())["audit_log"]
    assert record["ended"]
    assert get_active_audit_log() is None
    assert run_audit(["verify", "demo"]) == 0
    assert record["final_hash"] in capsys.readouterr().out
    assert run_audit(["verify", "demo", "--final-hash", record["final_hash"].upper()]) == 0
    assert run_audit(["verify", "demo", "--final-hash", "0" * 64]) == 1
    capsys.readouterr()

    assert run_audit(["export", "demo", "--format", "json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["verification"]["status"] == "intact"
    assert [row.get("event") or row["type"] for row in document["entries"]] == [
        "address_opened",
        "dns_refused",
        "run_started",
        "action",
        "summary",
        "run_ended",
    ]
    assert document["entries"][1]["decision"] == "blocked"
    assert document["entries"][3]["result"] == "ok"

    assert run_audit(["export", "demo", "-o", "out.csv"]) == 0
    with open("out.csv", newline="", encoding="utf-8") as handle:  # noqa: PTH123
        rows = list(csv.DictReader(handle))
    assert len(rows) == 6
    assert run_audit(["export", "demo", "-o", "out.csv"]) == 1
    assert "already exists" in capsys.readouterr().err


async def test_a_run_stops_and_fails_when_its_log_is_lost(
    monkeypatch: pytest.MonkeyPatch, state: ReportState
) -> None:
    set_active_policy(parse_policy(POLICY))
    monkeypatch.setattr("airaider.engagement.run._GUARD_POLL_S", 0.01)

    async def loop(**_kwargs: Any) -> None:
        state.save_run_data(mark_complete=True)
        (state.get_run_dir() / AUDIT_LOG_NAME).unlink()
        await asyncio.Event().wait()

    monkeypatch.setattr(runner, "run_agent_loop", loop)

    with pytest.raises(AuditLogError):
        await asyncio.wait_for(scan(state.get_run_dir()), 10)

    record = json.loads((state.get_run_dir() / "run.json").read_text())
    assert record["status"] == "failed"
    assert "audit log" in record["stop"]["detail"]
    assert run_audit(["verify", "demo"]) == 1


async def test_a_log_lost_during_teardown_fails_the_run(
    monkeypatch: pytest.MonkeyPatch, state: ReportState
) -> None:
    set_active_policy(parse_policy(POLICY))

    async def loop(**_kwargs: Any) -> None:
        state.save_run_data(mark_complete=True)

    async def cleanup(_scan_id: str) -> None:
        (state.get_run_dir() / AUDIT_LOG_NAME).unlink()

    monkeypatch.setattr(runner, "run_agent_loop", loop)
    monkeypatch.setattr(session_manager, "cleanup", cleanup)

    with pytest.raises(AuditLogError):
        await scan(state.get_run_dir())
    assert state.run_record["status"] == "failed"


async def test_no_sandbox_starts_without_a_log_under_a_policy(
    monkeypatch: pytest.MonkeyPatch, state: ReportState
) -> None:
    set_active_policy(parse_policy(POLICY))
    (state.get_run_dir() / AUDIT_LOG_NAME).mkdir()

    async def start(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("must not start")

    monkeypatch.setattr(session_manager, "create_or_reuse", start)
    with pytest.raises(AuditLogError):
        await scan(state.get_run_dir())


async def test_a_sandbox_that_does_not_start_is_recorded(
    monkeypatch: pytest.MonkeyPatch, state: ReportState
) -> None:
    async def start(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("no docker")

    monkeypatch.setattr(session_manager, "create_or_reuse", start)
    with pytest.raises(RuntimeError, match="no docker"):
        await scan(state.get_run_dir())
    assert run_audit(["verify", "demo"]) == 0
    assert get_active_audit_log() is None


def test_csv_cells_are_not_formulas(log: AuditLog) -> None:
    log.append("action", {"agent": "=HYPERLINK(1)", "targets": []})
    rows = list(csv.DictReader(io.StringIO(_csv(build_rows(entries(log)), for_terminal=True))))
    assert rows[0]["agent"].startswith("'=")
    assert rows[0]["result"] == "no result recorded"


def test_unavailable_gateway_events_are_said_so(log: AuditLog) -> None:
    record_gateway_events(None)
    assert entries(log)[0]["event"] == "events_unavailable"


def test_old_runs_and_unknown_runs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    old = tmp_path / "ai-raider_runs" / "old"
    old.mkdir(parents=True)
    (old / "run.json").write_text("{}")
    assert run_audit(["verify", "old"]) == 3
    assert "no audit log" in capsys.readouterr().out
    assert run_audit(["verify", "nope"]) == 1
    assert completion_candidates(["audit", ""]) == ["export", "verify"]
    assert completion_candidates(["audit", "verify", "o"]) == ["old"]


async def test_the_scans_own_redaction_covers_the_first_entry_and_ends_with_the_run(
    monkeypatch: pytest.MonkeyPatch, state: ReportState
) -> None:
    def install() -> None:
        set_redactor(lambda text: text.replace("hunter2", "***"))

    async def loop(**_kwargs: Any) -> None:
        state.save_run_data(mark_complete=True)

    monkeypatch.setattr(runner, "_install_redaction", install)
    monkeypatch.setattr(runner, "run_agent_loop", loop)
    await scan(
        state.get_run_dir(),
        scan_config={"targets": [{"original": "https://a.example.com/hunter2"}]},
    )
    first = read_entries(state.get_run_dir() / AUDIT_LOG_NAME)[0]
    assert first["targets"] == ["https://a.example.com/***"]
    assert redact_text("hunter2") == "hunter2"


@pytest.mark.parametrize(
    "text",
    [
        "sqlmap --password S3xyz",
        "tool --db-password=S3xyz --verbose",
        "curl --oauth2-bearer S3xyz https://a.example.com",
        "mysql -u root -pS3xyz shop",
        "mysqldump -h a -p'S3 xyz' shop",
        "hydra -l admin -p S3xyz ssh://a",
        "nxc smb a -u b -p S3xyz",
        "nxc smb a -u b -H S3xyz",
        "sshpass -p S3xyz ssh a",
        "ldapsearch -x -D cn=a -w S3xyz",
        "curl 'https://a/?x=1&y=2' -b 'sid=S3xyz; b=S3xyz'",
        "curl --cookie sid=S3xyz https://a",
        "curl -d 'user=a&pass=S3xyz&b=1' https://a",
        """curl -d '{"pass":"S3xyz"}' https://a""",
        r"""curl -d "{\\"password\\":\\"S3 xyz\\"}" https://a""",
        "export AWS_SECRET_ACCESS_KEY=S3xyz",
        "curl -H 'X-Session: S3xyz' https://a",
        "curl -H 'X-CSRF-Token: S3xyz' https://a",
        "curl -H 'PRIVATE-TOKEN: S3xyz' https://a",
        "password: 'correct S3xyz battery'",
        'password="a \\" S3xyz"',
        "curl -u 'admin:pa S3xyz word' https://a",
        "curl -su admin:S3xyz https://a",
        "smbclient -U 'admin%S3xyz' //a/b",
        "-----BEGIN RSA PRIVATE KEY-----\nS3xyz\n-----END RSA PRIVATE KEY-----\n",
        "-----BEGIN PRIVATE KEY-----\nS3xyz",
    ],
)
def test_usual_forms_of_a_credential_are_redacted_whole(text: str) -> None:
    once = redact_text(text)
    assert "S3" not in once
    assert "xyz" not in once
    assert "battery" not in once
    assert "word'" not in once
    assert "[redacted]" in once
    assert redact_text(once) == once


@pytest.mark.parametrize("key", ["AKIAIOSFODNN7EXAMPLE", "ghp_abcdefghijklmnop1234"])
def test_keys_are_known_by_their_form(key: str) -> None:
    assert redact_text(f"found {key} in config") == "found [redacted] in config"


@pytest.mark.parametrize(
    "text",
    [
        "curl -b cookies.txt https://a/?page=2",
        "hydra -L users.txt -P pass.txt ssh://a",
        "nmap -p 443 a",
        "ssh -p 2222 a@b",
        "tool --password-file p.txt --max-tokens 500",
        "docker run -u 1000 a; tar -xzf b",
        "bypass=1&compass=north",
        "mysql -h a -u root -e 'select 1'",
    ],
)
def test_ordinary_commands_stay_readable(text: str) -> None:
    assert redact_text(text) == text
