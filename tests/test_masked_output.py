"""Known secrets must not reach the terminal, whoever wrote the text that holds them."""

from __future__ import annotations

import importlib
import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest
from agents import Agent, RunItemStreamEvent
from agents.items import MessageOutputItem, ToolCallItem, ToolCallOutputItem
from openai.types.responses import (
    ResponseFunctionToolCall,
    ResponseOutputMessage,
    ResponseOutputText,
)

from airaider.authn.redaction import add_secret, clear_secrets
from airaider.interface import cli
from airaider.interface.pause_notice import pause_notice, stop_notice
from airaider.interface.tui.backend.controller import TuiController
from airaider.interface.tui.backend.live_view import TuiLiveView
from airaider.report.state import ReportState, get_global_report_state, set_global_report_state
from tests.test_tui_backend_controller import args


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


SECRET = "Zq7-Passw0rd-xyz"  # noqa: S105 - made up
main = importlib.import_module("airaider.interface.main")


@pytest.fixture(autouse=True)
def _secret(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.chdir(tmp_path)
    clear_secrets()
    add_secret(SECRET, "user_a password")
    yield
    clear_secrets()
    set_global_report_state(None)


def test_the_final_report_is_masked_when_it_is_stored() -> None:
    state = ReportState("demo")
    state.set_scan_config({"targets": []})
    state.update_scan_final_fields(f"Logged in with {SECRET}", SECRET, SECRET, SECRET)

    assert "Logged in with" in str(state.final_scan_result)
    for kept in (state.final_scan_result, state.scan_results, state.run_record):
        assert SECRET not in str(kept)

    state.mark_untrustworthy("network_enforcement_lost", "lost")
    assert SECRET not in str(state.final_scan_result)

    # A record from before the secret was known.
    path = state.get_run_dir() / "run.json"
    record = json.loads(path.read_text(encoding="utf-8"))
    record["scan_results"]["methodology"] = f"Used {SECRET}"
    path.write_text(json.dumps(record), encoding="utf-8")
    resumed = ReportState("demo")
    resumed.hydrate_from_run_dir()
    assert "Used" in str(resumed.final_scan_result)
    assert SECRET not in str(resumed.final_scan_result)


@pytest.mark.parametrize("crash", [False, True])
async def test_a_headless_scan_prints_no_secret(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], crash: bool
) -> None:
    async def scan(**_kwargs: Any) -> None:
        if crash:
            raise RuntimeError(f"provider refused the text: use {SECRET}")
        state = get_global_report_state()
        assert state is not None
        state.update_scan_final_fields(f"Logged in with {SECRET}", "m", "t", "r")

    async def nothing(*_args: Any) -> None:
        return None

    monkeypatch.setattr(cli, "run_airaider_scan", scan)
    monkeypatch.setattr(cli, "_resolve_sandbox_image", lambda: "image")
    monkeypatch.setattr(cli.session_manager, "cleanup", nothing)
    monkeypatch.setattr(cli.signal, "signal", lambda *_args: None)
    monkeypatch.setattr(cli.atexit, "register", lambda *_args: None)
    options = SimpleNamespace(
        targets_info=[], run_name="demo", instruction="", non_interactive=True
    )

    if crash:
        with pytest.raises(RuntimeError) as raised:
            await cli.run_cli(options)
        main._print_masked_traceback(raised.type, raised.value, raised.tb)
    else:
        await cli.run_cli(options)
    output = capsys.readouterr()
    assert ("provider refused the text" if crash else "Logged in with") in output.out
    assert SECRET not in output.out + output.err


def test_notices_about_an_ended_run_are_masked(capsys: pytest.CaptureFixture[str]) -> None:
    # The secret is cut by the length limit of the notice.
    detail = f"{'x' * 292}{SECRET}"
    stopped = stop_notice({"status": "failed", "stop": {"reason": "error", "detail": detail}})
    paused = pause_notice(
        SimpleNamespace(run_name="demo"),  # type: ignore[arg-type]
        {"status": "paused", "pause": {"reason": "rate_limited", "detail": detail}},
    )
    assert "xxx" in str(stopped)
    assert "xxx" in paused
    assert SECRET[:6] not in f"{stopped}{paused}"

    def step() -> list[str]:
        raise OSError(f"cannot delete {SECRET}")

    main._finish_step(step)
    printed = capsys.readouterr().out
    assert "cannot delete" in printed
    assert SECRET not in printed


def _events(agent: Agent[Any]) -> list[RunItemStreamEvent]:
    call = ResponseFunctionToolCall(
        arguments=json.dumps({"cmd": f"curl -d p={SECRET} https://app.example.com/login"}),
        call_id="1",
        name="exec_command",
        type="function_call",
    )
    output = {"call_id": "1", "output": SECRET, "type": "function_call_output"}
    said = ResponseOutputText(text=f"I log in with {SECRET}", type="output_text", annotations=[])
    message = ResponseOutputMessage(
        id="m", role="assistant", status="completed", type="message", content=[said]
    )
    return [
        RunItemStreamEvent(name="tool_called", item=ToolCallItem(agent=agent, raw_item=call)),
        RunItemStreamEvent(
            name="tool_output",
            item=ToolCallOutputItem(
                agent=agent,
                raw_item=output,  # type: ignore[arg-type]
                output=json.dumps({"body": f"hello {SECRET}"}),
            ),
        ),
        RunItemStreamEvent(
            name="message_output_created", item=MessageOutputItem(agent=agent, raw_item=message)
        ),
    ]


def test_the_live_view_holds_no_secret() -> None:
    view = TuiLiveView()
    controller = TuiController(args(), live_view=view)
    view.upsert_agent("a", name=f"login {SECRET}", status="failed", error_message=SECRET)
    for event in _events(Agent(name="a")):
        view.ingest_sdk_event("a", event)
    view.record_user_message("a", f"try {SECRET}")
    view.record_agent_error("a", f"bad request: {SECRET}")
    view.record_approval("a", f"Waiting for approval: {SECRET}")
    controller.error = f"failed: {SECRET}"
    controller.add_message(f"note: {SECRET}")

    shown = json.dumps(
        [controller.collection("events"), controller.collection("agents"), controller.snapshot()],
        default=str,
    )
    for text in ("curl -d", "hello ", "I log in with", "try ", "bad request", "Waiting", "note: "):
        assert text in shown
    assert SECRET not in shown
    assert SECRET not in str(view.events)


def test_a_secret_that_arrives_in_pieces_is_never_shown() -> None:
    view = TuiLiveView()
    shown = []
    for piece in ("The password is Zq7-Pas", "sw0r", "d-xyz", ", and it works."):
        data = SimpleNamespace(type="response.output_text.delta", delta=piece)
        view.ingest_sdk_event("a", SimpleNamespace(type="raw_response_event", data=data))
        shown.append(view.events[0]["data"]["content"])
    assert all("Zq7" not in text and "sw0r" not in text for text in shown)
    assert shown[-1].startswith("The password is ")
    assert shown[-1].endswith(", and it works.")
    assert len(view.events) == 1
