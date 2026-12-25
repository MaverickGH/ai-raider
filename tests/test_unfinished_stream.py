"""A streamed call that never reaches its end still counts toward the budget."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import litellm
import pytest
from agents import Agent, ModelSettings, RunConfig, Runner
from agents.models.interface import ModelTracing
from agents.run_internal.model_retry import apply_retry_attempt_usage
from agents.usage import Usage

from airaider.config import loader
from airaider.config.models import AiRaiderProvider, configure_sdk_model_defaults
from airaider.config.settings import Settings
from airaider.core.hooks import BudgetExceededError, BudgetUnknownError, ReportUsageHooks
from airaider.llm.unfinished_stream import StreamMeter
from airaider.report.model_prices import parse_model_prices, run_prices
from airaider.report.state import ReportState, set_global_report_state
from airaider.report.usage import LLMUsageLedger


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


# The same server through LiteLLM and through the SDK's own OpenAI client.
CLIENTS = ["hosted_vllm/m", "openai/m"]
PROMPT = "word " * 2000


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    mode = "stall"
    calls = 0
    release = threading.Event()

    def log_message(self, *args: Any) -> None:
        pass

    def _chunk(self, data: bytes) -> None:
        self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
        self.wfile.flush()

    def _event(self, delta: dict[str, Any], finish: str | None = None, **extra: Any) -> None:
        choice = {"index": 0, "delta": delta, "finish_reason": finish}
        body = {"id": "c1", "object": "chat.completion.chunk", "created": 1, "model": "m"}
        self._chunk(
            b"data: " + json.dumps({**body, "choices": [choice], **extra}).encode() + b"\n\n"
        )

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers["Content-Length"]))
        type(self).calls += 1
        if self.mode == "refuse":
            self.send_response(400)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        with contextlib.suppress(OSError):
            self._event({"role": "assistant", "content": "partial answer"})
            if self.mode == "stall":
                self.release.wait(20)
            if self.mode in {"stall", "break"}:
                self.close_connection = True
                return
            usage = {"prompt_tokens": 1000, "completion_tokens": 0, "total_tokens": 1000}
            self._event({}, "stop", usage=usage)
            self._chunk(b"data: [DONE]\n\n")
            self.wfile.write(b"0\r\n\r\n")


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> Iterator[type[_Handler]]:
    http = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    monkeypatch.setenv("LLM_API_BASE", f"http://127.0.0.1:{http.server_address[1]}/v1")
    monkeypatch.setattr(_Handler, "calls", 0)
    _Handler.release.clear()
    yield _Handler
    _Handler.release.set()
    http.shutdown()
    http.server_close()


@pytest.fixture
def scan(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[..., ReportState]]:
    def start(model: str, *, price: str | None = "10,10", idle: str = "2") -> ReportState:
        monkeypatch.setenv("AIRAIDER_LLM", model)
        monkeypatch.setenv("LLM_API_KEY", "local-test")
        monkeypatch.setenv("LLM_STREAM_IDLE_TIMEOUT", idle)
        settings = Settings()
        monkeypatch.setattr(loader, "_cached", settings)
        monkeypatch.setattr(litellm, "success_callback", [])
        monkeypatch.setattr(litellm, "_async_success_callback", [])
        configure_sdk_model_defaults(settings)
        monkeypatch.setattr(
            run_prices, "operator", parse_model_prices(f"{model}={price}") if price else {}
        )
        if price is None:
            # The loopback address of the test server would count as free.
            monkeypatch.setattr("airaider.report.usage.fixed_price", lambda _model: None)
        state = ReportState("unfinished")
        set_global_report_state(state)
        return state

    # The set-up copies the key to the variable of the provider, where later tests would see it.
    with patch.dict(os.environ):
        yield start


async def _run(model: str, hooks: ReportUsageHooks) -> None:
    agent: Agent[Any] = Agent(name="a", model=AiRaiderProvider().get_model(model))
    result = Runner.run_streamed(
        agent, PROMPT, context={"agent_id": "a"}, hooks=hooks, run_config=RunConfig()
    )
    async for _ in result.stream_events():
        pass


def _counts(state: ReportState) -> tuple[int, int, int]:
    usage = state.get_total_llm_usage()
    return usage["priced_requests"], usage["unpriced_requests"], usage["unfinished_requests"]


@pytest.mark.parametrize("mode", ["stall", "break"])
@pytest.mark.parametrize("model", CLIENTS)
async def test_a_stream_that_breaks_off_is_estimated_and_the_limit_holds(
    server: type[_Handler],
    scan: Callable[..., ReportState],
    monkeypatch: pytest.MonkeyPatch,
    model: str,
    mode: str,
) -> None:
    monkeypatch.setattr(server, "mode", mode)
    state = scan(model)
    hooks = ReportUsageHooks(model=model, max_budget_usd=0.03)

    for _ in range(2):
        with pytest.raises(Exception) as failure:
            await _run(model, hooks)
        assert not isinstance(failure.value, BudgetExceededError)
    with pytest.raises(BudgetExceededError):
        await _run(model, hooks)

    assert server.calls == 2
    assert _counts(state) == (2, 0, 2)
    usage = state.get_total_llm_usage()
    # About 2000 input tokens at 10 USD per million, twice, and a few of the answer.
    assert usage["cost"] == pytest.approx(0.04, rel=0.1)
    assert usage["unfinished_cost"] == usage["cost"]
    assert usage["cost_is_estimate"] is True
    assert usage["total_tokens"] == 0


@pytest.mark.parametrize("model", CLIENTS)
async def test_a_cancelled_stream_is_estimated_once(
    server: type[_Handler],
    scan: Callable[..., ReportState],
    monkeypatch: pytest.MonkeyPatch,
    model: str,
) -> None:
    monkeypatch.setattr(server, "mode", "stall")
    state = scan(model, idle="60")
    stream = _stream(model)
    started = asyncio.Event()

    async def read() -> None:
        async for _ in stream:
            started.set()

    task = asyncio.create_task(read())
    await asyncio.wait_for(started.wait(), 10)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    # Time for a late callback, which would count the call twice.
    await asyncio.sleep(0.5)

    assert _counts(state) == (1, 0, 1)


def _stream(model: str) -> Any:
    return (
        AiRaiderProvider()
        .get_model(model)
        .stream_response(
            None,
            PROMPT,
            ModelSettings(),
            [],
            None,
            [],
            ModelTracing.DISABLED,
            previous_response_id=None,
            conversation_id=None,
            prompt=None,
        )
    )


@pytest.mark.parametrize("model", CLIENTS)
async def test_an_abandoned_stream_is_estimated(
    server: type[_Handler],
    scan: Callable[..., ReportState],
    monkeypatch: pytest.MonkeyPatch,
    model: str,
) -> None:
    monkeypatch.setattr(server, "mode", "stall")
    state = scan(model, idle="60")
    stream = _stream(model)
    await anext(stream)
    await stream.aclose()
    assert _counts(state) == (1, 0, 1)


@pytest.mark.parametrize("model", CLIENTS)
async def test_three_unfinished_streams_without_a_price_stop_the_scan(
    server: type[_Handler],
    scan: Callable[..., ReportState],
    monkeypatch: pytest.MonkeyPatch,
    model: str,
) -> None:
    monkeypatch.setattr(server, "mode", "break")
    state = scan(model, price=None)
    hooks = ReportUsageHooks(model=model, max_budget_usd=100)

    for _ in range(3):
        with pytest.raises(Exception) as failure:
            await _run(model, hooks)
        assert not isinstance(failure.value, BudgetUnknownError)
    with pytest.raises(BudgetUnknownError):
        await _run(model, hooks)

    assert server.calls == 3
    assert _counts(state) == (0, 3, 3)
    assert state.get_total_llm_usage()["cost_is_estimate"] is False


@pytest.mark.parametrize("model", CLIENTS)
async def test_a_finished_or_refused_call_is_not_an_unfinished_one(
    server: type[_Handler],
    scan: Callable[..., ReportState],
    monkeypatch: pytest.MonkeyPatch,
    model: str,
) -> None:
    state = scan(model)
    hooks = ReportUsageHooks(model=model)
    monkeypatch.setattr(server, "mode", "refuse")
    with pytest.raises(Exception):  # noqa: B017
        await _run(model, hooks)
    assert _counts(state) == (0, 0, 0)

    monkeypatch.setattr(server, "mode", "ok")
    await _run(model, hooks)
    await asyncio.sleep(0.5)

    assert _counts(state) == (1, 0, 0)
    assert state.get_total_llm_cost() == pytest.approx(0.01)
    assert state.get_total_llm_usage()["cost_is_estimate"] is False


def _event(kind: str, **fields: Any) -> SimpleNamespace:
    return SimpleNamespace(type=kind, **fields)


def _meter(**overrides: Any) -> StreamMeter:
    values = {"instructions": "", "model_input": PROMPT, "tools": [], **overrides}
    return StreamMeter("openai/m", **values)


def test_an_incomplete_response_counts_what_it_reports(scan: Callable[..., ReportState]) -> None:
    state = scan("openai/m")
    usage = SimpleNamespace(
        input_tokens=500_000,
        output_tokens=500_000,
        total_tokens=1_000_000,
        input_tokens_details=None,
        output_tokens_details=None,
    )
    meter = _meter()
    meter.see(_event("response.incomplete", response=SimpleNamespace(usage=usage)))
    meter.close()
    meter.close()

    assert state.get_total_llm_cost() == pytest.approx(10.0)
    assert state.get_total_llm_usage()["cost_is_estimate"] is False


def test_an_image_is_not_counted_by_the_length_of_its_data() -> None:
    image = {"type": "input_image", "image_url": "data:image/png;base64," + "iVBORw0K" * 50_000}
    items = [{"role": "user", "content": [{"type": "input_text", "text": "look"}, image]}]
    assert 1000 <= _meter(model_input=items)._estimate().input_tokens < 1100


def test_the_received_text_and_the_tools_are_counted() -> None:
    tool = SimpleNamespace(name="t", description=PROMPT, params_json_schema={"type": "object"})
    meter = _meter(tools=[tool])
    meter.see(_event("response.output_text.delta", delta="word " * 100))
    meter.see(_event("response.function_call_arguments.delta", delta="word " * 100))
    usage = meter._estimate()
    assert usage.input_tokens == pytest.approx(4000, rel=0.1)
    assert usage.output_tokens == pytest.approx(200, rel=0.1)


def test_the_estimate_survives_a_resume_and_a_free_model_adds_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(run_prices, "operator", parse_model_prices("openai/m=10,10"))
    first = LLMUsageLedger()
    used = Usage(requests=1, input_tokens=100_000, total_tokens=100_000)
    first.record_unfinished(model="openai/m", usage=used, estimated=True)
    record = first.to_record()
    resumed = LLMUsageLedger()
    resumed.hydrate(record)
    assert resumed.to_record() == record
    assert (record["cost"], record["unfinished_cost"]) == (1.0, 1.0)

    subscription = LLMUsageLedger()
    subscription.zero_cost = True
    subscription.record_unfinished(model="chatgpt/m", usage=used, estimated=True)
    assert subscription.total_cost == 0
    assert subscription.unfinished_requests == 0


def test_retried_attempts_are_not_counted_as_priced_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    """The SDK reports a retried turn as several requests, all but one without tokens."""
    monkeypatch.setattr(run_prices, "operator", parse_model_prices("openai/m=10,10"))
    ledger = LLMUsageLedger()
    used = Usage(requests=1, input_tokens=100_000, total_tokens=100_000)
    ledger.record_unfinished(model="openai/m", usage=used, estimated=True)
    ledger.record(agent_id="a", model="openai/m", usage=apply_retry_attempt_usage(used, 1))

    assert ledger.priced_requests == 2
    assert ledger.total_cost == pytest.approx(2.0)
