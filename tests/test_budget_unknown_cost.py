"""``--max-budget`` must not stay silent when nothing tells what a call cost."""

from __future__ import annotations

import argparse
import asyncio
import importlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import litellm
import pytest
import yaml
from agents.usage import Usage
from litellm.litellm_core_utils.get_model_cost_map import GetModelCostMap

from airaider.config import loader
from airaider.config.models import _configure_litellm_compatibility
from airaider.config.settings import Settings
from airaider.core.agents import AgentCoordinator
from airaider.core.hooks import (
    UNPRICED_REQUEST_LIMIT,
    BudgetExceededError,
    BudgetPausedError,
    BudgetUnknownError,
    ReportUsageHooks,
)
from airaider.core.pause import ScanPausedError, run_until_paused
from airaider.interface import budget_check
from airaider.interface.budget_check import (
    UnpricedModelError,
    check_budget_prices,
    wait_for_reported_costs,
)
from airaider.interface.pause_notice import pause_notice, resume_command, stop_notice
from airaider.report import model_prices, pricing
from airaider.report.model_prices import (
    fill_price_gaps,
    model_price,
    parse_model_prices,
    run_prices,
)
from airaider.report.state import ReportState, litellm_cost_callback, set_global_report_state
from airaider.report.usage import LLMUsageLedger


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


cli_main: Any = importlib.import_module("airaider.interface.main")

UNPRICED = "openrouter/acme/unlisted-1"
_LLM_ENV = (
    "AIRAIDER_LLM",
    "AIRAIDER_EFFORT_LLMS",
    "AIRAIDER_DEDUPE_MODEL",
    "DEDUPE_LLM_API_BASE",
    "LLM_API_KEY",
    "OPENAI_API_KEY",
    "LLM_API_BASE",
    "OPENAI_API_BASE",
    "OPENAI_BASE_URL",
    "LITELLM_BASE_URL",
    "OLLAMA_API_BASE",
    "LM_STUDIO_API_BASE",
)


@pytest.fixture(autouse=True)
def _price_map(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """A small downloaded map and a small bundled one, so real prices cannot drift."""

    def entry(provider: str, price_in: float, price_out: float) -> dict[str, Any]:
        return {
            "litellm_provider": provider,
            "mode": "chat",
            "input_cost_per_token": price_in / 1e6,
            "output_cost_per_token": price_out / 1e6,
        }

    downloaded = {
        "gpt-priced": entry("openai", 5, 30),
        "gemini/zero": entry("gemini", 0, 0),
        "zai/both": entry("zai", 9, 9),
    }
    bundled = {
        "gpt-priced": entry("openai", 4, 20),
        "openrouter/z-ai/glm-5.3": entry("openrouter", 1.4, 4.4),
        "other/both": entry("other", 1, 1),
    }
    monkeypatch.setattr(litellm, "model_cost", downloaded)
    monkeypatch.setattr(GetModelCostMap, "load_local_model_cost_map", staticmethod(lambda: bundled))
    monkeypatch.setattr(model_prices, "_filled", None)
    monkeypatch.setattr(pricing, "bundled_only_models", set())
    pricing.resolve_litellm_model.cache_clear()
    litellm.utils._invalidate_model_cost_lowercase_map()
    yield
    monkeypatch.undo()
    pricing.resolve_litellm_model.cache_clear()
    litellm.utils._invalidate_model_cost_lowercase_map()


@pytest.fixture
def configure(monkeypatch: pytest.MonkeyPatch) -> Callable[..., Settings]:
    for name in _LLM_ENV:
        monkeypatch.delenv(name, raising=False)

    def _configure(**env: str) -> Settings:
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        settings = Settings()
        monkeypatch.setattr(loader, "_cached", settings)
        return settings

    return _configure


def _args(**values: Any) -> argparse.Namespace:
    return argparse.Namespace(**{"max_budget_usd": 10.0, "allow_unpriced": False, **values})


# --- price sources ----------------------------------------------------------


def test_bundled_prices_fill_gaps_without_replacing_downloaded_ones() -> None:
    assert fill_price_gaps() == 2
    assert fill_price_gaps() == 0

    assert litellm.model_cost["gpt-priced"]["input_cost_per_token"] == pytest.approx(5e-6)
    assert "openrouter/z-ai/glm-5.3" in litellm.model_cost
    # Matching by bare name must not turn a downloaded price into an ambiguous one.
    assert pricing.resolve_litellm_model("both") == "zai/both"


def test_the_default_model_is_priced(configure: Callable[..., Settings]) -> None:
    settings = configure(AIRAIDER_LLM="openrouter/z-ai/glm-5.3")

    price = model_price("openrouter/z-ai/glm-5.3", settings)

    assert price is not None
    assert price.source == "price_map"
    assert price.cost(1_000_000, 1_000_000) == pytest.approx(5.8)


def test_the_real_bundled_list_prices_the_default_model() -> None:
    text = (
        files("litellm")
        .joinpath("model_prices_and_context_window_backup.json")
        .read_text(encoding="utf-8")
    )
    entry = json.loads(text)["openrouter/z-ai/glm-5.3"]

    assert entry["input_cost_per_token"] > 0
    assert entry["output_cost_per_token"] > 0


def test_a_zero_in_the_price_map_is_not_a_free_model(configure: Callable[..., Settings]) -> None:
    assert model_price("gemini/zero", configure(AIRAIDER_LLM="gemini/zero")) is None


@pytest.mark.parametrize(
    ("model", "base", "source"),
    [
        ("ollama/qwen3", None, "local"),
        ("ollama/qwen3", "http://192.168.1.20:11434", "local"),
        ("lm_studio/qwen3", None, "local"),
        ("openai/qwen3", "http://localhost:1234/v1", "local"),
        ("openai/qwen3", "http://127.0.0.1:8000/v1", "local"),
        ("openai/qwen3", "http://[::1]:8000/v1", "local"),
        # LM Studio may serve a model that shares its name with a paid one.
        ("openai/gpt-priced", "http://localhost:1234/v1", "local"),
        # A local port can be a proxy to a paid provider: a known price wins.
        ("openai/gpt-priced", "http://localhost:4000/v1", "price_map"),
        # Neither a LAN gateway nor a remote Ollama proves that nobody pays.
        ("openai/qwen3", "http://192.168.1.20:4000/v1", None),
        ("ollama/qwen3", "https://ollama.example.com", None),
        ("openai/qwen3", "https://localhost.example.com/v1", None),
        ("ollama/qwen3:480b-cloud", None, None),
        ("chatgpt/gpt-priced", None, "subscription"),
        ("openrouter/acme/unlisted-1:free", None, "free"),
        (UNPRICED, None, None),
    ],
)
def test_where_a_price_comes_from(
    configure: Callable[..., Settings], model: str, base: str | None, source: str | None
) -> None:
    env = {"AIRAIDER_LLM": model, **({"LLM_API_BASE": base} if base else {})}

    price = model_price(model, configure(**env))

    assert (price.source if price else None) == source


def test_a_dedupe_model_on_its_own_endpoint_is_judged_by_that_endpoint(
    configure: Callable[..., Settings],
) -> None:
    settings = configure(
        AIRAIDER_LLM="openai/qwen3",
        LLM_API_BASE="http://localhost:1234/v1",
        AIRAIDER_DEDUPE_MODEL="openai/qwen3-judge",
        DEDUPE_LLM_API_BASE="https://api.example.com/v1",
    )

    assert model_price("openai/qwen3", settings) is not None
    assert model_price("openai/qwen3-judge", settings) is None


def test_operator_prices_from_the_flag_win_over_the_setting(
    configure: Callable[..., Settings],
) -> None:
    settings = configure(AIRAIDER_LLM=UNPRICED, AIRAIDER_MODEL_PRICES=f"{UNPRICED}=1,2; x/y=0,0")
    price = model_price(UNPRICED, settings)
    assert price is not None
    assert price.cost(1_000_000, 0) == pytest.approx(1.0)

    run_prices.operator = parse_model_prices(f"litellm/{UNPRICED}=3,4")

    price = model_price(UNPRICED, settings)
    assert price is not None
    assert price.cost(1_000_000, 1_000_000) == pytest.approx(7.0)


@pytest.mark.parametrize("text", ["m", "m=1", "m=1,2,3", "=1,2", "m=-1,2", "m=a,b", "m=nan,1"])
def test_unusable_operator_prices_are_rejected(text: str) -> None:
    with pytest.raises(ValueError, match="MODEL=INPUT,OUTPUT"):
        parse_model_prices(text)


# --- before the scan --------------------------------------------------------


@pytest.mark.parametrize(
    ("env", "role"),
    [
        ({"AIRAIDER_LLM": UNPRICED}, "main model"),
        (
            {"AIRAIDER_LLM": "openai/gpt-priced", "AIRAIDER_EFFORT_LLMS": "openai/unlisted"},
            "AIRAIDER_EFFORT_LLMS",
        ),
        (
            {"AIRAIDER_LLM": "openai/gpt-priced", "AIRAIDER_DEDUPE_MODEL": "deepseek/unlisted"},
            "AIRAIDER_DEDUPE_MODEL",
        ),
        (
            {"AIRAIDER_LLM": "chatgpt/gpt-priced", "AIRAIDER_DEDUPE_MODEL": "deepseek/unlisted"},
            "AIRAIDER_DEDUPE_MODEL",
        ),
    ],
)
def test_a_budget_with_an_unpriced_model_is_refused(
    configure: Callable[..., Settings], env: dict[str, str], role: str
) -> None:
    configure(**env)

    with pytest.raises(UnpricedModelError, match=role) as caught:
        check_budget_prices(_args())

    assert "--model-price" in str(caught.value)
    assert "--allow-unpriced" in str(caught.value)


def test_no_budget_needs_no_price(configure: Callable[..., Settings]) -> None:
    configure(AIRAIDER_LLM=UNPRICED)

    assert check_budget_prices(_args(max_budget_usd=None)) == []


def test_a_priced_run_starts_without_notes(configure: Callable[..., Settings]) -> None:
    configure(AIRAIDER_LLM="openai/gpt-priced")

    assert check_budget_prices(_args()) == []


def test_an_operator_price_lets_the_run_start(configure: Callable[..., Settings]) -> None:
    configure(AIRAIDER_LLM=UNPRICED)
    run_prices.operator = parse_model_prices(f"{UNPRICED}=1,2")

    assert check_budget_prices(_args()) == []


def test_accepting_an_unknown_cost_is_said_out_loud(configure: Callable[..., Settings]) -> None:
    configure(AIRAIDER_LLM=UNPRICED)

    (note,) = check_budget_prices(_args(allow_unpriced=True))

    assert "WARNING" in note
    assert "not capped" in note


def test_a_local_model_is_free_with_a_note(configure: Callable[..., Settings]) -> None:
    configure(AIRAIDER_LLM="ollama/qwen3")

    (note,) = check_budget_prices(_args())

    assert "local endpoint" in note
    assert "free" in note


def test_the_default_budget_of_the_action_is_refused_for_an_unpriced_model(
    configure: Callable[..., Settings],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    configure(AIRAIDER_LLM=UNPRICED)
    action = yaml.safe_load((Path(__file__).parents[1] / "action.yml").read_text(encoding="utf-8"))
    budget = float(action["inputs"]["max-budget"]["default"])

    async def warmed_up(**_kwargs: Any) -> None:
        return

    def started(_args: Any) -> None:
        pytest.fail("the scan was prepared")

    monkeypatch.setattr(cli_main, "warm_up_llm", warmed_up)
    monkeypatch.setattr(cli_main, "persist_current", lambda: None)
    monkeypatch.setattr(cli_main, "prepare_run", started)

    with pytest.raises(SystemExit) as caught:
        cli_main._bootstrap_scan(_args(max_budget_usd=budget))

    assert caught.value.code == 1
    assert "BUDGET CANNOT BE ENFORCED" in capsys.readouterr().out


async def test_a_cost_reported_in_the_preflight_call_is_enough(
    configure: Callable[..., Settings],
) -> None:
    configure(AIRAIDER_LLM=UNPRICED)
    response = {"usage": {"cost": 0.0001}}
    kwargs = {
        "model": "acme/unlisted-1",
        "litellm_params": {"custom_llm_provider": "openrouter"},
    }
    asyncio.get_running_loop().call_later(0.05, litellm_cost_callback, kwargs, response)

    await wait_for_reported_costs([UNPRICED])

    assert check_budget_prices(_args()) == []


async def test_waiting_for_a_reported_cost_ends(
    configure: Callable[..., Settings], monkeypatch: pytest.MonkeyPatch
) -> None:
    configure(AIRAIDER_LLM=UNPRICED)
    monkeypatch.setattr(budget_check, "_REPORTED_COST_WAIT_S", 0.1)

    await asyncio.wait_for(wait_for_reported_costs([UNPRICED]), 5)

    with pytest.raises(UnpricedModelError):
        check_budget_prices(_args())


# --- what a call cost -------------------------------------------------------


def _usage(tokens_in: int = 1_000_000, tokens_out: int = 0) -> Usage:
    return Usage(
        requests=1,
        input_tokens=tokens_in,
        output_tokens=tokens_out,
        total_tokens=tokens_in + tokens_out,
    )


def _callback(model: str, provider: str, **usage: Any) -> None:
    litellm_cost_callback(
        {"model": model, "litellm_params": {"custom_llm_provider": provider}}, {"usage": usage}
    )


@pytest.fixture
def state(configure: Callable[..., Settings]) -> ReportState:
    configure(AIRAIDER_LLM=UNPRICED)
    report_state = ReportState("unknown-cost")
    set_global_report_state(report_state)
    return report_state


def _tokens(count: int) -> dict[str, int]:
    return {"prompt_tokens": count, "completion_tokens": 0, "total_tokens": count}


def test_run_json_counts_priced_and_unpriced_requests(state: ReportState) -> None:
    _callback("acme/unlisted-1", "openrouter", **_tokens(10))
    _callback("acme/unlisted-1", "openrouter", cost=0.5, **_tokens(10))
    state.save_run_data()

    run_dir = state._run_dir
    assert run_dir is not None
    record = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    assert record["llm_usage"]["priced_requests"] == 1
    assert record["llm_usage"]["unpriced_requests"] == 1
    assert record["llm_usage"]["cost"] == pytest.approx(0.5)


def test_the_operator_price_is_charged_and_a_reported_cost_beats_it(state: ReportState) -> None:
    run_prices.operator = parse_model_prices(f"{UNPRICED}=2,8")

    _callback("acme/unlisted-1", "openrouter", **_tokens(1_000_000))
    assert state.get_total_llm_cost() == pytest.approx(2.0)

    _callback("acme/unlisted-1", "openrouter", cost=0.25, **_tokens(1_000_000))
    assert state.get_total_llm_cost() == pytest.approx(2.25)
    assert state.unpriced_llm_requests() == 0


def test_local_calls_are_priced_at_zero(configure: Callable[..., Settings]) -> None:
    configure(AIRAIDER_LLM="ollama/qwen3")
    report_state = ReportState("local")
    set_global_report_state(report_state)

    _callback("qwen3", "ollama_chat", **_tokens(1000))

    usage = report_state.get_total_llm_usage()
    assert (usage["cost"], usage["priced_requests"], usage["unpriced_requests"]) == (0, 1, 0)


def test_a_reported_cost_does_not_hide_calls_that_bypass_litellm(
    configure: Callable[..., Settings],
) -> None:
    configure(AIRAIDER_LLM="openai/gpt-priced", AIRAIDER_DEDUPE_MODEL="deepseek/x")
    ledger = LLMUsageLedger()
    ledger.record(agent_id="root", usage=_usage(), model="openai/gpt-priced")
    ledger.record_observed_cost(0.01)

    assert ledger.total_cost == pytest.approx(5.01)
    assert ledger.priced_requests == 2


def test_a_dedupe_call_does_not_replace_the_spend_of_the_main_model(
    configure: Callable[..., Settings],
) -> None:
    """Review finding 3, through the calls the scan itself makes."""
    configure(AIRAIDER_LLM="openai/gpt-priced", AIRAIDER_DEDUPE_MODEL="anthropic/claude-haiku-4-5")
    report_state = ReportState("dedupe-cost")
    set_global_report_state(report_state)
    report_state.record_sdk_usage(agent_id="root", model="openai/gpt-priced", usage=_usage())
    before = report_state.get_total_llm_cost()
    reply = litellm.ModelResponse(model="claude-haiku-4-5")
    reply._hidden_params = {"response_cost": 0.004}
    litellm_cost_callback({"model": "claude-haiku-4-5"}, reply)
    report_state.record_sdk_usage(
        agent_id="dedupe", model="anthropic/claude-haiku-4-5", usage=_usage(2000, 200)
    )

    assert before == pytest.approx(5.0)
    assert report_state.get_total_llm_cost() == pytest.approx(5.004)


def test_a_reply_without_token_counts_is_unpriced(configure: Callable[..., Settings]) -> None:
    configure(AIRAIDER_LLM="openai/gpt-priced")
    ledger = LLMUsageLedger()

    ledger.record(agent_id="root", usage=Usage(), model="openai/gpt-priced")
    ledger.record(agent_id="root", usage=None, model="openai/gpt-priced")

    assert ledger.unpriced_requests == 2


def test_a_paid_dedupe_model_counts_next_to_a_subscription(
    configure: Callable[..., Settings],
) -> None:
    configure(AIRAIDER_LLM="chatgpt/gpt-priced", AIRAIDER_DEDUPE_MODEL="openai/gpt-priced")
    ledger = LLMUsageLedger()
    ledger.zero_cost = True

    ledger.record(agent_id="root", usage=_usage(), model="chatgpt/gpt-priced")
    assert ledger.total_cost == 0.0
    ledger.record(agent_id="dedupe", usage=_usage(), model="openai/gpt-priced")
    assert ledger.total_cost == pytest.approx(5.0)


def test_counts_survive_a_resume_but_only_new_ones_stop_it() -> None:
    first = LLMUsageLedger()
    for _ in range(4):
        first.record_unpriced_request()
    first.record_observed_cost(1.0)

    resumed = LLMUsageLedger()
    resumed.hydrate(first.to_record())

    assert (resumed.priced_requests, resumed.unpriced_requests) == (1, 4)
    assert resumed.new_unpriced_requests == 0
    resumed.record_unpriced_request()
    assert (resumed.unpriced_requests, resumed.new_unpriced_requests) == (5, 1)


# --- during the scan --------------------------------------------------------


def _hooks(**options: Any) -> ReportUsageHooks:
    return ReportUsageHooks(model=UNPRICED, max_budget_usd=5.0, **options)


async def _start(hooks: ReportUsageHooks, coordinator: AgentCoordinator | None = None) -> None:
    wrapper: Any = SimpleNamespace(
        context={"agent_id": "root", "parent_id": None, "coordinator": coordinator}, usage=None
    )
    agent: Any = SimpleNamespace(name="root")
    await hooks.on_llm_start(wrapper, agent, None, [])


async def _end(hooks: ReportUsageHooks) -> None:
    wrapper: Any = SimpleNamespace(context={"agent_id": "root", "parent_id": None}, usage=None)
    agent: Any = SimpleNamespace(name="root")
    response: Any = SimpleNamespace(usage=_usage(10))
    await hooks.on_llm_end(wrapper, agent, response)


def _unpriced(state: ReportState, count: int) -> None:
    for _ in range(count):
        state.record_unpriced_llm_request()


async def test_a_few_calls_without_a_cost_do_not_end_the_scan(state: ReportState) -> None:
    _unpriced(state, UNPRICED_REQUEST_LIMIT - 1)
    hooks = _hooks()

    await _start(hooks)
    await _end(hooks)


async def test_the_stop_policy_ends_the_scan(state: ReportState) -> None:
    _unpriced(state, UNPRICED_REQUEST_LIMIT)
    hooks = _hooks()

    with pytest.raises(BudgetUnknownError, match="without a cost") as caught:
        await _end(hooks)
    with pytest.raises(BudgetUnknownError):
        await _start(hooks)

    assert isinstance(caught.value, BudgetExceededError)
    assert hooks.unknown_cost_reason


async def test_the_pause_policy_parks_until_the_operator_resumes(state: ReportState) -> None:
    _unpriced(state, UNPRICED_REQUEST_LIMIT)
    hooks = _hooks(budget_policy="pause")
    coordinator = AgentCoordinator()

    await _end(hooks)
    with pytest.raises(BudgetPausedError, match="without a cost"):
        await _start(hooks, coordinator)

    await coordinator.resume_budget()
    await _start(hooks, coordinator)
    _unpriced(state, UNPRICED_REQUEST_LIMIT)
    with pytest.raises(BudgetPausedError):
        await _start(hooks, coordinator)


async def test_an_attached_user_is_asked_instead_of_losing_the_scan(state: ReportState) -> None:
    _unpriced(state, UNPRICED_REQUEST_LIMIT)
    hooks = _hooks(interactive=True)

    with pytest.raises(BudgetPausedError):
        await _end(hooks)
    hooks.extend_budget()
    await _end(hooks)


async def test_an_accepted_unknown_cost_keeps_running(state: ReportState) -> None:
    _unpriced(state, 50)

    for policy in ("stop", "pause"):
        hooks = _hooks(allow_unpriced=True, budget_policy=policy)
        await _start(hooks)
        await _end(hooks)


async def test_no_limit_means_nothing_to_enforce(state: ReportState) -> None:
    _unpriced(state, 50)
    hooks = ReportUsageHooks(model=UNPRICED)

    await _start(hooks)
    await _end(hooks)


async def test_a_headless_pause_names_the_unknown_cost(state: ReportState) -> None:
    _unpriced(state, UNPRICED_REQUEST_LIMIT)
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)

    async def loop() -> None:
        await coordinator.park_for_budget("root")
        await asyncio.Event().wait()

    with pytest.raises(ScanPausedError) as caught:
        await asyncio.wait_for(run_until_paused(coordinator, loop()), 10)
    assert caught.value.reason == "budget_unknown"

    state.mark_paused(caught.value.reason, caught.value.detail)
    args = _args(run_name="r", budget_policy="pause", model_price=["a/b=1,2"])
    notice = pause_notice(args, state.run_record)
    assert "--model-price" in notice
    assert "Provider message" not in notice


def test_a_stopped_run_is_not_reported_as_clean(state: ReportState) -> None:
    state.mark_stopped("budget_unknown", "3 LLM calls came back without a cost")
    state.cleanup()

    assert state.run_record["status"] == "stopped"
    assert cli_main._scan_exit_code(state) == 1
    assert "--allow-unpriced" in (stop_notice(state.run_record) or "")

    state.set_scan_config({"targets": []})
    assert "stop" not in state.run_record


def test_the_resume_command_repeats_the_price_options() -> None:
    args = _args(run_name="r", model_price=["a/b=1,2"], allow_unpriced=True)

    command = resume_command(args, "provider_quota")

    assert "--model-price a/b=1,2 --allow-unpriced" in command


# --- a real call through LiteLLM --------------------------------------------


class _Model(BaseHTTPRequestHandler):
    reported_cost: float | None = None

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        usage: dict[str, Any] = {"prompt_tokens": 7, "completion_tokens": 2, "total_tokens": 9}
        if self.reported_cost is not None:
            usage["cost"] = self.reported_cost
        base = {"id": "gen-1", "created": 1, "model": body["model"]}
        if not body.get("stream"):
            message = {"role": "assistant", "content": "OK"}
            choice = {"index": 0, "finish_reason": "stop", "message": message}
            payload = {**base, "object": "chat.completion", "choices": [choice], "usage": usage}
            self._reply("application/json", json.dumps(payload))
            return
        delta = {"index": 0, "delta": {"role": "assistant", "content": "OK"}, "finish_reason": None}
        end = {"index": 0, "delta": {}, "finish_reason": "stop"}
        chunks = [
            {**base, "object": "chat.completion.chunk", "choices": [delta]},
            {**base, "object": "chat.completion.chunk", "choices": [end]},
            {**base, "object": "chat.completion.chunk", "choices": [end], "usage": usage},
        ]
        lines = "".join(f"data: {json.dumps(chunk)}\n\n" for chunk in chunks)
        self._reply("text/event-stream", lines + "data: [DONE]\n\n")

    def _reply(self, content_type: str, text: str) -> None:
        data = text.encode()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_args: Any) -> None:
        return


@pytest.fixture
def model_server() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Model)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/v1"
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("reported", [None, 0.25])
async def test_each_litellm_call_is_counted_once(
    state: ReportState,
    model_server: str,
    monkeypatch: pytest.MonkeyPatch,
    stream: bool,
    reported: float | None,
) -> None:
    monkeypatch.setattr(_Model, "reported_cost", reported)
    monkeypatch.setattr(litellm, "success_callback", [])
    monkeypatch.setattr(litellm, "_async_success_callback", [])
    _configure_litellm_compatibility()

    for _ in range(2):
        response = await litellm.acompletion(
            model=UNPRICED,
            messages=[{"role": "user", "content": "hi"}],
            api_base=model_server,
            api_key="local-test",
            stream=stream,
            num_retries=0,
        )
        if stream:
            async for _chunk in response:
                pass

    def counts() -> tuple[int, int]:
        usage = state.get_total_llm_usage()
        return usage["priced_requests"], usage["unpriced_requests"]

    deadline = asyncio.get_running_loop().time() + 5
    while sum(counts()) < 2 and asyncio.get_running_loop().time() < deadline:
        await asyncio.sleep(0.05)
    await asyncio.sleep(0.2)

    assert counts() == ((0, 2) if reported is None else (2, 0))
    assert state.get_total_llm_cost() == pytest.approx(2 * (reported or 0))
