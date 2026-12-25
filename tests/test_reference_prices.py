"""Our own price table: a last resort that keeps ``--max-budget`` working."""

from __future__ import annotations

import argparse
import re
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import litellm
import pytest
from agents.usage import Usage
from litellm.litellm_core_utils.get_model_cost_map import GetModelCostMap
from openai.types.responses.response_usage import InputTokensDetails

from airaider.config import loader
from airaider.config.settings import Settings
from airaider.interface.budget_check import check_budget_prices, wait_for_reported_costs
from airaider.interface.utils import build_final_stats_text
from airaider.report import model_prices, pricing
from airaider.report.audit import AuditContext
from airaider.report.html import _header
from airaider.report.i18n import set_report_lang
from airaider.report.model_prices import (
    model_price,
    normalized_model,
    parse_model_prices,
    run_prices,
)
from airaider.report.reference_prices import REFERENCE_PRICES
from airaider.report.state import ReportState, litellm_cost_callback, set_global_report_state
from airaider.report.usage import LLMUsageLedger


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


ROOT = Path(__file__).resolve().parents[1]
DEFAULT = "openrouter/z-ai/glm-5.3"
SDK_NATIVE = "openai/gpt-5.4"
# The price list inside the installed LiteLLM; tests replace the loader.
_bundled_prices = GetModelCostMap.load_local_model_cost_map


def _use_price_map(monkeypatch: pytest.MonkeyPatch, prices: dict[str, Any]) -> None:
    monkeypatch.setattr(litellm, "model_cost", dict(prices))
    monkeypatch.setattr(
        GetModelCostMap, "load_local_model_cost_map", staticmethod(lambda: dict(prices))
    )
    monkeypatch.setattr(model_prices, "_filled", None)
    monkeypatch.setattr(pricing, "bundled_only_models", set())
    pricing.resolve_litellm_model.cache_clear()
    litellm.utils._invalidate_model_cost_lowercase_map()


@pytest.fixture(autouse=True)
def configure(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[..., Settings]]:
    """A LiteLLM without any price, and settings that ignore the machine's own."""
    for name in Settings.model_fields:
        monkeypatch.delenv(name.upper(), raising=False)
    for name in ("AIRAIDER_LLM", "AIRAIDER_EFFORT_LLMS", "AIRAIDER_DEDUPE_MODEL", "LLM_API_BASE"):
        monkeypatch.delenv(name, raising=False)
    for name in ("OPENAI_API_BASE", "OPENAI_BASE_URL", "LITELLM_BASE_URL", "OLLAMA_API_BASE"):
        monkeypatch.delenv(name, raising=False)

    def _configure(**env: str) -> Settings:
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        settings = Settings()
        monkeypatch.setattr(loader, "_cached", settings)
        return settings

    run_prices.clear()
    _use_price_map(monkeypatch, {})
    _configure(AIRAIDER_LLM=DEFAULT)
    yield _configure
    run_prices.clear()
    monkeypatch.undo()
    pricing.resolve_litellm_model.cache_clear()
    litellm.utils._invalidate_model_cost_lowercase_map()


@pytest.fixture
def state() -> Iterator[ReportState]:
    report_state = ReportState("reference-prices")
    set_global_report_state(report_state)
    yield report_state
    set_global_report_state(None)


def _call(model: str = DEFAULT, **usage: Any) -> None:
    provider, _, name = model.partition("/")
    tokens = {"prompt_tokens": 1_000_000, "completion_tokens": 0, "total_tokens": 1_000_000}
    litellm_cost_callback(
        {"model": name, "litellm_params": {"custom_llm_provider": provider}},
        {"model": name, "usage": {**tokens, **usage}},
    )


# --- documented models ------------------------------------------------------

# Names in the documentation that stand for whatever the reader runs.
_PLACEHOLDERS = {
    "azure/your-gpt5-deployment",
    "azure/gpt-5.4-deployment",
    "openai/local-model",
    "openai/your-model",
}
_DOCUMENTS = ("*.md", "docs/**/*.md*", "skills/**/*.md", "env.example", "action.yml", "*.sh")


def _documented_models() -> dict[str, str]:
    # "github/..." and "custom/..." are an action and a skill in our texts, not models.
    names = {str(getattr(p, "value", p)) for p in litellm.provider_list} - {"github", "custom"}
    providers = "|".join(re.escape(name) for name in sorted(names))
    # Up to the end of the name; "<" marks a placeholder and is skipped.
    model = re.compile(rf"(?<![\w./@-])(?:{providers})/[A-Za-z0-9][\w.:/-]*[\w](?![\w<])")
    setting = re.compile(r"""AIRAIDER_LLM["']?\s*[=:]\s*["']?([a-z][\w.-]*/[\w.:/-]*\w)""")
    found: dict[str, str] = {}
    for pattern in _DOCUMENTS:
        for path in ROOT.glob(pattern):
            if path.name == "CHANGELOG.md":
                continue
            text = path.read_text(encoding="utf-8")
            for name in [*model.findall(text), *setting.findall(text)]:
                found.setdefault(name, str(path.relative_to(ROOT)))
    return found


def test_every_documented_model_has_a_price(monkeypatch: pytest.MonkeyPatch) -> None:
    documented = _documented_models()
    assert DEFAULT in documented
    assert documented.keys() >= _PLACEHOLDERS, "remove names that are no longer documented"

    _use_price_map(monkeypatch, _bundled_prices())

    missing = {
        name: where
        for name, where in documented.items()
        if name not in _PLACEHOLDERS and model_price(name) is None
    }
    assert missing == {}, "add these models to airaider/report/reference_prices.py"


def test_documented_models_stay_priced_without_litellm() -> None:
    """A user can have another LiteLLM version than our lock file."""
    unpriced = {
        name: where
        for name, where in _documented_models().items()
        if name not in _PLACEHOLDERS and model_price(name) is None
    }
    assert unpriced == {}, "add these models to airaider/report/reference_prices.py"


def test_every_entry_is_usable_and_has_a_source_and_a_date() -> None:
    for name, entry in REFERENCE_PRICES.items():
        assert name == normalized_model(name)
        assert entry.input > 0, name
        assert entry.output > 0, name
        assert entry.cache_read is None or 0 < entry.cache_read <= entry.input, name
        assert entry.cache_write is None or entry.cache_write >= entry.input, name
        assert entry.source, name
        assert date.fromisoformat(entry.as_of) <= date.today(), name  # noqa: DTZ011


# --- precedence -------------------------------------------------------------


def test_a_call_is_priced_by_the_best_source(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    def charged(**usage: Any) -> tuple[float, bool]:
        before = state.get_total_llm_usage()
        _call(**usage)
        after = state.get_total_llm_usage()
        grew = after["reference_priced_requests"] > before["reference_priced_requests"]
        return round(after["cost"] - before["cost"], 6), grew

    assert charged() == (1.4, True)

    entry = {
        "litellm_provider": "openrouter",
        "mode": "chat",
        "input_cost_per_token": 3e-6,
        "output_cost_per_token": 3e-6,
    }
    _use_price_map(monkeypatch, {DEFAULT: entry})
    assert charged() == (3.0, False)

    run_prices.operator = parse_model_prices(f"{DEFAULT}=5,5")
    assert charged() == (5.0, False)

    assert charged(cost=7.0) == (7.0, False)


def test_the_source_of_a_price(configure: Callable[..., Settings]) -> None:
    def source(model: str, settings: Settings) -> str | None:
        price = model_price(model, settings)
        return price.source if price else None

    settings = configure()
    assert source(DEFAULT, settings) == "reference"
    assert source("openrouter/acme/unlisted-1", settings) is None

    # A proxy on this machine still leads to OpenRouter. An open model served under its
    # publisher's name does not lead to anyone who bills for it.
    settings = configure(LLM_API_BASE="http://127.0.0.1:8000/v1")
    assert source(DEFAULT, settings) == "reference"
    assert source("openai/zai-org/glm-5.3", settings) == "local"


# --- the estimate is visible ------------------------------------------------


def test_run_json_marks_the_estimated_part(state: ReportState) -> None:
    _call(cost=0.5)
    assert state.get_total_llm_usage()["cost_is_estimate"] is False

    _call()

    usage = state.get_total_llm_usage()
    assert usage["cost"] == pytest.approx(1.9)
    assert usage["cost_is_estimate"] is True
    assert usage["reference_priced_requests"] == 1
    assert usage["reference_priced_cost"] == pytest.approx(1.4)
    assert (usage["priced_requests"], usage["unpriced_requests"]) == (2, 0)

    resumed = LLMUsageLedger()
    resumed.hydrate(usage)
    record = resumed.to_record()
    assert record["cost_is_estimate"] is True
    assert record["reference_priced_requests"] == 1
    assert record["reference_priced_cost"] == pytest.approx(1.4)


def test_cached_tokens_have_their_own_price(state: ReportState) -> None:
    _call(prompt_tokens_details={"cached_tokens": 900_000})

    assert state.get_total_llm_cost() == pytest.approx(0.1 * 1.4 + 0.9 * 0.14)


def test_calls_that_bypass_litellm_are_estimated_too(state: ReportState) -> None:
    usage = Usage(
        requests=1,
        input_tokens=1_000_000,
        output_tokens=100_000,
        total_tokens=1_100_000,
        input_tokens_details=InputTokensDetails(cached_tokens=400_000, cache_write_tokens=0),
    )
    state.record_sdk_usage(agent_id="a", usage=usage, model=SDK_NATIVE)

    record = state.get_total_llm_usage()
    assert record["cost"] == pytest.approx(0.6 * 2.5 + 0.4 * 0.25 + 0.1 * 15)
    assert record["cost_is_estimate"] is True
    assert record["agents"][0]["estimated_cost"] == pytest.approx(record["cost"])


@pytest.mark.parametrize(
    ("lang", "label"), [("en", "LLM cost (estimate)"), ("ru", "Стоимость LLM (оценка)")]
)
def test_reports_and_the_console_say_estimate(state: ReportState, lang: str, label: str) -> None:
    state.record_sdk_usage(
        agent_id="a",
        usage=Usage(requests=1, input_tokens=1_000_000, total_tokens=1_000_000),
        model=SDK_NATIVE,
    )
    usage = state.get_total_llm_usage()
    try:
        set_report_lang(lang)
        assert label in _header(AuditContext({"llm_usage": usage}, [], show_cost=True), {})
        exact = {**usage, "cost_is_estimate": False}
        assert label not in _header(AuditContext({"llm_usage": exact}, [], show_cost=True), {})
    finally:
        set_report_lang("en")
    assert "(estimate)" in build_final_stats_text(state).plain


def test_the_web_viewer_marks_an_estimate() -> None:
    """The bundle in Git is built by hand and has to follow the source."""
    viewer = ROOT / "airaider/interface/viewer"
    bundles = list((viewer / "static/assets").glob("*.js"))
    for path in [viewer / "frontend/src/components/RunDetails.tsx", *bundles]:
        assert "cost_is_estimate" in path.read_text(encoding="utf-8"), path.name


# --- the start of a scan ----------------------------------------------------


async def test_a_run_starts_with_a_note_unless_the_provider_reports_costs() -> None:
    args = argparse.Namespace(max_budget_usd=10.0, allow_unpriced=False)

    (note,) = check_budget_prices(args)
    assert DEFAULT in note
    assert "estimate" in note
    assert REFERENCE_PRICES[DEFAULT].as_of in note

    _call(cost=0.0001)
    await wait_for_reported_costs([DEFAULT])
    assert check_budget_prices(args) == []


async def test_the_preflight_waits_for_a_better_price_than_ours(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    waits: list[float] = []

    async def sleep(seconds: float) -> None:
        waits.append(seconds)
        _call(cost=0.0001)

    monkeypatch.setattr(
        "airaider.interface.budget_check.asyncio",
        SimpleNamespace(sleep=sleep, get_running_loop=lambda: SimpleNamespace(time=lambda: 0.0)),
    )

    await wait_for_reported_costs([DEFAULT])

    assert len(waits) == 1
