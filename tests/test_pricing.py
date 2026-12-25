from __future__ import annotations

from unittest.mock import patch

import litellm
from agents.usage import Usage

from airaider.report.pricing import resolve_litellm_model
from airaider.report.usage import LLMUsageLedger


def test_resolves_common_bare_model_names() -> None:
    # Use a controlled catalog so this exercises the resolver's logic, not
    # LiteLLM's live model_cost map — which is version-dependent and churns
    # (model ids are added, removed, or split across providers over time, which
    # repeatedly broke this test as written against the live catalog).
    original = litellm.model_cost
    litellm.model_cost = {
        # Bare entry that names its own provider -> resolves to provider/name.
        "deepseek-v4-flash": {
            "litellm_provider": "deepseek",
            "input_cost_per_token": 1.0,
            "output_cost_per_token": 2.0,
        },
        # Only a provider-qualified id exists -> the bare name resolves to it.
        "xai/grok-4.5": {
            "input_cost_per_token": 1.0,
            "output_cost_per_token": 2.0,
        },
        # Already provider-qualified -> returned as-is.
        "minimax/MiniMax-M3": {
            "input_cost_per_token": 3.0,
            "output_cost_per_token": 4.0,
        },
    }
    try:
        resolve_litellm_model.cache_clear()
        assert resolve_litellm_model("deepseek-v4-flash") == "deepseek/deepseek-v4-flash"
        # The redundant `openai/` prefix is stripped before lookup.
        assert resolve_litellm_model("openai/deepseek-v4-flash") == "deepseek/deepseek-v4-flash"
        # The provider prefix comes from the catalog; assert only the suffix.
        grok = resolve_litellm_model("grok-4.5")
        assert grok is not None and grok.endswith("/grok-4.5")
        # A provider-qualified id stays deterministic.
        assert resolve_litellm_model("minimax/MiniMax-M3") == "minimax/MiniMax-M3"
    finally:
        litellm.model_cost = original
        resolve_litellm_model.cache_clear()


def test_resolver_never_picks_a_provider_that_logs_in_interactively() -> None:
    # Pricing through github_copilot/ makes LiteLLM open a device login and
    # block until someone approves it, which froze the scan's event loop.
    price = {"input_cost_per_token": 3.0, "output_cost_per_token": 4.0}
    catalog = {
        "github_copilot/claude-x": {},
        "chatgpt/claude-x": {},
        "github_copilot/only-here": {},
        "vercel/claude-x": price,
    }
    with patch.object(litellm, "model_cost", catalog):
        resolve_litellm_model.cache_clear()
        assert resolve_litellm_model("openrouter/anthropic/claude-x") == "vercel/claude-x"
        assert resolve_litellm_model("only-here") is None
    resolve_litellm_model.cache_clear()


def test_resolver_returns_none_for_unresolvable_model() -> None:
    resolve_litellm_model.cache_clear()
    assert resolve_litellm_model("provider/not-a-real-model") is None


def test_ledger_uses_estimate_when_routed_provider_reports_no_cost() -> None:
    usage = Usage()
    usage.requests = 1
    usage.input_tokens = 1000
    usage.output_tokens = 200
    usage.total_tokens = 1200
    ledger = LLMUsageLedger()

    with patch("litellm.completion_cost", return_value=0.42):
        ledger.record(agent_id="a", usage=usage, model="openai/deepseek-v4-flash")

    assert ledger.total_cost == 0.42


def test_ledger_prefers_observed_cost_over_estimate() -> None:
    usage = Usage()
    usage.requests = 1
    usage.input_tokens = 1000
    usage.output_tokens = 200
    usage.total_tokens = 1200
    ledger = LLMUsageLedger()

    with patch("litellm.completion_cost", return_value=0.42):
        ledger.record(agent_id="a", usage=usage, model="deepseek/deepseek-v4-flash")
    ledger.record_observed_cost(0.17)

    assert ledger.total_cost == 0.17


def test_hydrated_estimate_continues_accumulating_new_estimates() -> None:
    usage = Usage()
    usage.requests = 1
    usage.input_tokens = 1000
    usage.output_tokens = 200
    usage.total_tokens = 1200
    ledger = LLMUsageLedger()
    ledger.hydrate({"cost": 0.42})

    with patch("litellm.completion_cost", return_value=0.17):
        ledger.record(agent_id="a", usage=usage, model="openai/deepseek-v4-flash")

    assert ledger.total_cost == 0.59


def test_zero_cost_disables_both_observed_and_estimated_costs() -> None:
    usage = Usage()
    usage.requests = 1
    usage.input_tokens = 1000
    usage.output_tokens = 200
    usage.total_tokens = 1200
    ledger = LLMUsageLedger()
    ledger.zero_cost = True

    with patch("litellm.completion_cost", return_value=0.42) as estimate:
        ledger.record(agent_id="a", usage=usage, model="deepseek-v4-flash")
        ledger.record_observed_cost(1.0)

    estimate.assert_not_called()
    assert ledger.total_cost == 0.0


def test_resolver_uses_provider_when_bare_entry_has_one() -> None:
    original = litellm.model_cost
    litellm.model_cost = {
        "example": {
            "litellm_provider": "example-provider",
            "input_cost_per_token": 1.0,
            "output_cost_per_token": 2.0,
        }
    }
    try:
        resolve_litellm_model.cache_clear()
        assert resolve_litellm_model("example") == "example-provider/example"
    finally:
        litellm.model_cost = original
        resolve_litellm_model.cache_clear()


def test_resolver_does_not_guess_between_differently_priced_providers() -> None:
    original = litellm.model_cost
    litellm.model_cost = {
        "provider-a/example": {
            "input_cost_per_token": 1.0,
            "output_cost_per_token": 2.0,
        },
        "provider-b/example": {
            "input_cost_per_token": 3.0,
            "output_cost_per_token": 4.0,
        },
    }
    try:
        resolve_litellm_model.cache_clear()
        assert resolve_litellm_model("example") is None
    finally:
        litellm.model_cost = original
        resolve_litellm_model.cache_clear()
