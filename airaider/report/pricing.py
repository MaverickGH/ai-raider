"""LiteLLM model-name resolution for local cost estimates."""

from __future__ import annotations

from functools import lru_cache
from typing import Any, cast


# Pricing a model through these makes LiteLLM start a device login and block the
# event loop while it waits for someone to approve it. They are subscriptions,
# so they carry no per-token price worth matching anyway.
_LOGIN_PROVIDER_PREFIXES = ("github_copilot/", "chatgpt/")


# Models known only from LiteLLM's bundled list (see ``model_prices.fill_price_gaps``).
# A match by bare name prefers a downloaded price, so they are searched last.
bundled_only_models: set[str] = set()


@lru_cache(maxsize=512)
def resolve_litellm_model(model: str) -> str | None:
    """Return a provider-qualified model name that LiteLLM can price."""
    try:
        import litellm

        normalized = model.strip()
        for prefix in ("litellm/", "any-llm/", "openai/"):
            if normalized.startswith(prefix):
                normalized = normalized.removeprefix(prefix)
                break
        if not normalized:
            return None

        model_cost = cast(
            "dict[str, dict[str, Any]]",
            getattr(litellm, "model_cost"),  # noqa: B009
        )
        bare_entry = model_cost.get(normalized)
        if "/" not in normalized and isinstance(bare_entry, dict):
            provider = bare_entry.get("litellm_provider")
            if isinstance(provider, str) and provider:
                return f"{provider}/{normalized}"
        if "/" in normalized and isinstance(bare_entry, dict):
            return normalized

        names = [normalized]
        if "/" in normalized:
            names.append(normalized.rsplit("/", 1)[-1])
        for name, bundled in ((name, bundled) for bundled in (False, True) for name in names):
            matches = sorted(
                key
                for key in model_cost
                if key.endswith(f"/{name}")
                and not key.startswith(_LOGIN_PROVIDER_PREFIXES)
                and (bundled or key not in bundled_only_models)
            )
            if not matches:
                continue
            prices = {
                (
                    model_cost[key].get("input_cost_per_token"),
                    model_cost[key].get("output_cost_per_token"),
                )
                for key in matches
                if isinstance(model_cost.get(key), dict)
            }
            if len(matches) == 1 or len(prices) == 1:
                return matches[0]
        return None  # noqa: TRY300
    except Exception:  # noqa: BLE001
        return None
