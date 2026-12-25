"""Prices of the models our documentation names, for when nothing else has one.

LiteLLM's price list changes with its version and with the copy it downloads. It has
dropped models we recommend before, and ``--max-budget`` cannot limit a model without
a price. These entries are used last: after the cost the provider reports, the
operator's own price and LiteLLM. A cost computed from them is marked as an estimate,
because they age and leave out surcharges for long contexts.

A model added to the documentation needs an entry here; ``tests/test_reference_prices.py``
fails without one. Update ``as_of`` whenever a number is checked again.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ReferencePrice:
    """USD per million tokens. ``None`` charges cached tokens like any other input."""

    input: float
    output: float
    cache_read: float | None
    cache_write: float | None
    source: str
    as_of: str


def _litellm(
    prices: tuple[float, float, float | None, float | None], key: str, page: str = ""
) -> ReferencePrice:
    """Numbers of ``key`` in the price list bundled with LiteLLM 1.101.3.

    ``page`` is where that list says it has them from; the date is the version's release.
    """
    source = f"LiteLLM 1.101.3, {key}" + (f", {page}" if page else "")
    return ReferencePrice(*prices, source=source, as_of="2026-09-29")


# Keys are names as ``model_prices.normalized_model`` writes them, so without "openai/".
# The ones with a publisher instead of a provider are the Novita models of our docs.
# Prices: input, output, cache read, cache write.
REFERENCE_PRICES: dict[str, ReferencePrice] = {
    "openrouter/z-ai/glm-5.3": _litellm(
        (1.4, 4.4, 0.14, None), "openrouter/z-ai/glm-5.3", "https://openrouter.ai/z-ai/glm-5.3"
    ),
    "openrouter/z-ai/glm-4.7": _litellm((0.4, 1.75, 0.08, None), "openrouter/z-ai/glm-4.7"),
    "openrouter/openai/gpt-5.4": _litellm(
        (2.5, 15, 0.25, None), "openrouter/openai/gpt-5.4", "https://openrouter.ai/openai/gpt-5.4"
    ),
    "openrouter/anthropic/claude-sonnet-4.6": _litellm(
        (3, 15, 0.3, 3.75),
        "openrouter/anthropic/claude-sonnet-4.6",
        "https://openrouter.ai/anthropic/claude-sonnet-4.6",
    ),
    "openrouter/deepseek/deepseek-v4-pro": _litellm(
        (1.32, 3.96, None, None),
        "openrouter/deepseek/deepseek-v4-pro",
        "https://openrouter.ai/deepseek/deepseek-v4-pro",
    ),
    "openrouter/google/gemini-3-pro-preview": _litellm(
        (2, 12, 0.2, None), "openrouter/google/gemini-3-pro-preview"
    ),
    "openrouter/moonshotai/kimi-k3": _litellm(
        (3, 15, 0.3, None),
        "openrouter/moonshotai/kimi-k3",
        "https://openrouter.ai/moonshotai/kimi-k3",
    ),
    "gpt-5.4": _litellm((2.5, 15, 0.25, None), "gpt-5.4"),
    "gpt-5.2": _litellm((1.75, 14, 0.175, None), "gpt-5.2"),
    "anthropic/claude-opus-5": _litellm(
        (5, 25, 0.5, 6.25),
        "claude-opus-5",
        "https://docs.anthropic.com/en/docs/about-claude/models/overview",
    ),
    "anthropic/claude-opus-4-6": _litellm((5, 25, 0.5, 6.25), "claude-opus-4-6"),
    "anthropic/claude-sonnet-5": _litellm(
        (2, 10, 0.2, 2.5),
        "claude-sonnet-5",
        "https://docs.anthropic.com/en/docs/about-claude/models/overview",
    ),
    "anthropic/claude-sonnet-4-6": _litellm((3, 15, 0.3, 3.75), "claude-sonnet-4-6"),
    "anthropic/claude-haiku-4-5": _litellm((1, 5, 0.1, 1.25), "claude-haiku-4-5"),
    "gemini/gemini-2.5-pro": _litellm(
        (1.25, 10, 0.125, None),
        "gemini/gemini-2.5-pro",
        "https://cloud.google.com/vertex-ai/generative-ai/pricing",
    ),
    "vertex_ai/gemini-3-pro-preview": _litellm(
        (2, 12, 0.2, None),
        "vertex_ai/gemini-3-pro-preview",
        "https://cloud.google.com/vertex-ai/generative-ai/pricing",
    ),
    "vertex_ai/gemini-3-flash-preview": _litellm(
        (0.5, 3, 0.05, None),
        "vertex_ai/gemini-3-flash-preview",
        "https://cloud.google.com/vertex-ai/generative-ai/pricing",
    ),
    "deepseek/deepseek-v4-pro": _litellm(
        (1.32, 3.96, 0.044, None),
        "deepseek/deepseek-v4-pro",
        "https://api-docs.deepseek.com/quick_start/pricing",
    ),
    "moonshot/kimi-k3": _litellm(
        (3, 15, 0.3, None), "moonshot/kimi-k3", "https://platform.kimi.ai/docs/pricing/chat-k3"
    ),
    "moonshotai/kimi-k3": _litellm(
        (3, 15, 0.3, None), "novita/moonshotai/kimi-k3", "https://novita.ai/pricing"
    ),
    "moonshotai/kimi-k2.5": _litellm(
        (0.6, 3, 0.1, None), "novita/moonshotai/kimi-k2.5", "https://novita.ai/pricing"
    ),
    "zai-org/glm-5.3": _litellm(
        (1.4, 4.4, 0.26, None), "novita/zai-org/glm-5.3", "https://api.novita.ai/v3/openai/models"
    ),
    "zai-org/glm-5": _litellm(
        (1, 3.2, 0.2, None), "novita/zai-org/glm-5", "https://novita.ai/pricing"
    ),
    "minimax/minimax-m2.5": _litellm(
        (0.3, 1.2, 0.03, None), "novita/minimax/minimax-m2.5", "https://novita.ai/pricing"
    ),
    "bedrock/anthropic.claude-sonnet-4-5-20250929-v1:0": _litellm(
        (3, 15, 0.3, 3.75), "anthropic.claude-sonnet-4-5-20250929-v1:0"
    ),
    "bedrock/anthropic.claude-opus-4-5-20251101-v1:0": _litellm(
        (5, 25, 0.5, 6.25), "anthropic.claude-opus-4-5-20251101-v1:0"
    ),
    "bedrock/anthropic.claude-haiku-4-5-20251001-v1:0": _litellm(
        (1, 5, 0.1, 1.25),
        "anthropic.claude-haiku-4-5-20251001-v1:0",
        "https://aws.amazon.com/about-aws/whats-new/2025/10/claude-4-5-haiku-anthropic-amazon-bedrock",
    ),
    "bedrock/amazon.titan-text-premier-v1:0": _litellm(
        (0.5, 1.5, None, None), "amazon.titan-text-premier-v1:0"
    ),
}
