"""Refuse a cost limit that could never trigger, before the scan spends anything."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from airaider.config import load_settings
from airaider.report.model_prices import ModelPrice, model_price, normalized_model
from airaider.report.reference_prices import REFERENCE_PRICES


if TYPE_CHECKING:
    import argparse
    from collections.abc import Iterable

    from airaider.config import Settings


# LiteLLM hands the cost of the preflight call over shortly after its reply.
_REPORTED_COST_WAIT_S = 3.0

_FREE_NOTES = {
    "local": "runs on a local endpoint and counts as free. If that endpoint is a proxy to a "
    "paid provider, give its price with --model-price.",
    "subscription": "is covered by a subscription and does not count toward --max-budget.",
    "free": "is a free model and does not count toward --max-budget.",
}


class UnpricedModelError(RuntimeError):
    """``--max-budget`` is set, but nothing tells what a model costs."""


def models_in_use(settings: Settings) -> dict[str, str]:
    """Every model the run may call, with what it is used for."""
    llm = settings.llm
    roles: dict[str, list[str]] = {}
    names: dict[str, str] = {}

    def add(name: str | None, role: str) -> None:
        if name and name.strip():
            key = normalized_model(name)
            names.setdefault(key, name.strip())
            roles.setdefault(key, []).append(role)

    add(llm.model, "main model")
    for effort_model in llm.effort_models:
        add(effort_model, "sub-agent model (AIRAIDER_EFFORT_LLMS)")
    add(settings.dedupe.model, "dedupe judge (AIRAIDER_DEDUPE_MODEL)")
    return {names[key]: ", ".join(dict.fromkeys(used)) for key, used in roles.items()}


async def wait_for_reported_costs(models: Iterable[str]) -> None:
    """Give the provider's own cost of a preflight call time to arrive.

    Only a model that has no better price is worth waiting for.
    """

    def unsettled(name: str) -> bool:
        price = model_price(name)
        return price is None or price.source == "reference"

    pending = [name for name in models if unsettled(name)]
    deadline = asyncio.get_running_loop().time() + _REPORTED_COST_WAIT_S
    while pending and asyncio.get_running_loop().time() < deadline:
        await asyncio.sleep(0.05)
        pending = [name for name in pending if unsettled(name)]


def check_budget_prices(args: argparse.Namespace) -> list[str]:
    """Check that ``--max-budget`` can be enforced; returns notes for the operator.

    Raises :class:`UnpricedModelError` when the cost of a model is unknown and the
    operator did not accept that with ``--allow-unpriced``.
    """
    max_budget = getattr(args, "max_budget_usd", None)
    if max_budget is None:
        return []
    settings = load_settings()
    models = models_in_use(settings)
    prices: dict[str, ModelPrice | None] = {name: model_price(name, settings) for name in models}

    unknown = [name for name, price in prices.items() if price is None]
    if unknown and not getattr(args, "allow_unpriced", False):
        listed = "\n".join(f"  {name} ({models[name]})" for name in unknown)
        raise UnpricedModelError(
            f"--max-budget {max_budget:g} is set, but the cost of these models is unknown, "
            f"so the limit would never be reached:\n{listed}\n\n"
            "Do one of the following:\n"
            f"  --model-price '{unknown[0]}=INPUT,OUTPUT'   price in USD per million tokens\n"
            "  --allow-unpriced   run anyway; calls without a cost are not limited\n"
            "Prices can also be set in AIRAIDER_MODEL_PRICES, separated by ';'."
        )

    notes = [
        f"{name} ({models[name]}) {_FREE_NOTES[price.source]}"
        for name, price in prices.items()
        if price is not None and price.is_free
    ]
    notes += [
        f"{name} ({models[name]}) has no price in LiteLLM. Its cost is an estimate from "
        f"AiRaider's own list of {REFERENCE_PRICES[normalized_model(name)].as_of}, unless the "
        "provider reports it. Give the current price with --model-price."
        for name, price in prices.items()
        if price is not None and price.source == "reference"
    ]
    notes += [
        f"WARNING: the cost of {name} ({models[name]}) is unknown. Its calls do not count "
        f"toward --max-budget {max_budget:g}, so the real spend is not capped."
        for name in unknown
    ]
    return notes
