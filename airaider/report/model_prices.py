"""Where the price of each model comes from, so a cost limit can be enforced.

``--max-budget`` compares the spend with a limit. A model whose calls carry no
cost would keep that spend at zero, so every price has a named source here, and
"no source" is a state callers must handle rather than a price of $0.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import os
import re
import threading
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, cast
from urllib.parse import urlsplit

from airaider.config import codex, load_settings
from airaider.report.pricing import resolve_litellm_model
from airaider.report.reference_prices import REFERENCE_PRICES


if TYPE_CHECKING:
    from collections.abc import Iterable

    from airaider.config import Settings


logger = logging.getLogger(__name__)

PriceSource = Literal[
    "operator", "subscription", "local", "free", "price_map", "reported", "reference"
]

_ADAPTER_PREFIXES = ("litellm/", "any-llm/", "openai/")
_LOCAL_RUNTIME_PREFIXES = ("ollama/", "lm_studio/", "llamafile/")
# Ollama and LM Studio also answer on an OpenAI-compatible endpoint.
_LOCAL_RUNTIME_PORTS = frozenset({11434, 1234})
_LOOPBACK_NAMES = frozenset({"localhost", "host.docker.internal", "0.0.0.0"})  # nosec B104
_SUBSCRIPTION_PREFIXES = ("github_copilot/", "chatgpt/")


@dataclass(frozen=True)
class ModelPrice:
    """USD per token. ``None`` means the amount is not known up front."""

    source: PriceSource
    input_per_token: float | None = None
    output_per_token: float | None = None
    # ``None`` charges these tokens like any other input.
    cache_read_per_token: float | None = None
    cache_write_per_token: float | None = None

    @property
    def is_free(self) -> bool:
        return self.source in ("subscription", "local", "free")

    def cost(
        self, input_tokens: int, output_tokens: int, *, cache_read: int = 0, cache_write: int = 0
    ) -> float | None:
        """Cost of one or more calls; the cached tokens are part of ``input_tokens``."""
        if self.is_free:
            return 0.0
        if self.input_per_token is None or self.output_per_token is None:
            return None
        cost = input_tokens * self.input_per_token + output_tokens * self.output_per_token
        for tokens, rate in (
            (cache_read, self.cache_read_per_token),
            (cache_write, self.cache_write_per_token),
        ):
            if rate is not None:
                cost += min(tokens, input_tokens) * (rate - self.input_per_token)
        return max(0.0, cost)


def normalized_model(model: str) -> str:
    """One spelling per model, whichever adapter or route names it."""
    name = model.strip().lower()
    for prefix in _ADAPTER_PREFIXES:
        if name.startswith(prefix):
            name = name.removeprefix(prefix)
            break
    if name.startswith("ollama_chat/"):
        name = "ollama/" + name.removeprefix("ollama_chat/")
    return name


def parse_model_prices(text: str) -> dict[str, ModelPrice]:
    """Read ``MODEL=INPUT,OUTPUT`` entries (USD per million tokens).

    Entries are separated by ``;`` or line breaks. ``ValueError`` names the entry
    that cannot be used.
    """
    prices: dict[str, ModelPrice] = {}
    for raw in re.split(r"[;\n]", text):
        entry = raw.strip()
        if not entry:
            continue
        name, _, amounts = entry.rpartition("=")
        parts = amounts.split(",")
        try:
            values = [float(part) for part in parts]
        except ValueError:
            values = []
        if (
            not name.strip()
            or len(values) != 2
            or not all(math.isfinite(value) and value >= 0 for value in values)
        ):
            raise ValueError(
                f"{entry!r} is not a model price. Use MODEL=INPUT,OUTPUT in USD per million "
                "tokens, for example 'openrouter/z-ai/glm-5.3=1.4,4.4'."
            )
        prices[normalized_model(name)] = ModelPrice(
            "operator", values[0] / 1_000_000, values[1] / 1_000_000
        )
    return prices


def _reporting_key(model: str) -> str:
    name = normalized_model(model)
    # OpenRouter reports the cost of every call, whichever model answers it.
    return "openrouter/" if name.startswith("openrouter/") else name


class _RunPrices:
    """Prices given on the command line, and the models whose provider reported a cost."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.operator: dict[str, ModelPrice] = {}
        self._reported: set[str] = set()

    def note_reported(self, models: Iterable[str]) -> None:
        with self._lock:
            self._reported.update(_reporting_key(name) for name in models)

    def was_reported(self, model: str) -> bool:
        with self._lock:
            return _reporting_key(model) in self._reported

    def clear(self) -> None:
        with self._lock:
            self.operator = {}
            self._reported.clear()


run_prices = _RunPrices()


def _operator_price(name: str, settings: Settings) -> ModelPrice | None:
    if name in run_prices.operator:
        return run_prices.operator[name]
    configured = getattr(settings.llm, "model_prices", None)
    return parse_model_prices(configured).get(name) if configured else None


def _endpoints(model: str, settings: Settings) -> list[str | None]:
    """Every base URL this run calls ``model`` on; ``None`` is the provider's own."""
    llm_base = getattr(settings.llm, "api_base", None) or None
    dedupe = getattr(settings, "dedupe", None)
    dedupe_model = (getattr(dedupe, "model", None) or "").strip()
    bases: list[str | None] = []
    if not dedupe_model or normalized_model(dedupe_model) != model:
        bases.append(llm_base)
    else:
        bases.append((getattr(dedupe, "api_base", None) or "").strip() or llm_base)
        main_models = [settings.llm.model or "", *(settings.llm.effort_models or [])]
        if model in {normalized_model(name) for name in main_models}:
            bases.append(llm_base)
    return bases


def _is_local(model: str, base: str | None) -> bool:
    """Whether calls go to a model the operator runs, so no provider bills them.

    A loopback address alone does not prove it: it may be a proxy to a paid
    provider. Callers therefore let a known price win over a plain loopback one.
    """
    runtime = model.startswith(_LOCAL_RUNTIME_PREFIXES)
    if base is None and model.startswith("lm_studio/"):
        base = os.environ.get("LM_STUDIO_API_BASE") or None
    if base is None:
        return runtime
    host, port = _host_and_port(base)
    if _is_loopback(host):
        return True
    return _is_private(host) and (runtime or port in _LOCAL_RUNTIME_PORTS)


def _is_local_runtime(model: str, base: str | None) -> bool:
    if not _is_local(model, base):
        return False
    if model.startswith(_LOCAL_RUNTIME_PREFIXES):
        return True
    return base is not None and _host_and_port(base)[1] in _LOCAL_RUNTIME_PORTS


def _host_and_port(base: str) -> tuple[str, int | None]:
    try:
        parts = urlsplit(base if "//" in base else f"//{base}")
        return (parts.hostname or "").lower(), parts.port
    except ValueError:
        return "", None


def _is_loopback(host: str) -> bool:
    if host in _LOOPBACK_NAMES or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_private(host: str) -> bool:
    if host.endswith(".local"):
        return True
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return False


def _map_price(name: str) -> ModelPrice | None:
    """The price LiteLLM's map has for ``name``; a zero there says "unknown", not "free"."""
    import litellm

    fill_price_gaps()
    model_cost = cast("dict[str, dict[str, Any]]", litellm.model_cost)
    candidates = [name]
    if "/" in name:
        candidates.append(name.rsplit("/", 1)[-1])
    for candidate in candidates:
        resolved = resolve_litellm_model(candidate)
        if not resolved:
            continue
        entry = model_cost.get(resolved) or model_cost.get(resolved.split("/", 1)[-1])
        if not isinstance(entry, dict):
            continue
        price_in = entry.get("input_cost_per_token")
        price_out = entry.get("output_cost_per_token")
        if not (isinstance(price_in, int | float) and isinstance(price_out, int | float)):
            continue
        if price_in > 0 and price_out > 0:
            return ModelPrice("price_map", float(price_in), float(price_out))
    return None


def reference_price(model: str) -> ModelPrice | None:
    """The price in our own table, for a model that nothing else prices."""
    entry = REFERENCE_PRICES.get(normalized_model(model))
    if entry is None:
        return None
    return ModelPrice(
        "reference",
        entry.input / 1_000_000,
        entry.output / 1_000_000,
        None if entry.cache_read is None else entry.cache_read / 1_000_000,
        None if entry.cache_write is None else entry.cache_write / 1_000_000,
    )


def _has_list_price(name: str) -> bool:
    if _map_price(name) is not None:
        return True
    # A name with the route in it cannot be a model the operator runs. The other names
    # in our table can: people serve open models under the publisher's name.
    return name.startswith("openrouter/") and reference_price(name) is not None


def fixed_price(  # noqa: PLR0911 - one guard per source
    model: str | None, settings: Settings | None = None
) -> ModelPrice | None:
    """A price that replaces the map: the operator's own, or free of charge."""
    if not model:
        return None
    if codex.subscription_model(model):
        return ModelPrice("subscription")
    settings = settings or load_settings()
    name = normalized_model(model)
    if (price := _operator_price(name, settings)) is not None:
        return price
    if name.startswith(_SUBSCRIPTION_PREFIXES):
        return ModelPrice("subscription")
    if name.startswith("openrouter/") and name.endswith(":free"):
        return ModelPrice("free")
    # Ollama runs its "-cloud" models on its own servers.
    if name.endswith((":cloud", "-cloud")):
        return None
    bases = _endpoints(name, settings)
    if all(_is_local_runtime(name, base) for base in bases):
        return ModelPrice("local")
    if all(_is_local(name, base) for base in bases) and not _has_list_price(name):
        return ModelPrice("local")
    return None


def model_price(model: str, settings: Settings | None = None) -> ModelPrice | None:
    """How ``model`` will be charged, or ``None`` when nothing gives its cost."""
    price = fixed_price(model, settings) or _map_price(normalized_model(model))
    if price is None and run_prices.was_reported(model):
        return ModelPrice("reported")
    return price or reference_price(model)


_filled: tuple[int, int] | None = None


def fill_price_gaps() -> int:
    """Add models that only LiteLLM's bundled price list has; returns how many.

    LiteLLM downloads a newer list at import and drops the bundled one, which
    knows some models the download does not. An entry that was downloaded always
    stays as it is.
    """
    global _filled  # noqa: PLW0603
    import litellm
    from litellm.litellm_core_utils.get_model_cost_map import GetModelCostMap

    from airaider.report import pricing

    model_cost = cast("dict[str, Any]", litellm.model_cost)
    if _filled == (id(model_cost), len(model_cost)):
        return 0
    try:
        bundled = GetModelCostMap.load_local_model_cost_map()
    except (OSError, ValueError):
        logger.warning("LiteLLM's bundled price list could not be read", exc_info=True)
        return 0
    missing = {
        key: entry
        for key, entry in bundled.items()
        if key not in model_cost and isinstance(entry, dict) and "litellm_provider" in entry
    }
    model_cost.update(missing)
    _filled = (id(model_cost), len(model_cost))
    if missing:
        pricing.bundled_only_models.update(missing)
        pricing.resolve_litellm_model.cache_clear()
        litellm.utils._invalidate_model_cost_lowercase_map()
        logger.info("Added %d bundled model prices missing from the download", len(missing))
    return len(missing)
