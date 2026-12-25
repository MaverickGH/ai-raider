"""SDK-native LLM usage aggregation for scan reports."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from agents.usage import Usage, deserialize_usage, serialize_usage

from airaider.config import codex, load_settings
from airaider.report.model_prices import fixed_price, reference_price
from airaider.report.pricing import resolve_litellm_model


logger = logging.getLogger(__name__)


class LLMUsageLedger:
    """Aggregate SDK ``Usage`` objects and attach best-effort cost estimates."""

    def __init__(self) -> None:
        self._total_usage = Usage()
        self._agent_usage: dict[str, Usage] = {}
        self._agent_metadata: dict[str, dict[str, str]] = {}
        self._agent_estimated_cost: dict[str, float] = {}
        self._reset_costs()
        # When True, tokens are still tracked but cost stays $0 — the run is on a
        # model subscription, so there is no metered per-token charge to report. A
        # separate dedupe model on a paid API is still charged.
        self.zero_cost = False

    def _reset_costs(self) -> None:
        # Restored from an earlier part of the run.
        self._prior = _Tally()
        # LiteLLM reports each call it makes through a callback. Calls that do not
        # go through it (SDK-native OpenAI) are only ever estimated here, so the
        # two are kept apart: one reported call must not hide the estimated ones.
        self._observed = _Tally()
        self._estimated: dict[bool, _Tally] = {True: _Tally(), False: _Tally()}
        # Streams that ended early. Neither LiteLLM nor the SDK reports them, so they
        # are always added and never decide which of the tallies above counts.
        self._unfinished = _Tally()
        self._acknowledged_unpriced = 0

    def record(
        self,
        *,
        agent_id: str,
        usage: Usage | None,
        agent_name: str | None = None,
        model: str | None = None,
    ) -> bool:
        if usage is None or not _usage_has_activity(usage):
            # A reply without token counts was still billed.
            if not self._is_free(model) and not _reports_through_litellm(model):
                self._estimated[False].unpriced += 1
            return False

        normalized_agent_id = str(agent_id or "unknown")
        self._total_usage.add(usage)
        self._agent_usage.setdefault(normalized_agent_id, Usage()).add(usage)

        metadata = self._agent_metadata.setdefault(normalized_agent_id, {})
        if agent_name:
            metadata["agent_name"] = agent_name
        if model:
            metadata["model"] = model

        estimated, reference = (
            (0.0, False) if self._is_free(model) else _estimated_cost(usage, model)
        )
        tally = self._estimated[_reports_through_litellm(model)]
        requests = _answered_requests(usage)
        if estimated is None:
            tally.unpriced += requests
        else:
            tally.add(estimated, requests, reference=reference)
        if estimated:
            self._agent_estimated_cost[normalized_agent_id] = (
                self._agent_estimated_cost.get(normalized_agent_id, 0.0) + estimated
            )

        return True

    def record_unfinished(self, *, model: str, usage: Usage, estimated: bool) -> None:
        """Add a streamed call that broke off; ``estimated`` if ``usage`` is our own count.

        Its tokens stay out of the token totals, which hold what providers reported.
        """
        if self._is_free(model):
            return
        cost, reference = _estimated_cost(usage, model)
        tally = self._unfinished
        tally.unfinished += 1
        if cost is None:
            tally.unpriced += 1
            return
        tally.add(cost, 1, reference=reference)
        if estimated:
            tally.unfinished_cost += cost

    def _is_free(self, model: str | None) -> bool:
        if self.zero_cost and not _is_paid_dedupe_model(model):
            return True
        price = fixed_price(model)
        return price is not None and price.is_free

    def record_observed_cost(self, cost: float, *, reference: bool = False) -> None:
        if self.zero_cost:
            return
        if isinstance(cost, int | float) and cost >= 0:
            self._observed.add(float(cost), 1, reference=reference)

    def record_unpriced_request(self) -> None:
        if not self.zero_cost:
            self._observed.unpriced += 1

    def acknowledge_unpriced(self) -> None:
        self._acknowledged_unpriced = self.unpriced_requests

    def _tallies(self) -> tuple[_Tally, ...]:
        observed = self._observed
        routed = observed if observed.priced or observed.unpriced else self._estimated[True]
        return self._prior, self._estimated[False], routed, self._unfinished

    @property
    def priced_requests(self) -> int:
        return sum(tally.priced for tally in self._tallies())

    @property
    def unpriced_requests(self) -> int:
        """Finished calls that are missing from :attr:`total_cost`."""
        return sum(tally.unpriced for tally in self._tallies())

    @property
    def new_unpriced_requests(self) -> int:
        return max(0, self.unpriced_requests - self._acknowledged_unpriced)

    @property
    def reference_requests(self) -> int:
        """Priced calls whose price comes from our own, dated table."""
        return sum(tally.reference for tally in self._tallies())

    @property
    def reference_cost(self) -> float:
        """The part of :attr:`total_cost` that is such an estimate."""
        return _round_cost(sum(tally.reference_cost for tally in self._tallies()))

    @property
    def unfinished_requests(self) -> int:
        """Streamed calls that ended before the provider reported their usage."""
        return sum(tally.unfinished for tally in self._tallies())

    @property
    def unfinished_cost(self) -> float:
        """The part of :attr:`total_cost` that we estimated for such calls."""
        return _round_cost(sum(tally.unfinished_cost for tally in self._tallies()))

    @property
    def total_cost(self) -> float:
        return _round_cost(sum(tally.cost for tally in self._tallies()))

    def to_record(self) -> dict[str, Any]:
        record = serialize_usage(self._total_usage)
        record["cost"] = self.total_cost
        record["priced_requests"] = self.priced_requests
        record["unpriced_requests"] = self.unpriced_requests
        record["cost_is_estimate"] = self.reference_requests > 0 or self.unfinished_cost > 0
        record["reference_priced_requests"] = self.reference_requests
        record["reference_priced_cost"] = self.reference_cost
        record["unfinished_requests"] = self.unfinished_requests
        record["unfinished_cost"] = self.unfinished_cost
        record["agents"] = []

        weights = self._cost_weights()
        total_weight = sum(weights.values())
        for agent_id in sorted(self._agent_usage):
            usage = self._agent_usage[agent_id]
            metadata = self._agent_metadata.get(agent_id, {})
            agent_cost = (
                self.total_cost * (weights[agent_id] / total_weight) if total_weight else 0.0
            )

            agent_record = serialize_usage(usage)
            agent_record.update(
                {
                    "agent_id": agent_id,
                    "agent_name": metadata.get("agent_name") or agent_id,
                    "model": metadata.get("model"),
                    "cost": _round_cost(agent_cost),
                    "estimated_cost": _round_cost(self._agent_estimated_cost.get(agent_id, 0.0)),
                }
            )
            record["agents"].append(agent_record)

        return record

    def _cost_weights(self) -> dict[str, float]:
        """How the scan's cost is split between agents.

        An agent weighs its LiteLLM estimate, so tokens on a costlier model count
        for more. One LiteLLM cannot price weighs its tokens at the priced agents'
        average rate. With no estimate at all the split is by tokens.
        """
        tokens = {aid: _resolve_total_tokens(u) for aid, u in self._agent_usage.items()}
        priced = {aid: cost for aid, cost in self._agent_estimated_cost.items() if cost > 0}
        priced_tokens = sum(tokens.get(aid, 0) for aid in priced)
        if not priced_tokens:
            return {aid: float(count) for aid, count in tokens.items()}
        rate = sum(priced.values()) / priced_tokens
        return {aid: priced.get(aid, count * rate) for aid, count in tokens.items()}

    def hydrate(self, raw_usage: Any) -> None:
        self._total_usage = Usage()
        self._agent_usage.clear()
        self._agent_metadata.clear()
        self._agent_estimated_cost.clear()
        self._reset_costs()

        if not isinstance(raw_usage, dict):
            return

        try:
            self._total_usage = deserialize_usage(raw_usage)
        except Exception:
            logger.exception("Failed to hydrate aggregate llm_usage from run.json")
            self._total_usage = Usage()

        self._prior = _Tally(
            cost=_float_or_zero(raw_usage.get("cost")),
            priced=_int_or_zero(raw_usage.get("priced_requests")),
            unpriced=_int_or_zero(raw_usage.get("unpriced_requests")),
            reference=_int_or_zero(raw_usage.get("reference_priced_requests")),
            reference_cost=_float_or_zero(raw_usage.get("reference_priced_cost")),
            unfinished=_int_or_zero(raw_usage.get("unfinished_requests")),
            unfinished_cost=_float_or_zero(raw_usage.get("unfinished_cost")),
        )
        self.acknowledge_unpriced()

        for raw_agent in raw_usage.get("agents") or []:
            if not isinstance(raw_agent, dict):
                continue
            agent_id = str(raw_agent.get("agent_id") or "").strip()
            if not agent_id:
                continue
            try:
                self._agent_usage[agent_id] = deserialize_usage(raw_agent)
            except Exception:
                logger.exception("Failed to hydrate llm_usage for agent %s", agent_id)
                self._agent_usage[agent_id] = Usage()

            # Records from before the estimate was kept only have the agent's cost.
            self._agent_estimated_cost[agent_id] = _float_or_zero(
                raw_agent.get("estimated_cost", raw_agent.get("cost"))
            )
            metadata: dict[str, str] = {}
            agent_name = raw_agent.get("agent_name")
            model = raw_agent.get("model")
            if isinstance(agent_name, str) and agent_name:
                metadata["agent_name"] = agent_name
            if isinstance(model, str) and model:
                metadata["model"] = model
            self._agent_metadata[agent_id] = metadata


@dataclass
class _Tally:
    cost: float = 0.0
    priced: int = 0
    unpriced: int = 0
    # The part of ``priced`` and ``cost`` that our own price table gave.
    reference: int = 0
    reference_cost: float = 0.0
    # Streams that ended early, and the part of ``cost`` estimated for them.
    unfinished: int = 0
    unfinished_cost: float = 0.0

    def add(self, cost: float, requests: int, *, reference: bool) -> None:
        self.cost += cost
        self.priced += requests
        if reference:
            self.reference += requests
            self.reference_cost += cost


def _reports_through_litellm(model: str | None) -> bool:
    """Whether calls to ``model`` go through LiteLLM and its cost callback."""
    name = (model or "").strip().lower()
    if "/" not in name or codex.subscription_model(name):
        return False
    return not name.startswith(("openai/", "any-llm/"))


def _is_paid_dedupe_model(model: str | None) -> bool:
    dedupe = (load_settings().dedupe.model or "").strip()
    return bool(dedupe) and model == dedupe and not codex.subscription_model(dedupe)


def _resolve_total_tokens(usage: Usage) -> int:
    total = max(0, int(usage.total_tokens or 0))
    if total > 0:
        return total
    prompt = _int_or_zero(getattr(usage, "input_tokens", 0))
    completion = _int_or_zero(getattr(usage, "output_tokens", 0))
    return prompt + completion


def _usage_has_activity(usage: Usage) -> bool:
    return bool(
        usage.requests
        or usage.input_tokens
        or usage.output_tokens
        or usage.total_tokens
        or usage.request_usage_entries
    )


def _answered_requests(usage: Usage) -> int:
    """How many calls the tokens in ``usage`` belong to.

    The SDK adds the attempts it retried as requests without tokens. They are not
    priced calls; the ones that had started are counted by ``record_unfinished``.
    """
    answered = sum(
        1 for entry in usage.request_usage_entries if entry.input_tokens or entry.output_tokens
    )
    return answered or max(1, _int_or_zero(usage.requests))


def _estimated_cost(usage: Usage, model: str | None) -> tuple[float | None, bool]:
    """The cost of ``usage``, and whether it comes from our own price table."""
    cost = _estimate_litellm_cost(usage, model)
    if cost is not None:
        return cost, False
    cost = _reference_cost(usage, model)
    return cost, cost is not None


def _estimate_litellm_cost(usage: Usage, model: str | None) -> float | None:
    price = fixed_price(model)
    if price is not None:
        return price.cost(_int_or_zero(usage.input_tokens), _int_or_zero(usage.output_tokens))

    litellm_model = _litellm_model_name(model)
    if not litellm_model:
        return None

    entries = list(usage.request_usage_entries)
    if not entries:
        return _estimate_litellm_entry_cost(usage, litellm_model)

    total = 0.0
    estimated_any = False
    for entry in entries:
        cost = _estimate_litellm_entry_cost(entry, litellm_model)
        if cost is None:
            continue
        total += cost
        estimated_any = True

    return total if estimated_any else None


def _reference_cost(usage: Usage, model: str | None) -> float | None:
    price = reference_price(model) if model else None
    if price is None or not (usage.input_tokens or usage.output_tokens):
        return None
    details = _details_to_dict(usage.input_tokens_details)
    return price.cost(
        _int_or_zero(usage.input_tokens),
        _int_or_zero(usage.output_tokens),
        cache_read=_int_or_zero(details.get("cached_tokens")),
        cache_write=_int_or_zero(details.get("cache_write_tokens")),
    )


def _estimate_litellm_entry_cost(entry: Any, model: str) -> float | None:
    prompt_tokens = _int_or_zero(getattr(entry, "input_tokens", 0))
    completion_tokens = _int_or_zero(getattr(entry, "output_tokens", 0))
    total_tokens = _int_or_zero(getattr(entry, "total_tokens", 0))
    if total_tokens <= 0:
        total_tokens = prompt_tokens + completion_tokens
    if total_tokens <= 0:
        return None

    usage_payload: dict[str, Any] = {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": total_tokens,
    }
    prompt_details = _details_to_dict(getattr(entry, "input_tokens_details", None))
    completion_details = _details_to_dict(getattr(entry, "output_tokens_details", None))
    if prompt_details:
        usage_payload["prompt_tokens_details"] = prompt_details
    if completion_details:
        usage_payload["completion_tokens_details"] = completion_details

    from litellm import completion_cost

    candidates = [model]
    if "/" in model:
        candidates.append(model.rsplit("/", 1)[-1])

    for candidate in candidates:
        resolved = resolve_litellm_model(candidate)
        if not resolved:
            continue
        try:
            cost = completion_cost(
                completion_response={"model": resolved, "usage": usage_payload},
                model=resolved,
            )
        except Exception:  # nosec B112  # noqa: BLE001, S112
            continue
        if cost > 0:
            return float(cost)
    logger.debug("LiteLLM cost estimate unavailable for model %s", model)
    return None


def _litellm_model_name(model: str | None) -> str | None:
    if not model:
        return None
    normalized = model.strip()
    for prefix in ("litellm/", "any-llm/", "openai/"):
        if normalized.startswith(prefix):
            normalized = normalized.removeprefix(prefix)
            break
    return normalized or None


def _details_to_dict(details: Any) -> dict[str, Any]:
    if details is None:
        return {}
    if isinstance(details, list):
        for item in details:
            result = _details_to_dict(item)
            if result:
                return result
        return {}
    if hasattr(details, "model_dump"):
        return _details_to_dict(details.model_dump())
    if not isinstance(details, dict):
        return {}
    return {str(k): v for k, v in details.items() if v is not None}


def _int_or_zero(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _float_or_zero(value: Any) -> float:
    try:
        result = float(value or 0.0)
    except (TypeError, ValueError):
        return 0.0
    return result if result >= 0 else 0.0


def _round_cost(cost: float) -> float:
    return round(max(0.0, cost), 10)
