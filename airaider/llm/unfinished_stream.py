"""Accounting for a model reply that started but never reached its end.

Token counts and the cost of a streamed reply come with its last event. When the stream
stalls, breaks or is cancelled before that, no callback and no hook sees the call, although
the provider may bill it: at least the input, which is most of the cost once the context is
large. Such a call is recorded here as an estimate, for every client the models use.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

from agents.models.default_models import get_default_model
from agents.usage import Usage

from airaider.llm.context_budget import count_tokens


logger = logging.getLogger(__name__)

_TERMINAL = frozenset({"response.completed", "response.incomplete", "response.failed"})
# Not text the model reads: ids, and blobs whose length says nothing about tokens.
_SKIPPED_KEYS = frozenset({"id", "call_id", "status", "type", "encrypted_content", "signature"})
_DATA_URL = re.compile(r"data:[\w.+/-]+;base64,[A-Za-z0-9+/=\s]+")
# What providers charge for an image lies around this; the data itself is far longer.
_IMAGE_TOKENS = 1000


class StreamMeter:
    """Watches the events of one streamed call and records it if its end never came."""

    def __init__(
        self,
        model: str | None,
        *,
        instructions: str | None,
        model_input: Any,
        tools: list[Any],
    ) -> None:
        self._model = model or get_default_model()
        self._instructions = instructions
        self._input = model_input
        self._tools = tools
        self._received: list[str] = []
        self._started = False
        self._finished = False
        self._reported: Usage | None = None

    def see(self, event: Any) -> None:
        self._started = True
        kind = str(getattr(event, "type", ""))
        if kind == "response.completed":
            # The run loop and the LiteLLM callback count this one.
            self._finished = True
        elif kind in _TERMINAL:
            # The run loop only raises for these, so what they report is counted here.
            self._reported = _reported_usage(getattr(event, "response", None))
        elif kind.endswith(".delta"):
            delta = getattr(event, "delta", None)
            if isinstance(delta, str):
                self._received.append(delta)

    def close(self) -> None:
        """Record the call if it started and did not finish. Never raises, never waits."""
        if not self._started or self._finished:
            return
        self._finished = True
        try:
            from airaider.report.state import get_global_report_state  # noqa: PLC0415

            report_state = get_global_report_state()
            if report_state is not None:
                report_state.record_unfinished_llm_stream(
                    model=self._model,
                    usage=self._reported or self._estimate(),
                    estimated=self._reported is None,
                )
        except Exception:
            logger.exception("failed to record an unfinished model stream")

    def _estimate(self) -> Usage:
        parts = [self._instructions or ""]
        images = _collect_text(self._input, parts)
        for tool in self._tools:
            parts += [
                str(getattr(tool, "name", "")),
                str(getattr(tool, "description", "") or ""),
                json.dumps(getattr(tool, "params_json_schema", None) or "", default=str),
            ]
        input_tokens = count_tokens(self._model, "\n".join(parts)) + images * _IMAGE_TOKENS
        output_tokens = count_tokens(self._model, "".join(self._received))
        return Usage(
            requests=1,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            total_tokens=input_tokens + output_tokens,
        )


def _collect_text(value: Any, parts: list[str]) -> int:
    """Append every text in ``value`` to ``parts`` and return the number of images."""
    if isinstance(value, str):
        text, images = _DATA_URL.subn("", value)
        parts.append(text)
        return images
    if isinstance(value, dict):
        return sum(
            _collect_text(item, parts) for key, item in value.items() if key not in _SKIPPED_KEYS
        )
    if isinstance(value, list | tuple):
        return sum(_collect_text(item, parts) for item in value)
    if hasattr(value, "model_dump"):
        return _collect_text(value.model_dump(exclude_none=True), parts)
    return 0


def _reported_usage(response: Any) -> Usage | None:
    usage = getattr(response, "usage", None)
    if usage is None or not (usage.input_tokens or usage.output_tokens):
        return None
    return Usage(
        requests=1,
        input_tokens=usage.input_tokens,
        output_tokens=usage.output_tokens,
        total_tokens=usage.total_tokens,
        input_tokens_details=usage.input_tokens_details,
        output_tokens_details=usage.output_tokens_details,
    )


__all__ = ["StreamMeter"]
