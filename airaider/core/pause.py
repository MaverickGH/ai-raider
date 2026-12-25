"""End an unattended scan cleanly once every agent is parked.

With an operator attached, a paused scan simply waits: a message or
``resume_budget()`` wakes its agents. A headless run has nobody to do that, so
waiting would only burn a CI job's time limit and hide why. It ends instead,
with its state saved, and ``--resume`` picks it up where the agents parked.
"""

from __future__ import annotations

import asyncio
import contextlib
from typing import TYPE_CHECKING, Any, Literal

from airaider.core.hooks import UNPRICED_REQUEST_LIMIT
from airaider.report.state import get_global_report_state


if TYPE_CHECKING:
    from collections.abc import Coroutine

    from airaider.core.agents import AgentCoordinator


PauseReason = Literal["budget", "budget_unknown", "provider_quota", "rate_limited"]

_POLL_S = 0.5


class ScanPausedError(RuntimeError):
    """Every agent of an unattended scan is parked; it can continue on resume."""

    def __init__(self, reason: PauseReason, detail: str) -> None:
        super().__init__(detail)
        self.reason: PauseReason = reason
        self.detail = detail


async def _fully_parked(coordinator: AgentCoordinator) -> bool:
    """Nothing is running, and at least one agent waits for the pause to be lifted.

    An agent in ``waiting`` is listening for another agent, so it cannot move
    while the ones it listens to are parked.
    """
    _, statuses, _, _ = await coordinator.graph_snapshot()
    current = set(statuses.values())
    return "budget_paused" in current and "running" not in current


async def _wait_until_parked(coordinator: AgentCoordinator) -> None:
    # Two looks in a row: an agent woken by a message shows up as ``waiting``
    # for a moment before it runs again.
    seen = 0
    while seen < 2:
        await asyncio.sleep(_POLL_S)
        seen = seen + 1 if await _fully_parked(coordinator) else 0


async def run_until_paused(
    coordinator: AgentCoordinator,
    loop: Coroutine[Any, Any, Any],
    *,
    allow_unpriced: bool = False,
) -> Any:
    """Run the root loop, raising :class:`ScanPausedError` if the whole scan parks."""
    loop_task = asyncio.ensure_future(loop)
    watcher = asyncio.ensure_future(_wait_until_parked(coordinator))
    try:
        await asyncio.wait({loop_task, watcher}, return_when=asyncio.FIRST_COMPLETED)
        if loop_task.done():
            return loop_task.result()
        watcher.result()
        reason: PauseReason = "budget"
        detail = "The scan reached its budget limit."
        report_state = get_global_report_state()
        unpriced = report_state.unpriced_llm_requests() if report_state is not None else 0
        if unpriced >= UNPRICED_REQUEST_LIMIT and not allow_unpriced:
            reason = "budget_unknown"
            detail = f"{unpriced} LLM calls came back without a cost."
        if coordinator.pause_reason is not None:
            reason = "provider_quota"
            detail = (coordinator.pause_detail or "The provider gave no details.")[:500]
        raise ScanPausedError(reason, detail)
    finally:
        for task in (watcher, loop_task):
            if not task.done():
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
