"""``record_retest_verdict`` - close one finding of a retest run."""

from __future__ import annotations

import json
from typing import Any

from agents import RunContextWrapper, function_tool

from airaider.audit.log import get_active_audit_log
from airaider.authn import clock
from airaider.report.retest import active_retest
from airaider.report.state import get_global_report_state
from airaider.tools.coverage.tools import session_problem


def record_verdict(
    *,
    finding_id: str,
    verdict: str,
    evidence: str,
    target_reached: bool,
    authentication: str,
    control_evidence: str,
    agent_name: str | None = None,
    at: float | None = None,
) -> dict[str, Any]:
    session = active_retest()
    if session is None:
        return {"success": False, "error": "This run is not a retest"}
    if (log := get_active_audit_log()) is not None:
        # What was stopped since the last save counts for the answer to the agent too.
        session.held_back = log.held_back
    result = session.record(
        finding_id.strip(),
        verdict=verdict.strip().lower(),
        evidence=evidence,
        control_evidence=control_evidence,
        target_reached=target_reached,
        authentication=authentication.strip().lower(),
        agent_name=agent_name,
        at=at,
    )
    if result["success"] and (state := get_global_report_state()) is not None:
        state.save_run_data()
    return result


@function_tool(timeout=180)
async def record_retest_verdict(
    ctx: RunContextWrapper,
    finding_id: str,
    verdict: str,
    evidence: str,
    target_reached: bool,
    authentication: str,
    control_evidence: str = "",
) -> str:
    """Record the retest result of one previously reported finding.

    This run verifies recorded findings again. Call this once for every finding listed
    in the task, after testing it. Calling it again for the same finding replaces the
    earlier verdict and keeps it in the history.

    Verdicts:

    - ``still_vulnerable``: you reproduced the weakness now, with the recorded proof of
      concept or a variant of it.
    - ``fixed``: the recorded proof of concept and reasonable variants of it no longer
      work, AND you showed that the affected feature is reachable and working.
    - ``inconclusive``: anything else. An unreachable target, a failed login, a missing
      precondition, a proof that was blocked or refused before it ran, or a test you could
      not finish is inconclusive, never fixed.

    Args:
        finding_id: The recorded finding id, for example ``vuln-0001``.
        verdict: ``fixed``, ``still_vulnerable`` or ``inconclusive``.
        evidence: What you ran and what came back: request and response excerpts,
            command output, or the current code. Client-facing, so no internal paths.
        target_reached: True only if the affected target (or its source code) was
            available and answered during this test.
        authentication: ``not_required``, ``succeeded`` or ``failed`` for the login
            this test needed.
        control_evidence: Required for ``fixed``. A check that a legitimate use of the
            same feature still succeeds, which rules out a blocked, moved or broken
            endpoint.
    """
    at = clock.now()
    if verdict.strip().lower() == "fixed" and (problem := await session_problem(ctx, [])):
        return json.dumps({"success": False, "error": problem}, ensure_ascii=False)
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    names = getattr(inner.get("coordinator"), "names", None)
    agent_name = names.get(inner.get("agent_id")) if isinstance(names, dict) else None
    return json.dumps(
        record_verdict(
            finding_id=finding_id,
            verdict=verdict,
            evidence=evidence,
            target_reached=target_reached,
            authentication=authentication,
            control_evidence=control_evidence,
            agent_name=agent_name if isinstance(agent_name, str) else None,
            at=at,
        ),
        ensure_ascii=False,
    )
