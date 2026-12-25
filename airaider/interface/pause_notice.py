"""What a headless run tells the operator when it ended paused."""

from __future__ import annotations

import shlex
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    import argparse
    from collections.abc import Mapping


_CAUSES = {
    "provider_quota": (
        "The LLM provider account is out of quota or credits.",
        "Restore the quota",
    ),
    "rate_limited": (
        "The LLM provider kept rejecting calls with a rate limit.",
        "Wait for the limit to clear",
    ),
    "budget": (
        "The scan reached its --max-budget limit.",
        "Pick a limit above what is already spent",
    ),
}


def is_paused(run_record: Mapping[str, Any]) -> bool:
    return run_record.get("status") == "paused"


def resume_command(args: argparse.Namespace, reason: str) -> str:
    """The command that continues the run, with the options a resume does not restore."""
    parts = ["ai-raider", "-n", "--resume", str(args.run_name)]
    max_budget = getattr(args, "max_budget_usd", None)
    if max_budget:
        parts += ["--max-budget", "<higher limit>" if reason == "budget" else repr(max_budget)]
        if getattr(args, "budget_policy", "stop") != "stop":
            parts += ["--budget-policy", args.budget_policy]
    if fail_on := getattr(args, "fail_on", None):
        parts += ["--fail-on", fail_on]
    if triage_file := getattr(args, "triage_file", None):
        parts += ["--triage-file", str(triage_file)]
    if approvals := getattr(args, "action_approvals", None):
        parts += ["--action-approvals", approvals]
    for skills_dir in getattr(args, "skills_dir", None) or []:
        parts += ["--skills-dir", str(skills_dir)]
    return " ".join(part if part.startswith("<") else shlex.quote(part) for part in parts)


def pause_notice(args: argparse.Namespace, run_record: Mapping[str, Any]) -> str:
    pause = run_record.get("pause")
    pause = pause if isinstance(pause, dict) else {}
    reason = str(pause.get("reason") or "")
    cause, action = _CAUSES.get(reason, ("The scan is paused.", "Fix the cause"))
    detail = " ".join(str(pause.get("detail") or "").split())
    lines = [cause]
    if detail and reason != "budget":
        lines.append(f"Provider message: {detail[:300]}")
    lines += [
        "The scan is not finished. Findings and agent progress are saved.",
        f"{action}, then continue with:",
        f"  {resume_command(args, reason)}",
        "Add any MCP options this run used. The sandbox is recreated, so files that "
        "exist only inside it are not kept.",
    ]
    return "\n".join(lines)
