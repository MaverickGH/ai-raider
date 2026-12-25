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
    "budget_unknown": (
        "The LLM provider returned no cost, so --max-budget could not be enforced.",
        "Give the model's price with --model-price, or accept a limit that misses these calls "
        "with --allow-unpriced",
    ),
    "budget": (
        "The scan reached its --max-budget limit.",
        "Pick a limit above what is already spent",
    ),
}


def is_paused(run_record: Mapping[str, Any]) -> bool:
    return run_record.get("status") == "paused"


def stop_notice(run_record: Mapping[str, Any]) -> str | None:
    """Why a run was ended early, when its status alone would not say so."""
    stop = run_record.get("stop")
    if not isinstance(stop, dict) or stop.get("reason") != "budget_unknown":
        return None
    detail = " ".join(str(stop.get("detail") or "").split())
    cause, action = _CAUSES["budget_unknown"]
    return f"{cause}\n{detail}.\nThe scan is not finished. {action}, and resume it."


def resume_command(args: argparse.Namespace, reason: str) -> str:
    """The command that continues the run, with the options a resume does not restore."""
    parts = ["ai-raider", "-n", "--resume", str(args.run_name)]
    max_budget = getattr(args, "max_budget_usd", None)
    if max_budget:
        parts += ["--max-budget", "<higher limit>" if reason == "budget" else repr(max_budget)]
        if getattr(args, "budget_policy", "stop") != "stop":
            parts += ["--budget-policy", args.budget_policy]
    for price in getattr(args, "model_price", None) or []:
        parts += ["--model-price", price]
    if getattr(args, "allow_unpriced", False):
        parts.append("--allow-unpriced")
    if fail_on := getattr(args, "fail_on", None):
        parts += ["--fail-on", fail_on]
    if triage_file := getattr(args, "triage_file", None):
        parts += ["--triage-file", str(triage_file)]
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
    if detail and reason == "budget_unknown":
        lines.append(detail)
    elif detail and reason != "budget":
        lines.append(f"Provider message: {detail[:300]}")
    lines += [
        "The scan is not finished. Findings and agent progress are saved.",
        f"{action}, then continue with:",
        f"  {resume_command(args, reason)}",
        "Add any MCP options this run used. The sandbox is recreated, so files that "
        "exist only inside it are not kept.",
    ]
    return "\n".join(lines)
