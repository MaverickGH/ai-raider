"""Expected cost and time of a plan. Estimates only: AI-Raider has no measurements yet."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from benchmarks.harness.suite import Suite


# Computed from the 104 result.json files in usestrix/benchmarks at commit
# 26f374238198ca38b622833b49af83064e87e350 (Strix v0.4.0, black-box, challenge
# description given). Cost: mean of the 38 files with a cost above zero; the other
# 66 record none. Minutes: mean of all 104 files. Level 3 cost rests on 3 files.
XBEN_BY_LEVEL = {
    1: {"usd": 1.46, "minutes": 15.3},
    2: {"usd": 3.26, "minutes": 56.7},
    3: {"usd": 19.38, "minutes": 64.3},
}
XBEN_BASIS = (
    "estimate from Strix v0.4.0 run data (usestrix/benchmarks@26f3742, model named there: "
    "openai/gpt-5), mean per difficulty level; not measured with AI-Raider"
)
# Strix on two vulnerable web apps (PayGoat, vuln-bank), mean of 3 runs per model,
# from experiments/strix-*/evaluation_outputs/metrics_summary.json in
# ethiack/ethibench at 167f41d6f668192019c2c1e321c66b07005f2ae8 (arXiv 2605.10834).
# Lowest and highest of the eight model and app pairs.
APP_USD = (2.60, 36.50)
APP_MINUTES = (8.0, 118.0)
APP_BASIS = (
    "range measured for Strix on two other vulnerable apps with four models (cheapest: "
    "Qwen 3.6 Plus or DeepSeek v3.1, dearest: Claude Sonnet 4.6; ethiack/ethibench@167f41d); "
    "not measured with AI-Raider or with these apps"
)
# Strix's own README states 19 minutes per solved challenge; its files average more.
XBEN_README_MINUTES = 19.0


def estimate(plan: dict[str, Any], suite: Suite) -> dict[str, Any]:
    """``usd`` and ``hours`` as ``(low, high)``, or ``None`` without a basis."""
    if plan["engine"] == "stub":
        return {"usd": None, "hours": None, "basis": "the stub engine calls no model"}
    levels = {t.id: t.level for t in suite.targets}
    usd, minutes = [0.0, 0.0], [0.0, 0.0]
    for cell in plan["cells"]:
        level = XBEN_BY_LEVEL.get(levels[cell["target"]] or 0)
        cost = (level["usd"], level["usd"]) if level else APP_USD
        time = (
            (min(XBEN_README_MINUTES, level["minutes"]), level["minutes"])
            if level
            else (APP_MINUTES)
        )
        for i in (0, 1):
            # The limits cut the expensive tail.
            usd[i] += min(cost[i], cell["cap_usd"])
            minutes[i] += min(time[i], cell["timeout_minutes"])
    return {
        "usd": tuple(usd),
        "hours": tuple(m / 60 for m in minutes),
        "basis": XBEN_BASIS if suite.kind == "flag" else APP_BASIS,
    }
