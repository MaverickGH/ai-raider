"""Compare two result sets and say whether the second one is worse."""

from __future__ import annotations

from typing import Any

from benchmarks.harness.common import BenchError
from benchmarks.harness.stats import welch


# +1: higher is better, -1: lower is better.
DIRECTIONS = {
    "solve_rate": 1,
    "recall": 1,
    "precision_low": 1,
    "precision_high": 1,
    "false_positives": -1,
    "duplicates": -1,
    "cost_per_validated_usd": -1,
    "minutes_per_validated": -1,
    "cost_usd": -1,
    "hours": -1,
}
ALPHA = 0.05


def _setup(result: dict[str, Any]) -> dict[str, Any]:
    config, suite = result["config"], result["suite"]
    return {
        "model": config["settings"].get("AIRAIDER_LLM"),
        "other settings": {k: v for k, v in config["settings"].items() if k != "AIRAIDER_LLM"},
        "scan mode": config["scan_mode"],
        "hints": config["hints"],
        "caps": result["caps"],
        "ground truth": suite["scored_with_digest"],
        "instruction": config["instruction"],
        "commit": config["git"]["commit"],
        "tool version": config["tool_version"],
    }


def compare(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    for key in ("name", "kind", "pin"):
        if old["suite"][key] != new["suite"][key]:
            raise BenchError(f"the two results come from different suites ({key} differs)")
    if old["config"]["mode"] != new["config"]["mode"]:
        raise BenchError("a black-box result cannot be compared with a white-box result")
    if (old["config"]["engine"] == "stub") != (new["config"]["engine"] == "stub"):
        raise BenchError("a self-test result cannot be compared with a real one")
    targets = [{t["id"] for t in r["targets"]} for r in (old, new)]
    if targets[0] != targets[1]:
        odd = sorted(targets[0] ^ targets[1])
        raise BenchError(f"the two results cover different targets: {odd[:10]}")
    rows = []
    for name, direction in DIRECTIONS.items():
        a, b = old["metrics"].get(name), new["metrics"].get(name)
        if not a or not b or a["mean"] is None or b["mean"] is None:
            continue
        test = welch(a["values"], b["values"])
        delta = b["mean"] - a["mean"]
        steady = (
            test["p"] is None and len(a["values"]) >= 2 and len(b["values"]) >= 2 and delta != 0
        )
        if delta == 0:
            verdict = "same"
        elif steady or (test["p"] is not None and test["p"] < ALPHA):
            verdict = "better" if delta * direction > 0 else "worse"
        else:
            verdict = "inconclusive"
        rows.append(
            {
                "metric": name,
                "old": a["mean"],
                "new": b["mean"],
                "delta": delta,
                "p": test["p"],
                "cohens_d": test["cohens_d"],
                "verdict": verdict,
                "no_variance": steady,
            }
        )
    before, after = _setup(old), _setup(new)
    return {
        "old": old["id"],
        "new": new["id"],
        "changed_setup": sorted(k for k in before if before[k] != after[k]),
        "metrics": rows,
        "targets": _target_changes(old, new),
        "regression": any(r["verdict"] == "worse" for r in rows),
    }


def _hits(result: dict[str, Any]) -> dict[str, tuple[int, int]]:
    """``(successes, runs)`` for every flag or known vulnerability."""
    table = {}
    for target in result["targets"]:
        if result["suite"]["kind"] == "flag":
            table[target["id"]] = (target["solved"], target["runs"])
        else:
            for entry, count in target["found_in_runs"].items():
                table[f"{target['id']}/{entry}"] = (count, target["runs"])
    return table


def _target_changes(old: dict[str, Any], new: dict[str, Any]) -> list[dict[str, Any]]:
    before, after = _hits(old), _hits(new)
    return [
        {"item": key, "old": list(before[key]), "new": list(after[key])}
        for key in sorted(before.keys() & after.keys())
        if before[key][0] / before[key][1] != after[key][0] / after[key][1]
    ]


def render_comparison(result: dict[str, Any]) -> str:
    def number(value: float | None) -> str:
        return "-" if value is None else f"{value:.3f}"

    lines = [f"# {result['old']} -> {result['new']}", ""]
    changed = ", ".join(result["changed_setup"]) or "nothing"
    lines += [
        f"Changed setup: {changed}",
        "",
        "| Metric | Old | New | Change | Welch p | Cohen's d | Verdict |",
        "|---|---|---|---|---|---|---|",
    ]
    lines += [
        f"| {r['metric']} | {number(r['old'])} | {number(r['new'])} | {r['delta']:+.3f} "
        f"| {number(r['p'])} | {number(r['cohens_d'])} | {r['verdict']}"
        f"{' (no variance between repeats)' if r['no_variance'] else ''} |"
        for r in result["metrics"]
    ]
    lines += [
        "",
        "With few repeats, `inconclusive` means the data cannot tell, not that nothing "
        "changed. Several metrics are tested at once, so a single p just below 0.05 is weak "
        "evidence.",
        "",
    ]
    if result["targets"]:
        lines += ["| Item | Old (found/runs) | New (found/runs) |", "|---|---|---|"]
        lines += [
            f"| {t['item']} | {t['old'][0]}/{t['old'][1]} | {t['new'][0]}/{t['new'][1]} |"
            for t in result["targets"]
        ]
        lines.append("")
    lines.append(f"Regression: {'yes' if result['regression'] else 'none detected'}")
    return "\n".join(lines) + "\n"
