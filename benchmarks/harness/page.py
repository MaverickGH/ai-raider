"""The public results page. It shows no numbers until a real run is published."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from benchmarks.harness.common import (
    BENCH_ROOT,
    BenchError,
    read_json,
    write_json,
    write_text_atomic,
)
from benchmarks.harness.scoring import MIN_REPEATS
from benchmarks.harness.suite import load_suite


if TYPE_CHECKING:
    from pathlib import Path


PAGE_JSON = BENCH_ROOT / "RESULTS.json"
PAGE_MD = BENCH_ROOT / "RESULTS.md"
EMPTY: dict[str, Any] = {"schema": 1, "results": []}
_RATES = (
    "solve_rate",
    "recall",
    "recall_if_ambiguous_confirmed",
    "precision_low",
    "precision_high",
)
_LABELS = (
    ("solve_rate", "Challenges solved"),
    ("recall", "Recall on the ground truth"),
    ("recall_if_ambiguous_confirmed", "Recall if every ambiguous finding is confirmed"),
    ("precision_low", "Precision if every open finding is wrong"),
    ("precision_high", "Precision if every open finding is right"),
    ("validated", "Validated findings per repeat"),
    ("false_positives", "Confirmed false positives per repeat"),
    ("unmatched", "Unmatched findings per repeat (not reviewed)"),
    ("ambiguous", "Ambiguous findings per repeat (not reviewed)"),
    ("duplicates", "Duplicate reports per repeat"),
    ("cost_usd", "Cost per repeat, USD"),
    ("hours", "Scan time per repeat, hours"),
    ("cost_per_validated_usd", "Cost per validated finding, USD"),
    ("minutes_per_validated", "Minutes per validated finding"),
)


def _value(name: str, value: float | None) -> str:
    if value is None:
        return "-"
    return f"{value * 100:.1f}%" if name in _RATES else f"{value:.2f}"


def _text(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ").replace("<", "&lt;")


def _metric_rows(result: dict[str, Any]) -> list[str]:
    rows = ["| Metric | Mean | Std. dev. | 95% interval | Every repeat |", "|---|---|---|---|---|"]
    for name, label in _LABELS:
        item = result["metrics"].get(name)
        undefined, note = (item or {}).get("undefined", 0), ""
        if not item or (item["mean"] is None and not undefined):
            continue
        if item["mean"] is None:
            rows.append(
                f"| {label} | not defined, {undefined} repeat(s) have no value | - | - | - |"
            )
            continue
        if undefined:
            note = f" ({undefined} repeat(s) without a value left out)"
        ci = item["ci95"]
        interval = f"{_value(name, ci[0])} to {_value(name, ci[1])}" if ci else "none (1 repeat)"
        values = ", ".join(_value(name, v) for v in item["values"])
        rows.append(
            f"| {label}{note} | {_value(name, item['mean'])} | {_value(name, item['stdev'])} "
            f"| {interval} | {values} |"
        )
    return rows


def confirmation(by: str | None, on: str | None) -> str:
    return f"confirmed by {by} on {on}" if by else "not confirmed by a person"


def _target_rows(result: dict[str, Any]) -> list[str]:
    if result["suite"]["kind"] == "flag":
        rows = [
            "| Challenge | Level | Solved / runs | Mean cost, USD | Mean minutes |",
            "|---|---|---|---|---|",
        ]
        rows += [
            f"| {t['id']} | {t['level']} | {t['solved']}/{t['runs']} "
            f"| {t['cost_usd']['mean']:.2f} | {t['minutes']['mean']:.1f} |"
            for t in result["targets"]
        ]
        return rows
    rows = [
        "| Target | Role | Known | Mean recall | Confirmed false positives per run "
        "| Open findings per run | Mean cost, USD | Mean minutes | Ground truth |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for target in result["targets"]:
        recall = _value("recall", target["recall"]["mean"]) if "recall" in target else "-"
        rows.append(
            f"| {_text(target['name'])} | {target['role']} | {target['known']} | {recall} "
            f"| {', '.join(map(str, target['false_positives']))} "
            f"| {', '.join(map(str, target['pending']))} "
            f"| {target['cost_usd']['mean']:.2f} | {target['minutes']['mean']:.1f} "
            f"| {_text(target['verification'])}; "
            f"{_text(confirmation(target['confirmed_by'], target['confirmed_on']))} |"
        )
    return rows


def render_result(result: dict[str, Any]) -> str:
    config, suite = result["config"], result["suite"]
    settings = config["settings"]
    host = result.get("host") or {}
    title = f"## {suite['title']} - {settings.get('AIRAIDER_LLM', 'stub engine')}"
    lines = [title, ""]
    if config["engine"] == "stub":
        lines += [
            "> **SELF-TEST. A scripted stub produced these numbers, not AI-Raider. They only "
            "show that the harness works. Costs are simulated.**",
            "",
        ]
    if result["preliminary"]:
        lines += [
            f"> **Preliminary: {result['complete_repeats']} complete repeat(s), fewer than "
            f"{MIN_REPEATS}. Do not quote these numbers as a result.**",
            "",
        ]
    if result["unconfirmed_targets"]:
        lines += [
            "> **Not release quality: no person has confirmed the ground truth of "
            f"{', '.join(result['unconfirmed_targets'])}. Recall and false positives depend on "
            "it. Do not quote these numbers as a result.**",
            "",
        ]
    if result["status"] == "partial":
        lines += [
            f"> Partial run: {result['complete_repeats']} of {config['repeats']} repeats "
            "finished. Unfinished repeats are not counted.",
            "",
        ]
    commit = config["git"]["commit"][:12] + (
        " plus local changes" if config["git"]["dirty"] else ""
    )
    image = (host.get("sandbox_image") or {}).get("id", "none")
    facts = [
        ("AI-Raider", f"{config['tool_version']}, commit {commit}"),
        ("Models seen in the run", ", ".join(result["models_observed"]) or "none"),
        ("Settings", ", ".join(f"{k}={v}" for k, v in sorted(settings.items())) or "defaults"),
        (
            "Mode",
            f"{config['mode']}, scan mode {config['scan_mode']}, "
            f"challenge description {'given' if config['hints'] == 'description' else 'not given'}",
        ),
        (
            "Limits per scan",
            f"USD {', '.join(f'{c:g}' for c in result['caps']['usd'])}; "
            f"{', '.join(map(str, result['caps']['minutes']))} minutes",
        ),
        (
            "Targets",
            f"{suite['targets']} of {suite['suite_size']}"
            + (f", pinned at {suite['pin'][:12]}" if suite["pin"] else ""),
        ),
        ("Not runnable on this host, left out", ", ".join(result["excluded_targets"]) or "none"),
        (
            "Repeats",
            f"{result['complete_repeats']} complete, order seed {config['seed']} "
            "(the engine and the models have no fixed seed)",
        ),
        (
            "Total spent",
            f"USD {result['total_cost_usd']:.2f}, all attempts included"
            + (" (partly assumed after a crash)" if result["cost_is_assumed"] else "")
            + (" (some scans reported no cost)" if result["unmetered"] else ""),
        ),
        (
            "Host",
            f"{host.get('system', '?')} {host.get('machine', '?')}, "
            f"Docker {(host.get('docker') or {}).get('server', '?')}, "
            f"target access: {host.get('target_access', '?')}",
        ),
        ("Sandbox image", image),
        ("Raw run data", result.get("raw_data") or "not published"),
    ]
    lines += ["| | |", "|---|---|", *(f"| {k} | {_text(v)} |" for k, v in facts), ""]
    lines += [f'Instruction given to the agent: "{_text(config["instruction"])}"', ""]
    if not result["metrics"]:
        return "\n".join([*lines, "No repeat is complete, so there are no metrics.", ""])
    lines += [*_metric_rows(result), ""]
    pooled = result.get("pooled")
    if pooled and pooled["wilson95"]:
        low, high = pooled["wilson95"]
        lines += [
            f"All repeats pooled: {pooled['hits']}/{pooled['trials']}, 95% Wilson interval "
            f"{low * 100:.1f}% to {high * 100:.1f}%. It treats every trial as independent, "
            "so it is too narrow when the same target is scanned repeatedly.",
            "",
        ]
    curve = ", ".join(
        f"k={i}: {_value('recall', v)}" for i, v in enumerate(result["cumulative"], 1)
    )
    lines += [f"Found at least once in the first k repeats: {curve}", ""]
    lines += [*_target_rows(result), ""]
    failed = [s for s in result["scans"] if s["status"] == "engine_error"]
    if failed:
        lines += [f"Scans that crashed and count as zero: {', '.join(s['id'] for s in failed)}", ""]
    if suite["limitations"]:
        lines += ["Limitations:", "", *(f"- {_text(item)}" for item in suite["limitations"]), ""]
    return "\n".join(lines)


def _truth_status() -> list[str]:
    """How far the shipped ground truth can be trusted, whether or not there are results."""
    lines = [
        "## Status of the ground truth",
        "",
        "Recall is only as good as the list it is measured against. A result counts as release "
        "quality only after a person has confirmed the entries of every target in it.",
        "",
        "| Target | Entries | How the entries were checked | Human confirmation |",
        "|---|---|---|---|",
    ]
    for target in load_suite("realworld").targets:
        truth = target.ground_truth
        assert truth is not None
        lines.append(
            f"| {_text(target.name)} | {len(truth.entries)} | {_text(truth.verification)} "
            f"| {_text(confirmation(truth.confirmed_by, truth.confirmed_on))} |"
        )
    return [*lines, ""]


def render_page(data: dict[str, Any]) -> str:
    lines = [
        "# AI-Raider benchmark results",
        "",
        "<!-- Generated by `python -m benchmarks.harness page` from RESULTS.json. "
        "Do not edit by hand. -->",
        "",
    ]
    if not data["results"]:
        lines += [
            "**No results yet.** Nobody has published an AI-Raider run of these suites, so we "
            "make no claim about its success rate. [README.md](README.md) explains how to "
            "produce a result.",
            "",
            *_truth_status(),
        ]
        return "\n".join(lines)
    lines += [
        "Every number is a mean over all complete repeats, shown with every single repeat. An "
        "unmatched finding is not counted as a false positive, because the ground truth may be "
        "incomplete. Duplicates are listed apart and do not enter precision. Intervals are "
        "Student t intervals over the repeats; one of zero width means that the repeats agreed, "
        "not that the value is certain.",
        "",
        *_truth_status(),
    ]
    return "\n".join([*lines, *(render_result(r) for r in data["results"])])


def load_page() -> dict[str, Any]:
    return read_json(PAGE_JSON) if PAGE_JSON.exists() else dict(EMPTY)


def write_page(data: dict[str, Any]) -> None:
    write_json(PAGE_JSON, data)
    write_text_atomic(PAGE_MD, render_page(data))


def _public(result: dict[str, Any], raw_data: str | None) -> dict[str, Any]:
    """The published copy: no finding titles and no error texts, which may hold local paths."""
    public = {**result, "raw_data": raw_data, "scans": []}
    for scan in result["scans"]:
        slim = {k: v for k, v in scan.items() if k not in ("error", "images")}
        if "score" in slim:
            slim["score"] = {k: v for k, v in slim["score"].items() if k != "titles"}
        slim["image_ids"] = sorted({i["id"] for i in scan.get("images", ())})
        public["scans"].append(slim)
    return public


def publish(root: Path, *, preliminary: bool, raw_data: str | None) -> None:
    result = read_json(root / "results.json")
    if result["config"]["engine"] == "stub":
        raise BenchError("a self-test run is not an AI-Raider result and cannot be published")
    if not result["complete_repeats"]:
        raise BenchError("no repeat is complete, so there is nothing to publish")
    if result["preliminary"] and not preliminary:
        raise BenchError(
            f"only {result['complete_repeats']} complete repeat(s); {MIN_REPEATS} are needed. "
            "--preliminary publishes it with a warning.",
        )
    if result["unconfirmed_targets"] and not preliminary:
        raise BenchError(
            "no person has confirmed the ground truth of "
            f"{', '.join(result['unconfirmed_targets'])}. Check the entries, record that in "
            "truth-confirmations.yaml (see the truth command) and score the run again. "
            "--preliminary publishes it with a warning.",
        )
    if result["config"]["git"]["dirty"]:
        raise BenchError("the run used uncommitted code, so nobody could reproduce it")
    if raw_data and not re.match(r"https://\S+$", raw_data):
        raise BenchError("--raw-data must be an https link")
    data = load_page()
    others = [r for r in data["results"] if r["id"] != result["id"]]
    data["results"] = [*others, _public(result, raw_data)]
    write_page(data)
