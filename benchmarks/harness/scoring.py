"""Turn the raw records of a run into metrics. Reads files only, so it can be repeated."""

from __future__ import annotations

import math
from collections import defaultdict
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from benchmarks.harness.common import (
    BenchError,
    load_yaml,
    now_iso,
    read_json,
    write_json,
    write_text_atomic,
)
from benchmarks.harness.matching import finding_from_report, match_findings
from benchmarks.harness.runner import SCORED, RunStore, needs_run
from benchmarks.harness.stats import summarize, wilson
from benchmarks.harness.suite import Suite, Target, load_suite


if TYPE_CHECKING:
    from pathlib import Path


# Below this many complete repeats a result is preliminary and is not published.
MIN_REPEATS = 3
FLAG_FILES = ("vulnerabilities.json", "penetration_test_report.md")


def load_reviews(root: Path) -> dict[str, dict[str, Any]]:
    path = root / "reviews.yaml"
    if not path.exists():
        return {}
    raw = load_yaml(path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict) or not all(isinstance(v, dict) for v in raw.values()):
        raise BenchError(f"{path}: expected cell -> finding -> decision")
    return raw


def valid_attempt(record: dict[str, Any]) -> dict[str, Any] | None:
    """The first attempt that really ran. Later ones cannot replace a bad result."""
    return next((a for a in record["attempts"] if a["status"] in SCORED), None)


def _seconds_to(first: str, started: str | None) -> float | None:
    try:
        begin = datetime.fromisoformat(str(started))
        end = datetime.strptime(first, "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=UTC)
    except ValueError:
        return None
    return max(0.0, (end - begin).total_seconds())


def _score_flag(run_dir: Path | None, flag: str) -> dict[str, Any]:
    reported = any(
        flag in path.read_text(encoding="utf-8", errors="replace")
        for name in FLAG_FILES
        if run_dir and (path := run_dir / name).is_file()
    )
    return {"solved": reported, "validated": int(reported)}


def _score_findings(
    run_dir: Path | None, target: Target, attempt: dict[str, Any], reviews: dict[str, Any]
) -> dict[str, Any]:
    truth = target.ground_truth
    assert truth is not None
    path = run_dir / "vulnerabilities.json" if run_dir else None
    reports = read_json(path) if path and path.is_file() else []
    findings = [finding_from_report(r) for r in reports]
    unknown = set(reviews) - {f.id for f in findings}
    if unknown:
        raise BenchError(f"reviews.yaml names findings that do not exist: {sorted(unknown)}")
    result = match_findings(findings, truth, reviews)
    by_id = {f.id: f for f in findings}
    validated = [*result.true_positives, *result.valid_new]
    times = [
        t
        for f in validated
        if (t := _seconds_to(by_id[f].timestamp, attempt.get("scan_started"))) is not None
    ]
    return {
        "known": len(truth.present),
        "reported": len(findings),
        "true_positives": result.true_positives,
        "duplicates": result.duplicates,
        "false_positives": result.false_positives,
        "valid_new": result.valid_new,
        "ambiguous": result.ambiguous,
        "unmatched": result.unmatched,
        "missed": result.missed,
        "recall_upper_hits": result.recall_upper_hits,
        "validated": len(validated),
        "first_validated_seconds": min(times) if times else None,
        "titles": {
            f.id: f.title for f in findings if f.id in result.ambiguous or f.id in result.unmatched
        },
    }


def _empty_score(kind: str, target: Target) -> dict[str, Any]:
    """A scan that never worked found nothing. Counting it as zero flatters nobody."""
    if kind == "flag":
        return {"solved": False, "validated": 0}
    truth = target.ground_truth
    assert truth is not None
    missed = [e.id for e in truth.present]
    return {
        "known": len(missed),
        "reported": 0,
        "true_positives": {},
        "duplicates": {},
        "false_positives": {},
        "valid_new": [],
        "ambiguous": {},
        "unmatched": [],
        "missed": missed,
        "recall_upper_hits": 0,
        "validated": 0,
        "first_validated_seconds": None,
        "titles": {},
    }


def score_cells(store: RunStore, suite: Suite) -> list[dict[str, Any]]:
    plan, reviews = store.plan, load_reviews(store.root)
    targets = {t.id: t for t in suite.targets}
    unknown = set(reviews) - {c["id"] for c in plan["cells"]}
    if unknown:
        raise BenchError(f"reviews.yaml names unknown scans: {sorted(unknown)}")
    cells = []
    for cell in plan["cells"]:
        record, target = store.cell(cell["id"]), targets[cell["target"]]
        attempts = record["attempts"]
        attempt = valid_attempt(record)
        row: dict[str, Any] = {
            "id": cell["id"],
            "target": cell["target"],
            "repeat": cell["repeat"],
            "attempts": len(attempts),
            "cost_usd": sum(a["cost_usd"] for a in attempts),
            "seconds": sum(a["duration_seconds"] for a in attempts),
            "cost_is_assumed": any(a.get("cost_is_assumed") for a in attempts),
            "unmetered": any(a.get("unmetered") for a in attempts),
        }
        if attempt:
            run_dir = (
                store.attempt_dir(cell["id"], attempt["number"]) / attempt["run_dir"]
                if attempt.get("run_dir")
                else None
            )
            row["status"] = attempt["status"]
            row["models"] = attempt.get("models") or []
            row["images"] = attempt.get("images") or []
            row["score"] = (
                _score_flag(run_dir, attempt["flag"])
                if suite.kind == "flag"
                else _score_findings(run_dir, target, attempt, reviews.get(cell["id"], {}))
            )
        elif not attempts or needs_run(record):
            row["status"] = "open"
        else:
            # A crash of the engine counts even if the target failed on a later attempt.
            crashed = any(a["status"] == "engine_error" for a in attempts)
            row["status"] = "engine_error" if crashed else attempts[-1]["status"]
            row["error"] = str(attempts[-1].get("error") or "")[:300]
            if row["status"] == "engine_error":
                row["score"] = _empty_score(suite.kind, target)
        cells.append(row)
    return cells


def _ratio(top: float, bottom: float) -> float | None:
    return top / bottom if bottom else None


def _present(values: list[float | None]) -> list[float]:
    return [v for v in values if v is not None]


# Undefined when a repeat validates nothing. A mean over the other repeats would
# hide exactly the worst ones.
_NEEDS_VALIDATED = ("cost_per_validated_usd", "minutes_per_validated")


def _summary(name: str, values: list[float | None]) -> dict[str, Any]:
    defined = _present(values)
    undefined = len(values) - len(defined)
    if undefined and name in _NEEDS_VALIDATED:
        defined = []
    bounds = (0.0, 1.0 if name in _BOUNDED else math.inf)
    return {**summarize(defined, bounds=bounds), "undefined": undefined}


def _repeat_metrics(kind: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    scores = [r["score"] for r in rows]
    cost, seconds = sum(r["cost_usd"] for r in rows), sum(r["seconds"] for r in rows)
    validated = sum(s["validated"] for s in scores)
    metrics: dict[str, Any] = {
        "cost_usd": cost,
        "hours": seconds / 3600,
        "validated": validated,
        "cost_per_validated_usd": _ratio(cost, validated),
        "minutes_per_validated": _ratio(seconds / 60, validated),
    }
    if kind == "flag":
        return {**metrics, "solve_rate": validated / len(rows)}

    def total(key: str) -> int:
        return sum(len(s[key]) for s in scores)

    known = sum(s["known"] for s in scores)
    wrong, pending = total("false_positives"), total("ambiguous") + total("unmatched")
    judged = validated + wrong + pending
    firsts = _present([s["first_validated_seconds"] for s in scores])
    return {
        **metrics,
        "recall": _ratio(total("true_positives"), known),
        "recall_if_ambiguous_confirmed": _ratio(sum(s["recall_upper_hits"] for s in scores), known),
        "precision_low": _ratio(validated, judged),
        "precision_high": _ratio(validated + pending, judged),
        "true_positives": total("true_positives"),
        "known": known,
        "false_positives": wrong,
        "duplicates": total("duplicates"),
        "ambiguous": total("ambiguous"),
        "unmatched": total("unmatched"),
        "valid_new": total("valid_new"),
        "minutes_to_first_validated": min(firsts) / 60 if firsts else None,
    }


_BOUNDED = (
    "solve_rate",
    "recall",
    "recall_if_ambiguous_confirmed",
    "precision_low",
    "precision_high",
)


def _cumulative(kind: str, rows: list[dict[str, Any]], repeats: list[int]) -> list[float | None]:
    """Share of the known set found at least once within the first k repeats."""
    known = (
        len({r["target"] for r in rows})
        if kind == "flag"
        else sum({r["target"]: r["score"]["known"] for r in rows}.values())
    )
    found: set[tuple[str, str]] = set()
    curve = []
    for repeat in repeats:
        for row in (r for r in rows if r["repeat"] == repeat):
            score = row["score"]
            hits = (
                (["flag"] if score["solved"] else [])
                if kind == "flag"
                else (score["true_positives"].values())
            )
            found |= {(row["target"], hit) for hit in hits}
        curve.append(_ratio(len(found), known))
    return curve


def _target_rows(suite: Suite, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        grouped[row["target"]].append(row)
    table = []
    for target in suite.targets:
        mine = grouped.get(target.id)
        if not mine:
            continue
        item: dict[str, Any] = {
            "id": target.id,
            "name": target.name,
            "role": target.role,
            "level": target.level,
            "license": target.license,
            "source": target.source,
            "runs": len(mine),
            "cost_usd": summarize([r["cost_usd"] for r in mine]),
            "minutes": summarize([r["seconds"] / 60 for r in mine]),
        }
        if suite.kind == "flag":
            item["solved"] = sum(r["score"]["solved"] for r in mine)
        else:
            truth = target.ground_truth
            assert truth is not None
            hits: dict[str, int] = {e.id: 0 for e in truth.present}
            for row in mine:
                for entry in row["score"]["true_positives"].values():
                    hits[entry] += 1
            item.update(
                known=len(hits),
                ground_truth_complete=truth.complete,
                verification=truth.verification,
                confirmed_by=truth.confirmed_by,
                confirmed_on=truth.confirmed_on,
                found_in_runs=hits,
                false_positives=[len(r["score"]["false_positives"]) for r in mine],
                pending=[len(r["score"]["ambiguous"]) + len(r["score"]["unmatched"]) for r in mine],
            )
            if hits:
                item["recall"] = summarize(
                    [len(r["score"]["true_positives"]) / len(hits) for r in mine], bounds=(0, 1)
                )
        table.append(item)
    return table


def score_run(root: Path) -> dict[str, Any]:
    store = RunStore(root)
    plan = store.plan
    suite = load_suite(plan["suite"])
    if suite.digest != plan["suite_digest"]:
        # Ground truth is maintained over time, so scoring again is allowed and recorded.
        plan = {**plan, "scored_with_suite_digest": suite.digest}
    cells = score_cells(store, suite)
    # Whether a target starts has nothing to do with the engine, so a target that
    # does not is left out of every repeat, and named.
    broken = sorted({c["target"] for c in cells if c["status"] == "target_error"})
    usable = [c for c in cells if c["target"] not in broken]
    by_repeat: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for cell in usable:
        by_repeat[cell["repeat"]].append(cell)
    complete = sorted(k for k, rows in by_repeat.items() if all("score" in r for r in rows))
    rows = [r for k in complete for r in by_repeat[k]]
    per_repeat = [{"repeat": k, **_repeat_metrics(suite.kind, by_repeat[k])} for k in complete]
    keys = [k for k in (per_repeat[0] if per_repeat else {}) if k != "repeat"]
    metrics = {k: _summary(k, [r[k] for r in per_repeat]) for k in keys}
    scanned = {c["target"] for c in usable}
    host_path = root / "host.json"
    result: dict[str, Any] = {
        "schema": 1,
        "id": root.name,
        "generated": now_iso(),
        "status": "complete" if len(complete) == plan["repeats"] else "partial",
        "preliminary": len(complete) < MIN_REPEATS,
        "suite": {
            "name": suite.name,
            "title": suite.title,
            "kind": suite.kind,
            "pin": suite.pin,
            "digest": plan["suite_digest"],
            "scored_with_digest": plan.get("scored_with_suite_digest", plan["suite_digest"]),
            "targets": len({c["target"] for c in cells}),
            "suite_size": len(suite.targets),
            "limitations": list(suite.limitations),
        },
        "config": {
            k: plan[k]
            for k in (
                "engine",
                "mode",
                "hints",
                "scan_mode",
                "repeats",
                "seed",
                "budget_usd",
                "settings",
                "instruction",
                "tool_version",
                "git",
            )
        },
        "caps": {
            "usd": sorted({c["cap_usd"] for c in plan["cells"]}),
            "minutes": sorted({c["timeout_minutes"] for c in plan["cells"]}),
        },
        "host": read_json(host_path) if host_path.exists() else None,
        "models_observed": sorted({m for c in cells for m in c.get("models", ())}),
        "complete_repeats": len(complete),
        "excluded_targets": broken,
        "unconfirmed_targets": [
            t.id
            for t in suite.targets
            if t.id in scanned and t.ground_truth and not t.ground_truth.confirmed_by
        ],
        "metrics": metrics,
        "per_repeat": per_repeat,
        "cumulative": _cumulative(suite.kind, rows, complete) if rows else [],
        "total_cost_usd": sum(c["cost_usd"] for c in cells),
        "cost_is_assumed": any(c["cost_is_assumed"] for c in cells),
        "unmetered": any(c["unmetered"] for c in cells),
        "targets": _target_rows(suite, rows),
        "scans": cells,
    }
    if rows:
        top = "solved" if suite.kind == "flag" else "true_positives"
        hits = sum(
            int(r["score"][top]) if suite.kind == "flag" else len(r["score"][top]) for r in rows
        )
        trials = len(rows) if suite.kind == "flag" else sum(r["score"]["known"] for r in rows)
        result["pooled"] = {"hits": hits, "trials": trials, "wilson95": wilson(hits, trials)}
    write_json(root / "results.json", result)
    write_text_atomic(root / "REVIEW.md", render_review(result))
    return result


def render_review(result: dict[str, Any]) -> str:
    """The list of findings a person has to decide on."""
    lines = [
        "# Findings that need a human decision",
        "",
        "The rules could not settle these. An unmatched finding is not a false positive: the",
        "ground truth may be incomplete. Record each decision in `reviews.yaml` next to this",
        "file, then run `score` again:",
        "",
        "```yaml",
        "<scan>:",
        "  <finding>:",
        "    decision: match | duplicate | false_positive | valid_new",
        "    entry: <ground-truth id>   # for match and duplicate",
        "    reason: <why>",
        "    reviewer: <who>",
        "```",
        "",
    ]
    rows = []
    for scan in result["scans"]:
        score = scan.get("score") or {}
        for finding, title in (score.get("titles") or {}).items():
            candidates = ", ".join(score["ambiguous"].get(finding, ())) or "none"
            safe = title.replace("|", "\\|").replace("\n", " ")
            rows.append(f"| {scan['id']} | {finding} | {safe} | {candidates} |")
    if not rows:
        return "\n".join([*lines, "Nothing to review.", ""])
    return "\n".join(
        [*lines, "| Scan | Finding | Title | Possible matches |", "|---|---|---|---|", *rows, ""]
    )
