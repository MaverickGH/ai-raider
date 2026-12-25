"""Benchmark harness: the results page, publishing rules and comparisons."""

from __future__ import annotations

import copy
import json
from typing import TYPE_CHECKING, Any

import pytest

from benchmarks.harness import page
from benchmarks.harness.common import BenchError, read_json, write_json
from benchmarks.harness.compare import compare, render_comparison
from benchmarks.harness.stats import summarize


if TYPE_CHECKING:
    from pathlib import Path


def result(recalls: list[float], **config: Any) -> dict[str, Any]:
    n = len(recalls)
    scans = [
        {
            "id": f"app.r{i}", "target": "app", "repeat": i, "status": "completed",
            "error": "/Users/someone/secret", "images": [{"id": "sha256:1"}],
            "score": {"titles": {"f1": "A title"}, "true_positives": {}},
        }
        for i in range(1, n + 1)
    ]  # fmt: skip
    return {
        "schema": 1, "id": "run-1", "status": "complete", "preliminary": n < 3,
        "suite": {
            "name": "s", "title": "Suite", "kind": "findings", "pin": None, "digest": "d",
            "scored_with_digest": "d", "targets": 1, "suite_size": 1,
            "limitations": ["Contamination: known apps."],
        },
        "config": {
            "engine": "ai-raider", "mode": "black-box", "hints": "none", "scan_mode": "quick",
            "repeats": n, "seed": 0, "budget_usd": 1, "settings": {"AIRAIDER_LLM": "m"},
            "instruction": "Test.", "tool_version": "1", "git": {"commit": "c" * 40,
                                                                "dirty": False}, **config,
        },
        "caps": {"usd": [5], "minutes": [60]},
        "host": None, "models_observed": ["m"], "complete_repeats": n, "excluded_targets": [],
        "unconfirmed_targets": [],
        "metrics": {"recall": summarize(recalls, bounds=(0, 1)),
                    "cost_usd": summarize([1.0 + i / 10 for i in range(n)])},
        "per_repeat": [], "cumulative": recalls, "total_cost_usd": 3.0, "cost_is_assumed": False,
        "unmetered": False,
        "targets": [{"id": "app", "name": "App", "role": "vulnerable", "known": 10, "runs": n,
                     "level": None, "found_in_runs": {"bug": sum(r > 0.5 for r in recalls)},
                     "false_positives": [0] * n, "pending": [1] * n,
                     "verification": "from public documentation, not verified live",
                     "confirmed_by": "A Person", "confirmed_on": "2026-12-31",
                     "cost_usd": summarize([1.0] * n), "minutes": summarize([2.0] * n),
                     "recall": summarize(recalls)}],
        "scans": scans,
    }  # fmt: skip


@pytest.fixture
def pages(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(page, "PAGE_JSON", tmp_path / "RESULTS.json")
    monkeypatch.setattr(page, "PAGE_MD", tmp_path / "RESULTS.md")
    return tmp_path


def run_dir(tmp_path: Path, data: dict[str, Any]) -> Path:
    write_json(tmp_path / "run" / "results.json", data)
    return tmp_path / "run"


def test_committed_page_is_generated_from_the_committed_data() -> None:
    assert page.PAGE_MD.read_text() == page.render_page(read_json(page.PAGE_JSON))


def test_empty_page_makes_no_claim() -> None:
    text = page.render_page(page.EMPTY)
    assert "No results yet" in text
    assert "%" not in text


def test_published_page_shows_every_repeat(pages: Path) -> None:
    root = run_dir(pages, result([0.2, 0.9, 0.4]))
    page.publish(root, preliminary=False, raw_data="https://example.org/raw.tar.gz")
    text = (pages / "RESULTS.md").read_text()
    assert "20.0%, 90.0%, 40.0%" in text
    assert "50.0%" in text
    assert "Contamination" in text
    assert "https://example.org/raw.tar.gz" in text
    assert "Preliminary" not in text
    data = (pages / "RESULTS.json").read_text()
    assert "/Users/" not in data
    assert "A title" not in data
    page.publish(root, preliminary=False, raw_data=None)
    assert len(json.loads((pages / "RESULTS.json").read_text())["results"]) == 1


def test_few_repeats_are_not_published_silently(pages: Path) -> None:
    root = run_dir(pages, result([0.9]))
    with pytest.raises(BenchError, match="3 are needed"):
        page.publish(root, preliminary=False, raw_data=None)
    page.publish(root, preliminary=True, raw_data=None)
    text = (pages / "RESULTS.md").read_text()
    assert "Do not quote these numbers" in text
    assert "none (1 repeat)" in text


def test_unconfirmed_ground_truth_is_not_release_quality(pages: Path) -> None:
    data = {**result([0.5, 0.5, 0.5]), "unconfirmed_targets": ["app"]}
    data["targets"][0].update(confirmed_by=None, confirmed_on=None)
    root = run_dir(pages, data)
    with pytest.raises(BenchError, match="no person has confirmed the ground truth of app"):
        page.publish(root, preliminary=False, raw_data=None)
    assert not (pages / "RESULTS.json").exists()
    page.publish(root, preliminary=True, raw_data=None)
    text = (pages / "RESULTS.md").read_text()
    assert "Not release quality" in text
    assert "not verified live; not confirmed by a person" in text


def test_page_names_who_confirmed_the_ground_truth() -> None:
    text = page.render_result(result([0.5, 0.5, 0.5]))
    assert "confirmed by A Person on 2026-12-31" in text
    assert "Not release quality" not in text


def test_undefined_metric_is_shown_as_such() -> None:
    data = result([0.5, 0.5, 0.5])
    data["metrics"]["cost_per_validated_usd"] = {**summarize([]), "undefined": 1}
    assert "not defined, 1 repeat(s) have no value" in page.render_result(data)


def test_page_shows_the_ground_truth_status_without_results() -> None:
    text = page.render_page(page.EMPTY)
    assert "| VAmPI | 10 | checked live once on 2026-12-25 |" in text
    assert text.count("from public documentation, not verified live") == 2


def test_selftest_dirty_and_empty_runs_are_never_published(pages: Path) -> None:
    cases = [
        (result([1, 1, 1], engine="stub"), "self-test"),
        (result([1, 1, 1], git={"commit": "c", "dirty": True}), "uncommitted"),
        ({**result([1, 1, 1]), "complete_repeats": 0}, "nothing to publish"),
    ]
    for data, message in cases:
        with pytest.raises(BenchError, match=message):
            page.publish(run_dir(pages, data), preliminary=True, raw_data=None)
    with pytest.raises(BenchError, match="https"):
        page.publish(run_dir(pages, result([1, 1, 1])), preliminary=False, raw_data="file:///x")
    assert not (pages / "RESULTS.json").exists()


def verdict(outcome: dict[str, Any], metric: str) -> str:
    return next(str(r["verdict"]) for r in outcome["metrics"] if r["metric"] == metric)


def test_comparison_finds_a_regression() -> None:
    outcome = compare(result([0.8, 0.82, 0.81]), result([0.4, 0.42, 0.38]))
    assert verdict(outcome, "recall") == "worse"
    assert verdict(outcome, "cost_usd") == "same"
    assert outcome["regression"]
    assert outcome["changed_setup"] == []
    assert outcome["targets"] == [{"item": "app/bug", "old": [3, 3], "new": [0, 3]}]
    assert "Regression: yes" in render_comparison(outcome)


def test_noisy_or_single_runs_are_inconclusive() -> None:
    noisy = compare(result([0.2, 0.9, 0.5]), result([0.1, 0.8, 0.4]))
    assert verdict(noisy, "recall") == "inconclusive"
    single = compare(result([0.9]), result([0.1]))
    assert verdict(single, "recall") == "inconclusive"
    assert not single["regression"]


def test_changed_setup_is_named() -> None:
    new = result([0.8, 0.8, 0.8], settings={"AIRAIDER_LLM": "other"}, scan_mode="deep")
    outcome = compare(result([0.8, 0.8, 0.8]), new)
    assert outcome["changed_setup"] == ["model", "scan mode"]


def test_incomparable_results_are_refused() -> None:
    old = result([0.8, 0.8, 0.8])
    other_suite, other_targets = copy.deepcopy(old), copy.deepcopy(old)
    other_suite["suite"]["name"] = "t"
    other_targets["targets"][0]["id"] = "b"
    for new, message in (
        (other_suite, "different suites"),
        (other_targets, "different targets"),
        (result([0.8], mode="white-box"), "white-box"),
        (result([0.8], engine="stub"), "self-test"),
    ):
        with pytest.raises(BenchError, match=message):
            compare(old, new)
