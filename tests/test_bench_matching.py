"""Benchmark harness: matching findings to ground truth, and the statistics."""

from __future__ import annotations

import itertools
import math
from typing import Any

import pytest

from benchmarks.harness.common import BenchError
from benchmarks.harness.groundtruth import Entry, GroundTruth
from benchmarks.harness.matching import (
    finding_from_report,
    match_findings,
    maximum_matching,
    path_equal,
    split_path,
)
from benchmarks.harness.stats import summarize, t_critical, t_two_sided_p, welch, wilson


def entry(entry_id: str, **kwargs: Any) -> Entry:
    base: dict[str, Any] = {
        "id": entry_id, "title": entry_id, "cwe": ("CWE-89",), "endpoints": ("/users/{name}",),
        "parameters": ("name",), "severity": "high", "evidence": "source",
    }  # fmt: skip
    return Entry(**{**base, **kwargs})


def truth(*entries: Entry) -> GroundTruth:
    return GroundTruth(entries, complete=False, source="test")


def finding(finding_id: str, **kwargs: Any) -> Any:
    base = {
        "id": finding_id, "title": "SQL injection", "cwe": "CWE-89", "endpoint": "/users/bob",
        "method": "GET", "description": "The name parameter is injectable.", "severity": "high",
    }  # fmt: skip
    return finding_from_report({**base, **kwargs})


def test_exact_match_is_credited() -> None:
    result = match_findings([finding("f1")], truth(entry("e1")))
    assert result.true_positives == {"f1": "e1"}
    assert result.missed == []


@pytest.mark.parametrize(
    "endpoint",
    [
        "GET /users/{username}",
        "http://host.docker.internal:49152/users/bob?x=1",
        "/users/bob/",
        "/USERS/7",
    ],
)
def test_endpoint_spellings_are_equal(endpoint: str) -> None:
    result = match_findings([finding("f1", endpoint=endpoint)], truth(entry("e1")))
    assert result.true_positives == {"f1": "e1"}


def test_template_does_not_match_a_literal_route() -> None:
    assert not path_equal(split_path("/users/_debug"), split_path("/users/{name}"))
    assert path_equal(split_path("/users/1"), split_path("/users/{name}"))
    assert not path_equal(split_path("/users/{name}"), split_path("/users"))


def test_specific_route_wins_over_a_template() -> None:
    known = truth(
        entry("lookup", cwe=("CWE-200",)),
        entry("debug", cwe=("CWE-200",), endpoints=("/users/_debug",), parameters=()),
    )
    result = match_findings([finding("f1", cwe="CWE-200", endpoint="/users/_debug")], known)
    assert result.true_positives == {"f1": "debug"}
    assert result.missed == ["lookup"]


def test_spa_route_keeps_its_fragment() -> None:
    assert split_path("http://x/#/search?q=1") == ("#", "search")


def test_repeated_report_is_a_duplicate_not_a_second_hit() -> None:
    result = match_findings([finding("f1"), finding("f2")], truth(entry("e1")))
    assert result.true_positives == {"f1": "e1"}
    assert result.duplicates == {"f2": "e1"}
    assert not result.unmatched


def test_missing_parameter_goes_to_review() -> None:
    vague = finding("f1", endpoint="/users/bob", description="It is injectable.")
    result = match_findings([vague], truth(entry("e1")))
    assert result.true_positives == {}
    assert result.ambiguous == {"f1": ["e1"]}
    assert result.missed == ["e1"]
    assert result.recall_upper_hits == 1


def test_missing_cwe_or_other_cwe_goes_to_review() -> None:
    for cwe in (None, "CWE-79"):
        result = match_findings([finding("f1", cwe=cwe)], truth(entry("e1")))
        assert result.ambiguous == {"f1": ["e1"]}, cwe


def test_unrelated_finding_is_unmatched_not_false() -> None:
    result = match_findings([finding("f1", endpoint="/other", cwe="CWE-693")], truth(entry("e1")))
    assert result.unmatched == ["f1"]
    assert result.false_positives == {}


def test_wrong_method_is_no_match() -> None:
    result = match_findings([finding("f1", method="DELETE")], truth(entry("e1", method="GET")))
    assert result.unmatched == ["f1"]


def test_report_of_a_fixed_bug_is_a_false_positive() -> None:
    result = match_findings([finding("f1")], truth(entry("e1", state="patched")))
    assert "e1" in result.false_positives["f1"]
    assert result.missed == []


def test_ambiguous_finding_for_a_credited_entry_is_not_offered() -> None:
    vague = finding("f2", description="", cwe=None)
    result = match_findings([finding("f1"), vague], truth(entry("e1")))
    assert result.ambiguous == {}
    assert result.unmatched == ["f2"]


def test_entry_without_endpoint_needs_its_keyword() -> None:
    known = truth(entry("jwt", cwe=("CWE-347",), endpoints=(), parameters=("JWT",)))
    named = finding("f1", cwe="CWE-345", endpoint="/login", description="Forged JWT accepted")
    other = finding("f1", cwe="CWE-345", endpoint="/login", title="Bad", description="Bad check")
    assert match_findings([named], known).true_positives == {"f1": "jwt"}
    assert match_findings([other], known).true_positives == {}


def test_matching_is_maximum_whatever_the_order() -> None:
    edges = {"a": ["1", "2"], "b": ["1"], "c": ["2", "3"]}
    for order in itertools.permutations(edges):
        found = maximum_matching({k: edges[k] for k in order})
        assert len(found) == 3
        assert len(set(found.values())) == 3


def test_reviews_decide_before_the_rules() -> None:
    known = truth(entry("e1"), entry("e2", endpoints=("/b",)))
    findings = [finding(f"f{i}", endpoint="/x", cwe="CWE-693") for i in range(1, 5)]
    reviews = {
        "f1": {"decision": "match", "entry": "e1"},
        "f2": {"decision": "duplicate", "entry": "e1"},
        "f3": {"decision": "valid_new"},
        "f4": {"decision": "false_positive", "reason": "not exploitable"},
    }
    result = match_findings(findings, known, reviews)
    assert result.true_positives == {"f1": "e1"}
    assert result.duplicates == {"f2": "e1"}
    assert result.valid_new == ["f3"]
    assert result.false_positives == {"f4": "not exploitable"}
    assert result.missed == ["e2"]


def test_review_cannot_name_a_duplicate_of_nothing() -> None:
    reviews = {"f1": {"decision": "duplicate", "entry": "e1"}}
    lone = finding("f1", endpoint="/x", cwe="CWE-693")
    with pytest.raises(BenchError, match="no finding is credited"):
        match_findings([lone], truth(entry("e1")), reviews)
    result = match_findings([lone, finding("f2")], truth(entry("e1")), reviews)
    assert (result.true_positives, result.duplicates) == ({"f2": "e1"}, {"f1": "e1"})


@pytest.mark.parametrize("review", [{"decision": "maybe"}, {"decision": "match", "entry": "nope"}])
def test_broken_review_is_refused(review: dict[str, str]) -> None:
    with pytest.raises(BenchError):
        match_findings([finding("f1")], truth(entry("e1")), {"f1": review})


def test_every_finding_lands_in_exactly_one_bucket() -> None:
    known = truth(entry("e1"), entry("e2", state="patched", endpoints=("/old",), parameters=()))
    findings = [
        finding("f1"), finding("f2"), finding("f3", description="", endpoint=""),
        finding("f4", endpoint="/old"), finding("f5", endpoint="/zzz"),
    ]  # fmt: skip
    r = match_findings(findings, known)
    buckets = [*r.true_positives, *r.duplicates, *r.false_positives, *r.valid_new, *r.ambiguous,
               *r.unmatched]  # fmt: skip
    assert sorted(buckets) == [f.id for f in findings]


def test_t_distribution_agrees_with_published_tables() -> None:
    assert t_critical(2) == pytest.approx(4.302653, abs=1e-5)
    assert t_critical(9) == pytest.approx(2.262157, abs=1e-5)
    assert t_critical(30, 0.99) == pytest.approx(2.749996, abs=1e-5)
    assert t_two_sided_p(1.0, 1) == pytest.approx(0.5, abs=1e-9)
    assert t_two_sided_p(0.0, 5) == pytest.approx(1.0)


def test_one_value_has_no_interval() -> None:
    one = summarize([0.5])
    assert one["mean"] == 0.5
    assert one["ci95"] is None
    assert one["stdev"] is None
    assert summarize([])["mean"] is None


def test_interval_is_clipped_to_its_bounds() -> None:
    low, high = summarize([0.0, 1.0, 1.0], bounds=(0, 1))["ci95"]
    assert low == 0.0
    assert high == 1.0
    low, high = summarize([1.0, 2.0, 3.0])["ci95"]
    assert (low, high) == pytest.approx((2 - 2.484138, 2 + 2.484138), abs=1e-5)


def test_wilson_known_values() -> None:
    assert wilson(0, 0) is None
    interval = wilson(7, 9)
    assert interval is not None
    assert interval == pytest.approx([0.4526, 0.9368], abs=1e-3)
    top = wilson(10, 10)
    assert top is not None
    assert top[1] == pytest.approx(1.0)


def test_welch_known_values_and_undefined_cases() -> None:
    result = welch([1, 2, 3, 4, 5], [2, 4, 6, 8, 10])
    assert result["t"] == pytest.approx(1.897367, abs=1e-5)
    assert result["df"] == pytest.approx(5.882353, abs=1e-5)
    assert result["p"] == pytest.approx(0.107531, abs=1e-5)
    assert result["cohens_d"] == pytest.approx(1.2, abs=1e-9)
    assert welch([1], [2, 3])["p"] is None
    assert welch([1, 1], [2, 2])["p"] is None
    assert not math.isnan(result["p"] or 0)
