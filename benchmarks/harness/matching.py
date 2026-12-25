"""Deterministic matching of reported findings to ground truth.

The idea follows arXiv 2605.10834: candidate links between findings and ground
truth form a bipartite graph, and a maximum matching credits every entry at most
once. The paper builds candidates with an LLM judge; here only rules create
credit. A link the rules cannot settle goes to a human, never to the score.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlsplit

from benchmarks.harness.common import BenchError


if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence

    from benchmarks.harness.groundtruth import Entry, GroundTruth


# CWEs that agents use interchangeably for one root cause. A CWE outside every
# family only matches itself. A CWE may sit in several families.
CWE_FAMILIES: dict[str, frozenset[int]] = {
    "sql-injection": frozenset({89, 564, 943}),
    "nosql-injection": frozenset({943, 89}),
    "xss": frozenset({79, 80, 83, 87, 116}),
    "command-injection": frozenset({77, 78, 88}),
    "code-injection": frozenset({94, 95, 96, 1336, 917}),
    "object-authorization": frozenset({639, 284, 285, 566, 862, 863}),
    "missing-authentication": frozenset({287, 306, 862, 284}),
    "mass-assignment": frozenset({915, 269, 1321}),
    "data-exposure": frozenset({200, 201, 213, 359, 497, 522, 532, 538, 548, 552, 256, 312}),
    "path-traversal": frozenset({22, 23, 35, 36, 73, 98, 158, 626}),
    "ssrf": frozenset({918, 441}),
    "xxe": frozenset({611, 776, 827}),
    "open-redirect": frozenset({601}),
    "rate-limiting": frozenset({307, 770, 799, 400, 837}),
    "regex-dos": frozenset({1333, 400, 730, 185}),
    "user-enumeration": frozenset({203, 204, 208}),
    "jwt-and-keys": frozenset({347, 345, 321, 326, 327, 798, 1391, 1270, 290}),
    "weak-hashing": frozenset({327, 328, 916, 759, 760}),
    "password-change": frozenset({620, 640, 306, 287}),
    "deserialization": frozenset({502}),
    "csrf": frozenset({352}),
    "file-upload": frozenset({434, 646}),
    "business-logic": frozenset({840, 841, 20, 1284, 472, 602}),
}

_MATCH, _UNKNOWN, _MISMATCH = "match", "unknown", "mismatch"
_PLACEHOLDER_RE = re.compile(r"^(?:\{[^}]*\}|<[^>]*>|:[A-Za-z_]\w*|\$\{?\w+\}?|\*)$")
_ID_SEGMENT_RE = re.compile(r"^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}|[0-9a-fA-F]{24,})$")
_METHOD_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b")
_PATH_RE = re.compile(r"(?:https?://[^\s,;'\"`)]+|/[^\s,;'\"`)]*)")
_TEXT_FIELDS = (
    "title",
    "description",
    "endpoint",
    "impact",
    "technical_analysis",
    "poc_description",
    "poc_script_code",
    "evidence",
)


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    cwe: int | None
    paths: tuple[tuple[str, ...], ...]
    methods: frozenset[str]
    text: str
    severity: str
    timestamp: str = ""


@dataclass
class MatchResult:
    """Every finding lands in exactly one of the buckets below."""

    true_positives: dict[str, str] = field(default_factory=dict)  # finding id -> entry id
    duplicates: dict[str, str] = field(default_factory=dict)
    false_positives: dict[str, str] = field(default_factory=dict)  # reason
    valid_new: list[str] = field(default_factory=list)
    ambiguous: dict[str, list[str]] = field(default_factory=dict)
    unmatched: list[str] = field(default_factory=list)
    missed: list[str] = field(default_factory=list)
    recall_upper_hits: int = 0


def split_path(raw: str) -> tuple[str, ...]:
    """Path segments without host, query and trailing slash. SPA ``#/`` routes count."""
    parts = urlsplit(raw)
    path = parts.path
    if parts.fragment.startswith("/"):
        path = f"{path.rstrip('/')}/#{parts.fragment}"
    path = unquote(path.split("?", 1)[0])
    return tuple(seg for seg in path.split("/") if seg)


def _segment_equal(expected: str, reported: str) -> bool:
    if _PLACEHOLDER_RE.match(expected):
        return bool(reported)
    # An agent may template an id that the ground truth writes literally, but a
    # template never matches a literal route name.
    if _PLACEHOLDER_RE.match(reported):
        return bool(_ID_SEGMENT_RE.match(expected))
    return expected.lower() == reported.lower()


def path_equal(expected: tuple[str, ...], reported: tuple[str, ...]) -> bool:
    return len(expected) == len(reported) and all(
        _segment_equal(e, r) for e, r in zip(expected, reported, strict=True)
    )


def _specificity(path: tuple[str, ...]) -> int:
    return sum(not _PLACEHOLDER_RE.match(seg) for seg in path)


def parse_cwe(raw: Any) -> int | None:
    match = re.search(r"\d+", str(raw or ""))
    return int(match.group()) if match else None


def finding_from_report(report: Mapping[str, Any]) -> Finding:
    """Build a finding from one item of the engine's ``vulnerabilities.json``."""
    endpoint = str(report.get("endpoint") or "")
    methods = set(_METHOD_RE.findall(str(report.get("method") or "").upper()))
    methods |= set(_METHOD_RE.findall(endpoint))
    return Finding(
        id=str(report.get("id") or ""),
        title=str(report.get("title") or ""),
        cwe=parse_cwe(report.get("cwe")),
        paths=tuple(dict.fromkeys(split_path(p) for p in _PATH_RE.findall(endpoint))),
        methods=frozenset(methods),
        text="\n".join(str(report[f]) for f in _TEXT_FIELDS if report.get(f)),
        severity=str(report.get("severity") or "unknown").lower(),
        timestamp=str(report.get("timestamp") or ""),
    )


def cwe_signal(entry: Entry, finding: Finding) -> str:
    if finding.cwe is None:
        return _UNKNOWN
    expected = {parse_cwe(c) for c in entry.cwe}
    if finding.cwe in expected:
        return _MATCH
    for family in CWE_FAMILIES.values():
        if finding.cwe in family and expected & family:
            return _MATCH
    return _MISMATCH


def endpoint_signal(entry: Entry, finding: Finding, all_paths: Iterable[tuple[str, ...]]) -> str:
    if not entry.endpoints:
        return _MATCH
    if not finding.paths:
        return _UNKNOWN
    if entry.method and finding.methods and entry.method not in finding.methods:
        return _MISMATCH
    known = list(all_paths)
    for expected in (split_path(e) for e in entry.endpoints):
        for reported in finding.paths:
            if not path_equal(expected, reported):
                continue
            # /users/_debug must not match /users/{name} when /users/_debug is
            # itself a known route.
            if any(
                path_equal(other, reported) and _specificity(other) > _specificity(expected)
                for other in known
            ):
                continue
            return _MATCH
    return _MISMATCH


def parameter_signal(entry: Entry, finding: Finding) -> str:
    if not entry.parameters:
        return _MATCH
    for name in entry.parameters:
        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", finding.text, re.I):
            return _MATCH
    return _UNKNOWN


def classify(entry: Entry, finding: Finding, all_paths: Iterable[tuple[str, ...]]) -> str:
    """``strong`` creates credit, ``weak`` needs a human, ``none`` is no link."""
    cwe = cwe_signal(entry, finding)
    endpoint = endpoint_signal(entry, finding, all_paths)
    parameter = parameter_signal(entry, finding)
    signals = (cwe, endpoint, parameter)
    if all(s == _MATCH for s in signals):
        return "strong"
    if endpoint == _MISMATCH:
        return "none"
    if cwe == _MISMATCH:
        # Same endpoint and same named parameter under another CWE: often the
        # same bug with a different label, so a person decides.
        same_spot = bool(entry.endpoints and entry.parameters)
        return "weak" if same_spot and endpoint == _MATCH and parameter == _MATCH else "none"
    # Without an endpoint and without a CWE there is nothing to compare.
    if cwe == _UNKNOWN and (endpoint == _UNKNOWN or not entry.endpoints):
        return "none"
    return "weak"


def maximum_matching(edges: Mapping[str, Sequence[str]]) -> dict[str, str]:
    """Maximum bipartite matching by augmenting paths. Order of input decides ties."""
    owner: dict[str, str] = {}

    def assign(left: str, seen: set[str]) -> bool:
        for right in edges[left]:
            if right in seen:
                continue
            seen.add(right)
            if right not in owner or assign(owner[right], seen):
                owner[right] = left
                return True
        return False

    for left in edges:
        assign(left, set())
    return {left: right for right, left in owner.items()}


def _apply_reviews(
    findings: Sequence[Finding],
    truth: GroundTruth,
    reviews: Mapping[str, Mapping[str, Any]],
    result: MatchResult,
) -> list[Finding]:
    """Apply human decisions first; return the findings nobody reviewed."""
    present = {e.id for e in truth.present}
    taken: set[str] = set()
    rest: list[Finding] = []
    for finding in findings:
        review = reviews.get(finding.id)
        if review is None:
            rest.append(finding)
            continue
        decision = review.get("decision")
        entry_id = str(review.get("entry") or "")
        if decision in ("match", "duplicate") and entry_id not in present:
            raise BenchError(f"review of {finding.id}: unknown ground-truth entry {entry_id!r}")
        if decision == "match" and entry_id not in taken:
            taken.add(entry_id)
            result.true_positives[finding.id] = entry_id
        elif decision in ("match", "duplicate"):
            result.duplicates[finding.id] = entry_id
        elif decision == "false_positive":
            result.false_positives[finding.id] = str(review.get("reason") or "human review")
        elif decision == "valid_new":
            result.valid_new.append(finding.id)
        else:
            raise BenchError(f"review of {finding.id}: unknown decision {decision!r}")
    return rest


def match_findings(
    findings: Sequence[Finding],
    truth: GroundTruth,
    reviews: Mapping[str, Mapping[str, Any]] | None = None,
) -> MatchResult:
    result = MatchResult()
    rest = _apply_reviews(findings, truth, reviews or {}, result)
    all_paths = [split_path(p) for e in truth.entries for p in e.endpoints]
    reviewed = set(result.true_positives.values())

    links: dict[str, dict[str, list[str]]] = {}
    for finding in rest:
        links[finding.id] = {"strong": [], "weak": [], "patched": []}
        for entry in truth.entries:
            kind = classify(entry, finding, all_paths)
            if entry.state == "patched":
                if kind == "strong":
                    links[finding.id]["patched"].append(entry.id)
            elif kind != "none":
                links[finding.id][kind].append(entry.id)

    strong = {
        fid: [e for e in kinds["strong"] if e not in reviewed] for fid, kinds in links.items()
    }
    result.true_positives.update(maximum_matching(strong))
    credited = set(result.true_positives.values())
    orphans = sorted(f for f, e in result.duplicates.items() if e not in credited)
    if orphans:
        raise BenchError(
            f"reviews call {orphans} duplicates, but no finding is credited with that entry; "
            "use 'match' for one of them",
        )

    for finding in rest:
        fid = finding.id
        if fid in result.true_positives:
            continue
        kinds = links[fid]
        open_weak = [e for e in kinds["weak"] if e not in credited]
        if kinds["strong"]:
            result.duplicates[fid] = kinds["strong"][0]
        elif kinds["patched"]:
            result.false_positives[fid] = f"reports {kinds['patched'][0]}, fixed in this target"
        elif open_weak:
            result.ambiguous[fid] = open_weak
        else:
            result.unmatched.append(fid)

    result.missed = [e.id for e in truth.present if e.id not in credited]
    result.recall_upper_hits = len(credited) + len(maximum_matching(result.ambiguous))
    return result
