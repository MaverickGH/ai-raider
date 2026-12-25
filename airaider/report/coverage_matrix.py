"""The coverage matrix: what was tested, by OWASP WSTG category.

It is built from the coverage ledger alone and leans towards "not tested". A category is
"tested" only when every one of its WSTG tests has a closed record and the run completed;
otherwise records make it "partly tested". A record of "no issue found" without evidence does
not close anything. Nothing here says that a category passed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from airaider.report.coverage_evidence import lacks_evidence
from airaider.report.standards import WSTG, catalog, map_finding, wstg_of_risk_area


TESTED = "tested"
PARTLY = "partly_tested"
NOT_TESTED = "not_tested"
NOT_APPLICABLE = "not_applicable"
STATUSES = (TESTED, PARTLY, NOT_TESTED, NOT_APPLICABLE)

_CLOSED = frozenset({"reported", "no_issue_found", "ruled_out"})
_KNOWN = _CLOSED | {"not_applicable", "needs_follow_up"}


@dataclass
class CategoryRow:
    id: str
    name: str
    total: int
    status: str = NOT_TESTED
    records: int = 0
    open_records: int = 0
    findings: int = 0
    tests: dict[str, str] = field(default_factory=dict)  # test id -> title, with a record


@dataclass
class CoverageMatrix:
    rows: list[CategoryRow]
    has_data: bool
    complete: bool
    unmatched: list[str]
    without_evidence: list[str]  # "surface (risk area)" of clean records that prove nothing

    def count(self, status: str) -> int:
        return sum(row.status == status for row in self.rows)


def _entries(coverage: dict[str, Any] | None) -> list[dict[str, Any]]:
    raw = (coverage or {}).get("entries")
    return [
        entry
        for entry in (raw if isinstance(raw, list) else [])
        if isinstance(entry, dict) and entry.get("outcome") in _KNOWN
    ]


def _status(row: CategoryRow, outcomes: list[str], closed: set[str], *, complete: bool) -> str:
    if not outcomes:
        return NOT_TESTED
    if all(outcome == "not_applicable" for outcome in outcomes):
        return NOT_APPLICABLE
    done = complete and row.open_records == 0 and len(closed) == row.total
    return TESTED if done else PARTLY


def build_matrix(
    coverage: dict[str, Any] | None, findings: list[dict[str, Any]], *, run_completed: bool = True
) -> CoverageMatrix:
    """``run_completed`` comes from the run record, which may be newer than the ledger."""
    data = catalog(WSTG)
    titles: dict[str, str] = data["items"]
    completeness = (coverage or {}).get("completeness")
    complete = (
        run_completed and isinstance(completeness, dict) and completeness.get("complete") is True
    )

    outcomes: dict[str, list[str]] = {category: [] for category in data["categories"]}
    recorded: dict[str, set[str]] = {category: set() for category in data["categories"]}
    closed: dict[str, set[str]] = {category: set() for category in data["categories"]}
    unproven = dict.fromkeys(data["categories"], 0)
    unmatched: list[str] = []
    entries = _entries(coverage)
    for entry in entries:
        area = str(entry.get("risk_area") or "")
        matches = wstg_of_risk_area(area)
        if not matches and area and area not in unmatched:
            unmatched.append(area)
        for category, tests in matches.items():
            outcome = str(entry["outcome"])
            outcomes[category].append(outcome)
            recorded[category] |= tests
            if lacks_evidence(entry):
                unproven[category] += 1
            elif outcome != "needs_follow_up":
                closed[category] |= tests

    filed = dict.fromkeys(data["categories"], 0)
    for finding in findings:
        mapped = next(m for m in map_finding(finding) if m.standard == WSTG)
        for category in {reference.id[5:9] for reference in mapped.references}:
            filed[category] += 1

    rows: list[CategoryRow] = []
    for category, name in data["categories"].items():
        prefix = f"WSTG-{category}-"
        row = CategoryRow(
            id=f"WSTG-{category}",
            name=name,
            total=sum(test.startswith(prefix) for test in titles),
            records=len(outcomes[category]),
            open_records=outcomes[category].count("needs_follow_up") + unproven[category],
            findings=filed[category],
            tests={test: titles[test] for test in sorted(recorded[category])},
        )
        row.status = _status(row, outcomes[category], closed[category], complete=complete)
        rows.append(row)
    without_evidence = [
        f"{entry.get('surface') or '?'} ({entry.get('risk_area') or '?'})"
        for entry in entries
        if lacks_evidence(entry)
    ]
    return CoverageMatrix(rows, bool(entries), complete, unmatched, without_evidence)


__all__ = [
    "NOT_APPLICABLE",
    "NOT_TESTED",
    "PARTLY",
    "STATUSES",
    "TESTED",
    "CategoryRow",
    "CoverageMatrix",
    "build_matrix",
]
