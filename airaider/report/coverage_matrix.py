"""The coverage matrix: what was tested, by OWASP WSTG category.

It is built from the coverage ledger alone and leans towards "not tested". A category is
"tested" only when every one of its WSTG tests has a closed record, the run completed and
the agents saw the whole target; otherwise records make it "partly tested". Work that the
rules of the engagement stopped, or that had no tool, is never counted as done, and a record
of "no issue found" without evidence does not close anything. Nothing here says that a
category passed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from airaider.engagement.restrictions import HELD_BACK, OUT_OF_SCOPE, RESTRICTED_KEY
from airaider.report.coverage_evidence import lacks_evidence, not_run_wording
from airaider.report.standards import WSTG, catalog, map_finding, wstg_of_risk_area


if TYPE_CHECKING:
    from collections.abc import Iterable


TESTED = "tested"
PARTLY = "partly_tested"
NOT_TESTED = "not_tested"
NOT_APPLICABLE = "not_applicable"
STATUSES = (TESTED, PARTLY, NOT_TESTED, NOT_APPLICABLE)

_CLOSED = frozenset({"reported", "no_issue_found", "ruled_out"})
# WSTG tests that cannot be done without an action class a policy can forbid.
_NEEDS_ACTION = {"WSTG-ATHN-03": "brute_force"}
# Identity management, authentication, authorization and session management: without a
# working login these were not tested, whatever the ledger says.
_NEEDS_LOGIN = frozenset({"IDNT", "ATHN", "ATHZ", "SESS"})
_KNOWN = _CLOSED | {"not_applicable", "needs_follow_up"}


# In place of the outcome, when the work did not happen.
_STOPPED = "stopped"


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
    out_of_scope: int = 0
    missing_part: bool = False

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
    if not outcomes or all(outcome == _STOPPED for outcome in outcomes):
        return NOT_TESTED
    if all(outcome == "not_applicable" for outcome in outcomes):
        return NOT_APPLICABLE
    done = complete and row.open_records == 0 and len(closed) == row.total
    return TESTED if done else PARTLY


def build_matrix(
    coverage: dict[str, Any] | None,
    findings: list[dict[str, Any]],
    *,
    run_completed: bool = True,
    forbidden: Iterable[str] = (),
    login_incomplete: bool = False,
    missing_part: bool = False,
) -> CoverageMatrix:
    """The keyword arguments come from the run record, which may be newer than the ledger.

    ``forbidden`` are the action classes that the engagement policy rules out. With
    ``missing_part`` the agents did not see all of the target, so nothing is fully tested.
    """
    data = catalog(WSTG)
    titles: dict[str, str] = data["items"]
    completeness = (coverage or {}).get("completeness")
    complete = (
        run_completed
        and not login_incomplete
        and isinstance(completeness, dict)
        and completeness.get("complete") is True
    )

    outcomes: dict[str, list[str]] = {category: [] for category in data["categories"]}
    recorded: dict[str, set[str]] = {category: set() for category in data["categories"]}
    closed: dict[str, set[str]] = {category: set() for category in data["categories"]}
    unproven = dict.fromkeys(data["categories"], 0)
    unmatched: list[str] = []
    recorded_entries = _entries(coverage)
    entries = [e for e in recorded_entries if e.get(RESTRICTED_KEY) != OUT_OF_SCOPE]
    impossible = {test for test, action in _NEEDS_ACTION.items() if action in set(forbidden)}
    for entry in entries:
        area = str(entry.get("risk_area") or "")
        matches = wstg_of_risk_area(area)
        if not matches and area and area not in unmatched:
            unmatched.append(area)
        for category, tests in matches.items():
            outcome = str(entry["outcome"])
            # A filed finding proves that something was tested, stopped actions or not.
            stopped = (
                entry.get(RESTRICTED_KEY) == HELD_BACK
                or bool(tests and tests <= impossible)
                or not_run_wording(outcome, str(entry.get("evidence") or "")) is not None
            )
            if stopped and outcome != "reported":
                outcomes[category].append(_STOPPED)
                continue
            outcomes[category].append("needs_follow_up" if stopped else outcome)
            recorded[category] |= tests
            if lacks_evidence(entry):
                unproven[category] += 1
            elif outcome != "needs_follow_up" and not stopped:
                closed[category] |= tests - impossible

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
            open_records=sum(o in ("needs_follow_up", _STOPPED) for o in outcomes[category])
            + unproven[category],
            findings=filed[category],
            tests={test: titles[test] for test in sorted(recorded[category])},
        )
        whole = complete and not missing_part
        row.status = _status(row, outcomes[category], closed[category], complete=whole)
        if login_incomplete and category in _NEEDS_LOGIN and row.status == NOT_APPLICABLE:
            # "Not applicable" may only mean that the agent never got past the login.
            row.status = NOT_TESTED
        rows.append(row)
    without_evidence = [
        f"{entry.get('surface') or '?'} ({entry.get('risk_area') or '?'})"
        for entry in entries
        if lacks_evidence(entry)
    ]
    return CoverageMatrix(
        rows,
        bool(entries),
        complete,
        unmatched,
        without_evidence,
        out_of_scope=len(recorded_entries) - len(entries),
        missing_part=missing_part,
    )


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
