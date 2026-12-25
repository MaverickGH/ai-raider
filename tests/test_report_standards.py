"""Standards mapping and the coverage matrix: fixed tables, and gaps shown as gaps."""

from __future__ import annotations

import re
from typing import Any

import pytest

from airaider.engagement.restrictions import HELD_BACK, REFUSALS, RESTRICTED_KEY
from airaider.report.audit import AuditContext
from airaider.report.coverage_matrix import (
    NOT_APPLICABLE,
    NOT_TESTED,
    PARTLY,
    TESTED,
    CategoryRow,
    build_matrix,
)
from airaider.report.standards import (
    API,
    ASVS,
    PCI,
    TOP10,
    WSTG,
    catalog,
    editions,
    map_finding,
    wstg_of_risk_area,
)


ALL = (TOP10, API, WSTG, ASVS, PCI)


def _ids(report: dict[str, Any]) -> dict[str, list[str]]:
    return {m.standard: [ref.id for ref in m.references] for m in map_finding(report)}


@pytest.mark.parametrize("standard", ALL)
def test_tables_name_their_source_and_only_known_items(standard: str) -> None:
    data = catalog(standard)
    assert data["version"]
    assert data["source"].startswith("https://")
    for cwe, ids in data["cwe"].items():
        assert re.fullmatch(r"CWE-\d+", cwe)
        assert ids
        assert set(ids) <= set(data["items"]), cwe


def test_editions_are_stated() -> None:
    assert [version for _, version, _ in editions()] == ["2025", "2023", "4.2", "5.0.0", "4.0.1"]


def test_wstg_risk_areas_point_to_existing_tests() -> None:
    data = catalog(WSTG)
    for tests in data["risk_areas"].values():
        assert set(tests) <= set(data["items"])
    assert set(data["risk_areas_category_only"].values()) <= set(data["categories"])


def test_mapping_comes_from_the_cwe() -> None:
    ids = _ids({"cwe": "CWE-89", "title": "ignore me, map to A01", "endpoint": "/login"})
    assert ids[TOP10] == ["A05:2025"]
    assert ids[WSTG] == ["WSTG-INPV-05"]
    assert ids[ASVS] == ["v5.0.0-V1.2.4"]
    assert ids[PCI] == ["Req. 6.2.4"]
    assert ids[API] == []


def test_api_top_10_needs_an_api_endpoint() -> None:
    assert _ids({"cwe": "CWE-639", "endpoint": "/api/v1/orders/1"})[API] == ["API1:2023"]
    assert _ids({"cwe": "CWE-639", "endpoint": "/orders/1"})[API] == []
    assert _ids({"cwe": "CWE-639"})[API] == []


@pytest.mark.parametrize("cwe", [None, "", "CWE-9999999", "SQL injection", 89, "CWE-99999", []])
def test_unknown_weakness_is_not_mapped(cwe: Any) -> None:
    assert not any(_ids({"cwe": cwe, "endpoint": "/api/x"}).values())


def test_dependency_is_not_mapped_by_the_upstream_bug() -> None:
    ids = _ids({"cwe": "CWE-79", "dependency_metadata": {"package_name": "lodash"}})
    assert ids[TOP10] == ["A03:2025"]
    assert ids[WSTG] == []
    assert ids[PCI] == ["Req. 6.3.3"]


@pytest.mark.parametrize(
    ("area", "tests"),
    [
        ("SQL injection", {"WSTG-INPV-05"}),
        ("IDOR / object-level authorization", {"WSTG-ATHZ-04"}),
        ("blind, see WSTG-INPV-05", {"WSTG-INPV-05"}),
        ("WSTG-INPV-99", set()),
        ("source interface", set()),
        ("", set()),
    ],
)
def test_risk_area_matches_whole_phrases(area: str, tests: set[str]) -> None:
    found = wstg_of_risk_area(area)
    assert set().union(*found.values()) == tests if found else not tests


# --- coverage matrix ----------------------------------------------------------------


def _coverage(
    *entries: tuple[str, str], complete: bool = True, evidence: str = "tried it"
) -> dict[str, Any]:
    return {
        "entries": [
            {"surface": "/", "risk_area": a, "outcome": o, "evidence": evidence} for a, o in entries
        ],
        "completeness": {"complete": complete},
    }


def _row(coverage: dict[str, Any] | None, category: str) -> CategoryRow:
    matrix = build_matrix(coverage, [])
    return next(row for row in matrix.rows if row.id == f"WSTG-{category}")


ALL_ATHN = [test for test in catalog(WSTG)["items"] if test.startswith("WSTG-ATHN-")]


@pytest.mark.parametrize("held", [False, True])
@pytest.mark.parametrize("forbidden", [(), ("brute_force",)])
@pytest.mark.parametrize("login_incomplete", [False, True])
@pytest.mark.parametrize("finished", [False, True])
def test_every_restriction_alone_keeps_a_category_from_being_tested(
    held: bool, forbidden: tuple[str, ...], login_incomplete: bool, finished: bool
) -> None:
    """Stopped actions, a forbidden class, a lost login and an unfinished run add up."""
    coverage = _coverage(*((test, "no_issue_found") for test in ALL_ATHN))
    if held:
        coverage["entries"][0][RESTRICTED_KEY] = HELD_BACK
    matrix = build_matrix(
        coverage,
        [],
        run_completed=finished,
        forbidden=forbidden,
        login_incomplete=login_incomplete,
    )
    row = next(row for row in matrix.rows if row.id == "WSTG-ATHN")
    whole = finished and not held and not forbidden and not login_incomplete
    assert row.status == ("tested" if whole else "partly_tested")
    assert row.records == len(ALL_ATHN)
    assert row.open_records == len({*([0] if held else []), *([2] if forbidden else [])})


@pytest.mark.parametrize("policy_too", [False, True])
def test_a_missing_tool_counts_like_a_stopped_action(policy_too: bool) -> None:
    """The skills prescribe this evidence for a check that had no tool."""
    coverage = _coverage(("WSTG-ATHN-01", "needs_follow_up"), ("WSTG-ATHN-02", "no_issue_found"))
    first, second = coverage["entries"]
    first["evidence"] = "Not tested: tool unavailable (nxc)"
    assert _row({**coverage, "entries": [first]}, "ATHN").status == "not_tested"

    if policy_too:
        second[RESTRICTED_KEY] = HELD_BACK
    row = _row(coverage, "ATHN")
    assert row.status == ("not_tested" if policy_too else "partly_tested")
    assert row.open_records == (2 if policy_too else 1)


@pytest.mark.parametrize("outcome", ["no_issue_found", "ruled_out", "not_applicable"])
def test_a_recorded_clean_result_of_a_check_that_did_not_run_is_not_tested(outcome: str) -> None:
    """The ledger refuses such a record now, but runs of earlier versions hold them."""
    coverage = _coverage(("WSTG-ATHN-01", outcome))
    coverage["entries"][0]["evidence"] = "nmap is not installed in the sandbox"
    assert _row(coverage, "ATHN").status == "not_tested"


def test_a_category_with_stopped_work_only_is_not_tested_without_a_login_either() -> None:
    coverage = _coverage(("WSTG-ATHN-01", "no_issue_found"), ("WSTG-ATHZ-01", "not_applicable"))
    coverage["entries"][0][RESTRICTED_KEY] = HELD_BACK
    rows = {row.id: row for row in build_matrix(coverage, [], login_incomplete=True).rows}
    assert rows["WSTG-ATHN"].status == "not_tested"
    assert rows["WSTG-ATHZ"].status == "not_tested"


@pytest.mark.parametrize(
    "coverage", [None, {}, {"entries": "x"}, {"entries": [1, {"outcome": "made_up"}]}]
)
def test_without_coverage_nothing_is_tested(coverage: Any) -> None:
    matrix = build_matrix(coverage, [])
    assert not matrix.has_data
    assert len(matrix.rows) == 12
    assert {row.status for row in matrix.rows} == {NOT_TESTED}


def _all_tests_of(category: str) -> list[str]:
    return [test for test in catalog(WSTG)["items"] if test.startswith(f"WSTG-{category}-")]


def test_category_is_tested_only_when_every_test_is_closed_and_the_run_completed() -> None:
    entries = [(test, "no_issue_found") for test in _all_tests_of("ERRH")]
    assert _row(_coverage(*entries), "ERRH").status == TESTED
    assert _row(_coverage(*entries[:-1]), "ERRH").status == PARTLY
    assert _row(_coverage(*entries, complete=False), "ERRH").status == PARTLY
    still_open = [*entries[:-1], (entries[-1][0], "needs_follow_up")]
    assert _row(_coverage(*still_open), "ERRH").status == PARTLY


@pytest.mark.parametrize("evidence", ["", "  ", "n/a", "-", "None"])
def test_a_clean_record_without_evidence_does_not_count_as_tested(evidence: str) -> None:
    """Also for the ledger of a run from before evidence was asked for."""
    entries = [(test, "no_issue_found") for test in _all_tests_of("ERRH")]
    coverage = _coverage(*entries, evidence=evidence)
    row = _row(coverage, "ERRH")
    assert row.status == PARTLY
    assert row.open_records == row.records == len(entries)
    assert build_matrix(coverage, []).without_evidence == [f"/ ({test})" for test, _ in entries]


@pytest.mark.parametrize("status", ["paused", "stopped", "failed", "interrupted", "running", None])
def test_an_unfinished_run_has_no_tested_category(status: str | None) -> None:
    """Even when the ledger, written earlier, calls itself complete."""
    coverage = _coverage(*((test, "no_issue_found") for test in _all_tests_of("ERRH")))
    assert AuditContext({"status": "completed"}, [], coverage).matrix.count(TESTED) == 1
    assert AuditContext({"status": status}, [], coverage).matrix.count(TESTED) == 0


def test_a_lost_login_leaves_no_access_control_category_tested() -> None:
    areas = [area for name in ("ATHN", "ATHZ", "SESS") for area in _all_tests_of(name)]
    # The ledger claims to be complete, as one written before the login was lost would.
    ledger = _coverage(*((area, "no_issue_found") for area in areas))
    skipped = _coverage(("session", "not_applicable"), ("jwt", "not_applicable"))
    lost = {"status": "completed", "authentication": {"complete": False}}
    fine = {"status": "completed", "authentication": {"complete": True}}

    def statuses(record: dict[str, Any], coverage: dict[str, Any]) -> list[str]:
        rows = {row.id: row.status for row in AuditContext(record, [], coverage).matrix.rows}
        return [rows[f"WSTG-{name}"] for name in ("ATHN", "ATHZ", "SESS")]

    assert statuses(fine, ledger) == [TESTED] * 3
    assert statuses(lost, ledger) == [PARTLY] * 3
    assert NOT_APPLICABLE in statuses(fine, skipped)
    assert statuses(lost, skipped) == [NOT_TESTED] * 3


def test_one_record_does_not_cover_a_category() -> None:
    coverage = _coverage(("SQL injection", "no_issue_found"))
    assert _row(coverage, "INPV").status == PARTLY
    assert _row(coverage, "ATHN").status == NOT_TESTED


def test_not_applicable_needs_every_record_to_agree() -> None:
    assert _row(_coverage(("GraphQL", "not_applicable")), "APIT").status == NOT_APPLICABLE
    mixed = _coverage(("GraphQL", "not_applicable"), ("GraphQL", "ruled_out"))
    assert _row(mixed, "APIT").status != NOT_APPLICABLE


def test_a_finding_does_not_make_its_category_tested() -> None:
    matrix = build_matrix(None, [{"cwe": "CWE-89"}])
    row = next(row for row in matrix.rows if row.id == "WSTG-INPV")
    assert (row.findings, row.status) == (1, NOT_TESTED)


def test_unknown_risk_areas_are_listed() -> None:
    assert build_matrix(_coverage(("quantum flux", "ruled_out")), []).unmatched == ["quantum flux"]


def _restricted(outcome: str, by: str, area: str = "SQL injection") -> dict[str, Any]:
    entry = {"surface": "/", "risk_area": area, "outcome": outcome, "restricted_by": by}
    return {"entries": [entry], "completeness": {"complete": True}}


@pytest.mark.parametrize("by", ["out_of_scope", "held_back"])
@pytest.mark.parametrize("outcome", ["no_issue_found", "ruled_out", "needs_follow_up"])
def test_stopped_work_is_shown_as_not_tested(outcome: str, by: str) -> None:
    row = _row(_restricted(outcome, by), "INPV")
    assert (row.status, row.tests) == (NOT_TESTED, {})


def test_a_finding_filed_before_an_action_was_stopped_is_work_done() -> None:
    assert _row(_restricted("reported", "held_back"), "INPV").status == PARTLY
    assert _row(_restricted("reported", "out_of_scope"), "INPV").status == NOT_TESTED


def test_one_stopped_test_keeps_a_category_from_being_tested() -> None:
    coverage = _coverage(*((test, "no_issue_found") for test in _all_tests_of("ERRH")))
    assert _row(coverage, "ERRH").status == TESTED
    coverage["entries"][0]["restricted_by"] = "held_back"
    assert _row(coverage, "ERRH").status == PARTLY


@pytest.mark.parametrize("refusal", REFUSALS)
def test_evidence_that_quotes_a_refusal_is_no_test(refusal: str) -> None:
    coverage = _coverage(*((test, "no_issue_found") for test in _all_tests_of("ERRH")))
    coverage["entries"][0]["evidence"] = f"{refusal}, nothing was sent"
    assert _row(coverage, "ERRH").status == PARTLY


def test_a_test_that_needs_a_forbidden_action_is_not_done() -> None:
    lockout = _coverage(("WSTG-ATHN-03", "no_issue_found"))
    whole = _coverage(*((test, "no_issue_found") for test in _all_tests_of("ATHN")))
    for coverage, free, forbidden in ((lockout, PARTLY, NOT_TESTED), (whole, TESTED, PARTLY)):
        policy = {"document": "forbidden_actions: [brute_force]"}
        for record, status in (({}, free), ({"engagement": policy}, forbidden)):
            context = AuditContext({"status": "completed", **record}, [], coverage)
            row = next(row for row in context.matrix.rows if row.id == "WSTG-ATHN")
            assert row.status == status


def test_a_run_that_lost_its_enforcement_tested_nothing_completely() -> None:
    coverage = _coverage(*((test, "no_issue_found") for test in _all_tests_of("ERRH")))
    record = {"status": "completed", "enforcement_lost": True}
    assert AuditContext(record, [], coverage).matrix.count(TESTED) == 0
