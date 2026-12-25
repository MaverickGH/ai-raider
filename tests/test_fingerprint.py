from __future__ import annotations

from typing import Any

import pytest

from airaider.report.dedupe import _dependency_identity
from airaider.report.fingerprint import (
    DIFFERENT,
    POSSIBLE,
    SAME,
    Identity,
    compare_identities,
    identify,
    identify_all,
    match_identities,
)
from tests.lifecycle_helpers import code, route


def _compare(a: dict[str, Any], b: dict[str, Any]) -> str:
    return compare_identities(identify(a), identify(b))


@pytest.mark.parametrize(
    "changes",
    [
        {"title": "Blind SQLi: the `q` parameter reaches the database", "severity": "critical"},
        {"cwe": "cwe: 89"},
        {"endpoint": "GET https://app.example.com/api/search/?q=1#top", "method": ""},
        {"target": "https://app.example.com:443/"},
    ],
)
def test_route_identity_survives_rewording(changes: dict[str, Any]) -> None:
    assert _compare(route(), route(**changes)) == SAME


def test_dynamic_path_segments_are_normalized() -> None:
    first = route(endpoint="/users/17/orders", cwe="CWE-639", title="IDOR")
    second = route(endpoint="/users/{id}/orders", cwe="CWE-639", title="Broken object access")
    assert _compare(first, second) == SAME


@pytest.mark.parametrize(
    "changes",
    [
        {"title": "SQL injection via the `sort` parameter"},
        {"title": "SQL injection in search"},
        {"method": "POST"},
        {"target": "https://staging.example.com"},
        {"cwe": "CWE-564"},
    ],
)
def test_near_matches_are_only_possible(changes: dict[str, Any]) -> None:
    assert _compare(route(), route(**changes)) == POSSIBLE


@pytest.mark.parametrize(
    "changes",
    [
        {"endpoint": "/api/login"},
        {"cwe": "CWE-352", "title": "Missing CSRF token"},
    ],
)
def test_other_findings_are_different(changes: dict[str, Any]) -> None:
    assert _compare(route(), route(**changes)) == DIFFERENT


def test_unknown_parameter_never_merges_two_injections() -> None:
    assert _compare(route(title="SQL injection A"), route(title="SQL injection B")) == POSSIBLE


def test_graphql_operations_are_kept_apart() -> None:
    first = route(endpoint="/graphql", cwe="CWE-639", title="IDOR in invoice query")
    second = route(endpoint="/graphql", cwe="CWE-639", title="IDOR in deleteUser mutation")
    assert _compare(first, second) == POSSIBLE


def test_code_identity_survives_moved_lines() -> None:
    for line in (1, 9, 11, 30):
        assert _compare(code(line=10), code(line=line, title="Unsafe query")) == SAME
    long = {"snippet": "a = args\nname = a['q']\nsql = 'SELECT ' + b\ncursor.execute(sql)"}
    assert _compare(code(location=long), code(line=900, location=long)) == SAME


@pytest.mark.parametrize("lines", [2, 3])
def test_a_short_snippet_far_away_is_only_possible(lines: int) -> None:
    text = "cur = db.cursor()\ncur.execute(query)\nreturn cur.fetchall()"
    short = {"snippet": "\n".join(text.splitlines()[:lines])}
    assert _compare(code(location=short), code(line=31, location=short)) == POSSIBLE


@pytest.mark.parametrize("cwe", ["CWE-639", "CWE-862", "CWE-863", "CWE-306"])
def test_access_control_on_a_route_needs_the_method(cwe: str) -> None:
    read = route(cwe=cwe, title="Order can be read by others", method="")
    delete = route(cwe=cwe, title="Order of any customer can be deleted", method="")
    assert _compare(read, delete) == POSSIBLE
    assert _compare(read, read) == POSSIBLE
    assert _compare({**read, "method": "GET"}, {**read, "endpoint": "GET /api/search"}) == SAME
    assert _compare({**read, "method": "GET"}, {**delete, "method": "DELETE"}) == POSSIBLE


def test_an_excerpt_is_only_possible() -> None:
    excerpt = code(location={"snippet": "    cursor.execute(sql)"})
    assert _compare(code(), excerpt) == POSSIBLE
    assert _compare(excerpt, code()) == POSSIBLE


def test_one_line_of_code_counts_only_at_its_own_line() -> None:
    line = {"snippet": "cursor.execute(sql)"}
    assert _compare(code(location=line), code(location=line, title="Unsafe query")) == SAME
    assert _compare(code(location=line), code(line=90, location=line)) == POSSIBLE


@pytest.mark.parametrize("changes", [{"location": {"snippet": None}}, {"cwe": "", "title": ""}])
def test_a_place_without_code_or_weakness_is_only_possible(changes: dict[str, Any]) -> None:
    assert _compare(code(**changes), code(**changes)) == POSSIBLE


def test_a_broad_cwe_on_a_route_needs_the_same_title() -> None:
    header = route(cwe="CWE-200", title="Version header disclosed")
    hashes = route(cwe="CWE-200", title="Password hashes of all accounts returned")
    assert _compare(header, header) == SAME
    assert _compare(header, hashes) == POSSIBLE


def test_changed_code_at_the_same_place_is_only_possible() -> None:
    changed = code(location={"snippet": "cursor.executescript(other)"})
    assert _compare(code(), changed) == POSSIBLE


def test_dependency_identity_agrees_with_dedupe() -> None:
    metadata = {"package_name": "Lodash", "package_ecosystem": "NPM"}
    report = {"cve": "cve-2021-23337", "dependency_metadata": metadata}
    identity = identify(report)
    assert _dependency_identity(report) == (identity.cve, identity.ecosystem, identity.package)
    other = {**report, "dependency_metadata": {**metadata, "manifest_path": "web/package.json"}}
    assert _compare(report, other) == POSSIBLE
    package = {**report, "dependency_metadata": {**metadata, "package_name": "lodash-es"}}
    assert _compare(report, package) == DIFFERENT


def test_indistinguishable_findings_of_one_run_are_not_merged() -> None:
    first = route(cwe="CWE-770", title="No rate limit on search")
    second = route("vuln-0002", cwe="CWE-770", title="Unbounded page size")
    one, two = identify_all([first, second])
    assert one.fingerprint != two.fingerprint
    # A later run that reports only one of them cannot tell which it was.
    same, possible = match_identities([one, two], identify_all([second]))
    assert same == {}
    assert possible == {0: [0, 1]}


def test_excerpt_with_two_candidates_names_both() -> None:
    old = identify_all(
        [
            code("a", location={"snippet": "first_call()\ncursor.execute(sql)"}),
            code("b", location={"snippet": "other_call()\ncursor.execute(sql)"}),
        ]
    )
    new = identify_all([code("c", location={"snippet": "cursor.execute(sql)"})])
    assert match_identities(old, new) == ({}, {0: [0, 1]})


def test_secret_values_do_not_reach_the_code_hashes() -> None:
    first = code(cwe="CWE-798", location={"snippet": 'API_KEY = "hunter2"'})
    second = code(cwe="CWE-798", location={"snippet": 'API_KEY = "changed"'})
    assert identify(first).code == identify(second).code


@pytest.mark.parametrize(
    "report",
    [
        {},
        {"cwe": 89, "endpoint": ["/x"], "title": None, "code_locations": "src/a.py"},
        {"endpoint": "http://[bad", "target": "http://h:99999999"},
        {"code_locations": [None, {"file": "../../etc/passwd", "start_line": 1}, {"file": 3}]},
        {"dependency_metadata": [], "cve": {"x": 1}, "title": "\x00\ud800"},
        {"title": "parameter " * 50_000, "description": " " * 100_000 + "x"},
    ],
)
def test_malformed_reports_never_raise(report: dict[str, Any]) -> None:
    identity = identify(report)
    assert identity.fingerprint.startswith("air1-")
    assert identity.file == ""


def test_identity_round_trip_and_validation() -> None:
    for report in (route(), code()):
        identity = identify(report)
        assert Identity.from_dict(identity.to_dict()) == identity
    for bad in ([], {"kind": "x"}, {"kind": "code", "line": -1}, {"kind": "code", "extra": 1}):
        with pytest.raises(ValueError, match=r"must|unknown"):
            Identity.from_dict(bad)
