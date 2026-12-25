"""What the rules of an engagement stopped must not reach the report as tested."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from airaider.audit import AuditLog, set_active_audit_log
from airaider.audit.calls import audited
from airaider.engagement import parse_policy, set_active_policy
from airaider.engagement.restrictions import HELD_BACK, OUT_OF_SCOPE, HeldBack, restriction
from airaider.engagement.run import refuse_url
from airaider.report.coverage import build_coverage_document
from airaider.report.state import ReportState
from airaider.tools.coverage import tools as ledger
from tests.test_audit_log import call, tool


if TYPE_CHECKING:
    from collections.abc import Iterator


POLICY = parse_policy(
    """
version: 1
engagement: {name: Spring test, client: Example Ltd}
authorization: Signed
scope: {hosts: ["*.example.com"]}
exclusions: {hosts: [pay.example.com], paths: [/admin/purge]}
"""
)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    yield
    set_active_audit_log(None)
    with ledger._coverage_lock:
        ledger._coverage_storage.clear()


@pytest.mark.parametrize(
    ("surface", "expected"),
    [
        ("https://app.example.com/login", None),
        ("GET /login (login.py)", None),
        ("src/auth.py", None),
        ("https://other.org/login", OUT_OF_SCOPE),
        ("https://pay.example.com/", OUT_OF_SCOPE),
        ("host pay.example.com, all ports", OUT_OF_SCOPE),
        ("https://app.example.com/admin/purge/all", OUT_OF_SCOPE),
        ("https://app.example.com/ redirects to https://idp.other.org/", None),
        ("https://app.example.com/ and https://pay.example.com/", HELD_BACK),
    ],
)
def test_the_policy_decides_which_addresses_count(surface: str, expected: str | None) -> None:
    assert restriction(surface, POLICY, []) == expected
    assert restriction(surface, None, []) is None


@pytest.mark.parametrize(
    ("surface", "held"),
    [
        ("https://app.example.com/users/5/", True),
        ("DELETE https://APP.example.com/users/5?x=1", True),
        ("DELETE /users/5", True),
        ("https://app.example.com/users/6", False),
        ("https://app.example.com/users/5/orders", False),
        ("app.example.com", False),
        ("10.0.0.7:22 SSH", True),
        ("/", False),
    ],
)
def test_a_stopped_action_marks_the_address_it_was_aimed_at(surface: str, held: bool) -> None:
    targets = ["https://app.example.com/users/5", "10.0.0.7:22"]
    assert (restriction(surface, None, targets) == HELD_BACK) is held


def test_held_back_actions_survive_a_resume_and_damaged_records() -> None:
    first = HeldBack()
    first.add(["https://a.example.com/x"])
    second = HeldBack(json.loads(json.dumps(first.record())))
    second.add(["https://a.example.com/y"])
    assert second.record() == {
        "count": 2,
        "targets": ["https://a.example.com/x", "https://a.example.com/y"],
    }
    for damaged in (None, 3, {"count": "x", "targets": 4}):
        assert HeldBack(damaged).record() == {"count": 0, "targets": []}


async def test_a_refused_request_reaches_run_json_and_the_coverage_record(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = ReportState("demo")
    set_active_policy(POLICY)
    log = AuditLog(state.get_run_dir(), policy_sha256=POLICY.sha256, required=True)
    state.get_run_dir().mkdir(parents=True, exist_ok=True)
    log.open()
    set_active_audit_log(log)

    async def request(args: dict[str, Any]) -> Any:
        return refuse_url(args["url"]) or "sent"

    fetch = audited(tool("fetch", request))
    for path in ("admin/purge?token=s3cret", "shop"):
        url = f"https://app.example.com/{path}"
        await call(fetch, {"url": url})
    for surface in ("/admin/purge", "https://app.example.com/shop"):
        ledger._record_impl(
            surface=surface,
            risk_area="SQL injection",
            outcome="no_issue_found",
            evidence="Ten payloads, no change in the answer.",
            agent_id="a",
            agent_name="a",
        )
    state.save_run_data()

    text = (state.get_run_dir() / "run.json").read_text()
    assert json.loads(text)["held_back_actions"]["count"] == 1
    assert "s3cret" not in text
    coverage = json.loads((state.get_run_dir() / "coverage.json").read_text())
    marks = {row["surface"]: row.get("restricted_by") for row in coverage["entries"]}
    assert marks == {"/admin/purge": HELD_BACK, "https://app.example.com/shop": None}
    assert [gap["kind"] for gap in coverage["gaps"]] == [HELD_BACK]


def test_a_run_without_a_policy_has_the_same_coverage_record_as_before() -> None:
    entry = {"surface": "https://x.org/a", "risk_area": "XSS", "outcome": "ruled_out"}
    document = build_coverage_document(
        run_record={"status": "completed"},
        entries=[entry],
        agent_graph={},
        vulnerability_reports=[],
    )
    assert "restricted_by" not in document["entries"][0]
    assert document["gaps"] == []


FINDING = ("https://app.example.com", "/api/users/7")


@pytest.mark.parametrize(
    ("held", "doubt"),
    [
        (["https://app.example.com/api/users/7"], True),
        (["https://app.example.com/api/users/8?x=1"], True),
        (["https://app.example.com/api/users"], True),
        (["https://app.example.com/api/users/7/sessions"], True),
        (["https://app.example.com/"], True),
        (["app.example.com"], True),
        (["http://host.docker.internal:3000/api/users/7"], True),
        (["10.0.0.7"], True),
        ([], True),
        (["mcp:github"], True),
        (["https://app.example.com/search?q=1"], False),
        (["https://app.example.com/api/orders/7"], False),
        (["https://other.example.com/"], False),
        (["http://host.docker.internal:3000/search"], False),
    ],
)
def test_a_stopped_action_puts_a_fix_in_doubt_unless_it_clearly_went_elsewhere(
    held: list[str], doubt: bool
) -> None:
    stopped = HeldBack()
    assert not stopped.may_concern(*FINDING)
    stopped.add(held)
    assert stopped.may_concern(*FINDING) is doubt
    assert HeldBack(json.loads(json.dumps(stopped.record()))).may_concern(*FINDING) is doubt


@pytest.mark.parametrize(
    ("target", "endpoint", "doubt"),
    [
        ("./shop", "GET /api/users/{id}", True),
        ("./shop", "GET /search", False),
        ("https://github.com/acme/shop", "/api/users/:id", True),
        ("https://github.com/acme/shop", "/search", False),
        ("https://app.example.com/shop", "/api/users/7", True),
        ("./shop", "", True),
        ("./shop", "src/auth.py line 7", True),
    ],
)
def test_findings_without_a_clear_address(target: str, endpoint: str, doubt: bool) -> None:
    stopped = HeldBack()
    stopped.add(["http://localhost:3000/api/users/7"])
    if target.endswith("example.com/shop"):
        stopped = HeldBack({"count": 1, "targets": ["https://app.example.com/shop/api/users/7"]})
    assert stopped.may_concern(target, endpoint) is doubt


@pytest.mark.parametrize("base", ["", "https://app.example.com"])
@pytest.mark.parametrize(
    ("endpoint", "held", "doubt"),
    [
        ("/api/users/{id}", "/api/users/7", True),
        ("/api/users/{id}", "/api/users/alice", True),
        ("/api/users/{id}/orders", "/api/users/alice/orders", True),
        ("/api/orders/:id", "/api/orders/ORD-1042", True),
        ("/api/orders/<id>", "/api/orders/65f1c2ab9d", True),
        ("/api/orders/*", "/api/orders/ORD-1042", True),
        ("/api/reports/{name}.pdf", "/api/reports/march.pdf", True),
        ("/api/users/alice", "/api/users/$ID", True),
        ("/files/*", "/files/a/b/c", True),
        ("/files/{path:path}", "/files/a/b/c", True),
        ("/files/{path:path}/download", "/files/a/b/download", True),
        ("/files/**/download", "/files/a/b/download", True),
        ("/files/{path:path}", "/api/orders/a", False),
        ("/api/users/{id}", "/api/orders/ORD-1", False),
        ("/api/users/:id", "/api/orders/ORD-1", False),
        ("/api/users/*", "/api/orders/ORD-1", False),
    ],
)
def test_a_placeholder_stands_for_any_value(
    base: str, endpoint: str, held: str, doubt: bool
) -> None:
    stopped = HeldBack()
    stopped.add([f"https://app.example.com{held}"])
    assert stopped.may_concern("https://app.example.com", f"DELETE {base}{endpoint}") is doubt


def test_what_follows_a_placeholder_still_counts() -> None:
    stopped = HeldBack()
    stopped.add(["https://app.example.com/api/users/alice/profile"])
    assert not stopped.may_concern("https://app.example.com", "GET /api/users/{id}/orders")


def test_an_action_there_was_no_room_to_note_stays_in_doubt() -> None:
    stopped = HeldBack()
    for number in range(501):
        stopped.add([f"https://other.example.com/{number}"])
    assert stopped.may_concern(*FINDING)
