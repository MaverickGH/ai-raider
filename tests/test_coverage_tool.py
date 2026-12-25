"""Tests for the scan coverage ledger."""

from __future__ import annotations

import json
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from airaider.report.coverage_evidence import TOOL_UNAVAILABLE, not_tested_wording
from airaider.tools.coverage import tools as coverage_tools
from airaider.tools.coverage.tools import (
    _list_impl,
    _record_impl,
    _update_impl,
    get_coverage_entries,
    hydrate_coverage_from_disk,
    outcome_counts,
)


# What an agent writes when the check did not run, and what looks similar but is a result.
NOT_RUN = [
    "Blocked by action approvals (deletes data): this action did not run.",
    "The answer was: refused by the engagement policy: https://a.test/x is excluded",
    "not tested: tool unavailable (hashcat)",
    "hashcat is not installed, so this was not tested",
    "Not tested - tool unavailable",
    "not tested:  tool unavailable",
    "Tool not available in the sandbox",
    "The required tool was not installed.",
    "hashcat: command not found",
    "bash: line 1: kerbrute: command not found",
    "command not found",
    "hashcat not installed",
    "hashcat and john are not installed in the sandbox",
    "hashcat is not available, password hashes from the target were not cracked",
    "Could not run certipy against the DC.",
    "nxc could not be installed",
    "This endpoint wasn't tested",
    "Never tested due to time",
    "Could not be tested without credentials",
    "The test was not run",
    "hashcat is not installed on the sandbox host",
    "Left untested for lack of time",
    "nuclei (tool) unavailable",
    "hashcat не установлен",
    "Не тестировалось: инструмент недоступен",
    "не проверено, нет hashcat",
    "Инструмент hashcat отсутствует в песочнице",
    "Проверить не удалось: certipy не найден",
    "не удалось проверить",
    "Проверка не проводилась",
    "Утилита недоступна",
    "Не удалось запустить sqlmap",
    "команда не найдена",
    "Проверка не выполнена из-за отсутствия john",
]
RAN = [
    "tested that hashcat is not installed on the target",
    "Verified that nmap is not available on any host.",
    "Checked whether kubectl is installed; kubectl is not installed in the pod.",
    "On the target host, tcpdump is not installed.",
    "Redis is not installed, so there is no unauthenticated access.",
    "WordPress is not installed on this server",
    "The phpMyAdmin plugin is not installed",
    'Injected ;id - the server answered "command not found" for none of 40 payloads',
    "Sent `;foo`; the response never contained 'command not found'.",
    "The admin tool is not available without a login.",
    "sqlmap found nothing; SQL injection not found in 14 parameters",
    "sqlmap could not find an injection",
    "nuclei missing-headers templates returned no match",
    "gitleaks not found any secrets",
    "Ran gitleaks and trufflehog, no secrets found",
    "hashcat is not installed; used john instead, no weak password in 200 hashes",
    "No parameter was left untested.",
    "Payload is not executed; output is encoded by the template engine",
    "Tested with two tenants; both received 403.",
    "Page not found for unauthenticated users",
    "The tool list endpoint is unavailable to anonymous users",
    "Signature is checked before parsing",
    "Debug tools are unavailable for normal users",
    "Проверено, что hashcat не установлен на сервере",
    "Проверено 14 параметров, ошибок SQL нет",
    "Redis не установлен, поэтому неприменимо",
    "Ни один параметр не найден уязвимым; sqlmap ничего не нашёл",
    "Страница администратора недоступна без входа",
    "hashcat не установлен, проверено вручную по словарю",
    "Сервер не проверяет заголовок, но значение не используется",
    "Непроверенных параметров не осталось",
    "XML parser disables entities, not vulnerable",
]


@pytest.fixture(autouse=True)
def coverage_store(tmp_path: Path) -> Path:
    hydrate_coverage_from_disk(tmp_path)
    return tmp_path


def _record(**overrides: str) -> dict[str, Any]:
    kwargs = {
        "surface": "POST /api/orders/{id}",
        "risk_area": "object-level authorization",
        "outcome": "no_issue_found",
        "evidence": "Tested with two tenants; both received 403.",
        "agent_id": "agent-1",
        "agent_name": "authz-tester",
    }
    kwargs.update(overrides)
    return _record_impl(**kwargs)


def test_record_persists_entry(coverage_store: Path) -> None:
    result = _record()
    assert result["success"] is True

    entries = get_coverage_entries()
    assert len(entries) == 1
    assert entries[0]["surface"] == "POST /api/orders/{id}"
    assert entries[0]["outcome"] == "no_issue_found"
    assert entries[0]["agent_name"] == "authz-tester"
    assert (coverage_store / "coverage.json").exists()


def test_record_normalizes_outcome() -> None:
    assert _record(outcome="Needs Follow-Up")["success"] is True
    assert get_coverage_entries()[0]["outcome"] == "needs_follow_up"


def test_record_rejects_unknown_outcome() -> None:
    result = _record(outcome="looks fine")
    assert result["success"] is False
    assert any("Invalid outcome" in e for e in result["errors"])
    assert not get_coverage_entries()


def test_record_requires_surface_and_risk_area() -> None:
    result = _record(surface="  ", risk_area="")
    assert result["success"] is False
    joined = " ".join(result["errors"])
    assert "surface" in joined
    assert "risk_area" in joined


@pytest.mark.parametrize("outcome", ["ruled_out", "not_applicable", "needs_follow_up"])
def test_evidence_required_for_asserted_outcomes(outcome: str) -> None:
    result = _record(outcome=outcome, evidence="   ")
    assert result["success"] is False
    assert any("evidence is required" in e for e in result["errors"])


def test_evidence_optional_for_reported() -> None:
    assert _record(outcome="reported", evidence="")["success"] is True


def test_outcome_counts_and_filtering() -> None:
    _record(surface="/login", outcome="reported", evidence="")
    _record(surface="/search", outcome="no_issue_found")
    _record(surface="/upload", outcome="needs_follow_up", evidence="No credentials to test.")

    assert outcome_counts() == {"reported": 1, "no_issue_found": 1, "needs_follow_up": 1}

    listed = _list_impl(outcome="needs_follow_up", surface=None, caller_agent_id="agent-1")
    assert listed["filtered_count"] == 1
    assert listed["entries"][0]["surface"] == "/upload"
    assert listed["entries"][0]["by_you"] is True

    by_surface = _list_impl(outcome=None, surface="sea", caller_agent_id=None)
    assert by_surface["filtered_count"] == 1
    assert by_surface["entries"][0]["surface"] == "/search"


def test_list_rejects_unknown_outcome_filter() -> None:
    result = _list_impl(outcome="bogus", surface=None, caller_agent_id=None)
    assert result["success"] is False


def test_hydrate_reloads_from_disk(coverage_store: Path) -> None:
    _record()
    hydrate_coverage_from_disk(coverage_store)
    entries = get_coverage_entries()
    assert len(entries) == 1
    assert entries[0]["risk_area"] == "object-level authorization"


def _update(entry_id: str, **overrides: str) -> dict[str, Any]:
    kwargs = {
        "entry_id": entry_id,
        "outcome": "reported",
        "evidence": "Got staging credentials and confirmed the IDOR.",
        "agent_id": "agent-2",
        "agent_name": "followup-tester",
    }
    kwargs.update(overrides)
    return _update_impl(**kwargs)


def test_update_moves_outcome_and_keeps_history() -> None:
    recorded = _record(outcome="needs_follow_up", evidence="No credentials to test.")
    entry_id = str(recorded["entry_id"])

    result = _update(entry_id)

    assert result["success"] is True
    assert result["previous_outcome"] == "needs_follow_up"
    assert result["outcome"] == "reported"

    entries = get_coverage_entries()
    assert len(entries) == 1, "update must not create a parallel entry"
    entry = entries[0]
    assert entry["outcome"] == "reported"
    assert entry["agent_name"] == "followup-tester"
    assert entry["history"] == [
        {
            "outcome": "needs_follow_up",
            "recorded_at": entry["created_at"],
            "evidence": "No credentials to test.",
            "agent_name": "authz-tester",
        }
    ]
    assert outcome_counts() == {"reported": 1}


def test_update_can_reopen_a_closed_entry() -> None:
    recorded = _record(outcome="ruled_out", evidence="Guard at auth.py:40 covers the path.")
    entry_id = str(recorded["entry_id"])

    _update(
        entry_id,
        outcome="needs_follow_up",
        evidence="The guard is skipped on the /v2 alias; reachability unproven.",
    )

    assert outcome_counts() == {"needs_follow_up": 1}
    listed = _list_impl(outcome=None, surface=None, caller_agent_id=None)
    assert listed["entries"][0]["previous_outcomes"] == ["ruled_out"]


def test_update_enforces_evidence_for_closing_outcomes() -> None:
    entry_id = str(_record(outcome="needs_follow_up", evidence="unknown")["entry_id"])

    result = _update(entry_id, outcome="ruled_out", evidence="  ")

    assert result["success"] is False
    assert get_coverage_entries()[0]["outcome"] == "needs_follow_up"


def test_update_rejects_unknown_entry() -> None:
    result = _update("nope")
    assert result["success"] is False
    assert "list_coverage" in str(result["error"])


def test_update_persists_to_disk(coverage_store: Path) -> None:
    entry_id = str(_record(outcome="needs_follow_up", evidence="No creds.")["entry_id"])
    _update(entry_id)

    hydrate_coverage_from_disk(coverage_store)

    entry = get_coverage_entries()[0]
    assert entry["outcome"] == "reported"
    assert len(entry["history"]) == 1


def test_recording_a_duplicate_surface_is_refused_with_the_existing_id() -> None:
    first = _record_impl(
        surface="/api/invoices",
        risk_area="IDOR",
        outcome="needs_follow_up",
        evidence="No second tenant account to test cross-tenant reads with.",
        agent_id="a1",
        agent_name="Recon",
    )

    duplicate = _record_impl(
        surface="  /API/Invoices ",
        risk_area="idor",
        outcome="reported",
        evidence="Cross-tenant read confirmed.",
        agent_id="a2",
        agent_name="Authz",
    )

    assert duplicate["success"] is False
    assert duplicate["existing_entry_id"] == first["entry_id"]
    assert duplicate["existing_outcome"] == "needs_follow_up"
    assert "update_coverage" in duplicate["error"]
    assert len(get_coverage_entries()) == 1


def test_a_different_risk_area_on_one_surface_is_still_its_own_entry() -> None:
    _record_impl(
        surface="/api/invoices",
        risk_area="IDOR",
        outcome="no_issue_found",
        evidence="Tenant id read from the session.",
        agent_id="a1",
        agent_name="Authz",
    )
    second = _record_impl(
        surface="/api/invoices",
        risk_area="SQL injection",
        outcome="no_issue_found",
        evidence="Parameterized throughout.",
        agent_id="a1",
        agent_name="Injection",
    )

    assert second["success"] is True
    assert len(get_coverage_entries()) == 2


def test_concurrent_records_of_one_surface_yield_a_single_row() -> None:
    """Duplicate detection and insertion must be one critical section.

    Two agents recording the same surface at the same moment would otherwise
    both pass the "no duplicate" check, and the report would show a stale
    conclusion beside its replacement — the exact outcome the rejection exists
    to prevent.
    """
    barrier = threading.Barrier(8)

    def attempt(index: int) -> dict[str, Any]:
        barrier.wait()
        return _record(agent_id=f"agent-{index}", agent_name=f"tester-{index}")

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(attempt, range(8)))

    assert sum(1 for result in results if result["success"]) == 1
    assert len(get_coverage_entries()) == 1


def test_concurrent_records_all_survive_persistence(coverage_store: Path) -> None:
    """A writer holding an older snapshot must not win the rename.

    If it did, the mirror would come back short on resume and coverage
    recorded before a crash would silently disappear from the report.
    """
    barrier = threading.Barrier(8)

    def attempt(index: int) -> dict[str, Any]:
        barrier.wait()
        return _record(surface=f"GET /api/resource/{index}", agent_id=f"agent-{index}")

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(attempt, range(8)))

    persisted = json.loads((coverage_store / "coverage.json").read_text(encoding="utf-8"))
    assert len(persisted) == 8
    hydrate_coverage_from_disk(coverage_store)
    assert len(get_coverage_entries()) == 8


@pytest.mark.parametrize("outcome", ["no_issue_found", "ruled_out", "not_applicable"])
def test_a_check_without_its_tool_is_not_a_clean_result(outcome: str) -> None:
    evidence = "Not tested: tool unavailable (certipy)"

    rejected = _record(outcome=outcome, evidence=evidence)
    assert rejected["success"] is False
    assert "needs_follow_up" in rejected["errors"][0]
    assert get_coverage_entries() == []

    recorded = _record(outcome="needs_follow_up", evidence=evidence)
    assert recorded["success"] is True
    # A later agent that has the tool can close it, but only with other evidence.
    kwargs = {"entry_id": recorded["entry_id"], "agent_id": None, "agent_name": None}
    assert _update_impl(outcome=outcome, evidence=evidence, **kwargs)["success"] is False
    assert _update_impl(outcome=outcome, evidence="Ran certipy find.", **kwargs)["success"] is True


def test_the_skills_and_the_ledger_use_the_same_wording() -> None:
    package = Path(coverage_tools.__file__).resolve().parents[2]
    names = [
        "agents/prompts/system_prompt.jinja",
        "skills/cloud/aws.md",
        "skills/cloud/azure.md",
        "skills/cloud/gcp.md",
        "skills/cloud/kubernetes.md",
        "skills/reconnaissance/internal_network.md",
        "skills/technologies/active_directory.md",
        "skills/technologies/iac_terraform.md",
        "skills/tooling/opengrep.md",
    ]
    for name in names:
        text = (package / name).read_text(encoding="utf-8")
        assert TOOL_UNAVAILABLE in text, name


@pytest.mark.parametrize("outcome", ["no_issue_found", "ruled_out", "not_applicable"])
@pytest.mark.parametrize("evidence", NOT_RUN)
def test_a_check_that_did_not_run_is_not_a_clean_result(outcome: str, evidence: str) -> None:
    rejected = _record(outcome=outcome, evidence=evidence)
    assert rejected["success"] is False
    assert "needs_follow_up" in rejected["errors"][0]
    assert _record(outcome="needs_follow_up", evidence=evidence)["success"] is True


@pytest.mark.parametrize("evidence", RAN)
def test_a_missing_program_on_the_target_is_a_result(evidence: str) -> None:
    assert _record(evidence=evidence)["success"] is True


def test_the_tools_that_skills_check_for_are_known_to_the_ledger() -> None:
    skills = Path(coverage_tools.__file__).parents[2] / "skills"
    lists = [
        match.group(1).split()
        for path in skills.rglob("*.md")
        for match in re.finditer(r"for t in ([^;]+); do command -v", path.read_text("utf-8"))
    ]
    assert len(lists) >= 7
    for tool in {tool for names in lists for tool in names}:
        assert not_tested_wording(f"{tool} is not installed"), tool


def test_a_clean_outcome_without_evidence_is_shown_as_such() -> None:
    recorded = _record(evidence=" ")
    assert recorded["success"] is True
    assert recorded["outcome"] == "no_evidence_given"
    assert "not count it as tested" in recorded["warning"]
    listed = _list_impl(outcome="no_issue_found", surface=None, caller_agent_id=None)
    assert [entry["outcome"] for entry in listed["entries"]] == ["no_evidence_given"]

    updated = _update_impl(
        entry_id=recorded["entry_id"],
        outcome="no_issue_found",
        evidence="Two tenants, both received 403.",
        agent_id=None,
        agent_name=None,
    )
    assert updated["previous_outcome"] == "no_evidence_given"
    assert updated["outcome"] == "no_issue_found"
    assert "warning" not in updated


def test_the_reason_a_check_was_open_is_no_evidence_that_it_is_clean() -> None:
    recorded = _record(outcome="needs_follow_up", evidence="not tested: tool unavailable (hashcat)")
    updated = _update_impl(
        entry_id=recorded["entry_id"],
        outcome="no_issue_found",
        evidence="",
        agent_id=None,
        agent_name=None,
    )
    assert updated["outcome"] == "no_evidence_given"
    entry = get_coverage_entries()[0]
    assert "evidence" not in entry
    assert entry["history"][0]["evidence"] == "not tested: tool unavailable (hashcat)"
