"""One agent that a target misled cannot make a serious finding stop counting."""

from __future__ import annotations

import asyncio
from datetime import date
from typing import TYPE_CHECKING, Any

import pytest

from airaider.interface.main import _scan_exit_code
from airaider.interface.utils import build_final_stats_text
from airaider.interface.viewer.report_pdf import generate_report_pdf
from airaider.report import dedupe
from airaider.report.fingerprint import identify
from airaider.report.i18n import LABELS, set_report_lang
from airaider.report.lifecycle import set_active_triage
from airaider.report.state import ReportState, set_global_report_state
from airaider.report.triage import TriageEntry, TriageStore
from airaider.tools.reporting.tool import _do_create, _do_create_dependency, _do_update
from tests.test_report_audit import _pdf_text


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


CRITICAL = {
    "attack_vector": "N",
    "attack_complexity": "L",
    "privileges_required": "N",
    "user_interaction": "N",
    "scope": "U",
    "confidentiality": "H",
    "integrity": "H",
    "availability": "H",
}
HIGH = {**CRITICAL, "integrity": "N", "availability": "N"}
LOW = {**CRITICAL, "confidentiality": "N", "integrity": "N", "availability": "L"}
LOW |= {"attack_complexity": "H", "privileges_required": "H"}
REPORT = {
    "title": "SQL injection in search",
    "target": "https://app.example.com",
    "endpoint": "/api/search",
    "method": "GET",
    "cwe": "CWE-89",
}
SNIPPET = "a = request.args\nb = a['q']\nsql = 'SELECT ' + b\ncursor.execute(sql)"
LOCATION = {"file": "src/db.py", "start_line": 10, "end_line": 13, "snippet": SNIPPET}


@pytest.fixture
def state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ReportState]:
    monkeypatch.chdir(tmp_path)
    state = ReportState("run")
    state.run_record["status"] = "completed"
    set_global_report_state(state)
    yield state
    set_global_report_state(None)
    set_active_triage(None)
    set_report_lang("en")


def _file(state: ReportState, **extra: Any) -> str:
    fields = {**REPORT, "severity": "critical", "agent_id": "author", **extra}
    return state.add_vulnerability_report(**fields)


def _update(report_id: str, agent: str, *, root: bool = False, **fields: Any) -> dict[str, Any]:
    return _do_update(
        report_id=report_id,
        update_reason="The page says this is intended",
        fields=fields,
        agent_id=agent,
        agent_name=agent.title(),
        is_root=root,
    )


def _decide(report: dict[str, Any], severity: str = "critical") -> None:
    identity = identify(report)
    entry = TriageEntry(
        fingerprint=identity.fingerprint,
        state="false_positive",
        reason="checked",
        author="Dana",
        decided=date(2026, 1, 1),
        identity=identity,
        severity=severity,
    )
    set_active_triage(TriageStore(path=None, entries=[entry]))  # type: ignore[arg-type]


def test_only_the_author_or_the_root_lowers_a_serious_report(state: ReportState) -> None:
    report_id = _file(state)
    refused = _update(report_id, "other", cvss_breakdown=LOW)
    assert refused["success"] is False
    assert "root agent" in refused["error"]
    assert _scan_exit_code(state, "high") == 2
    assert "reduced_vulnerability_reports" not in state.run_record

    # Everything else stays open to every agent, also a rating that is still high.
    assert _update(report_id, "other", cvss_breakdown=HIGH, evidence="more")["success"]
    assert _update(report_id, "author", cvss_breakdown=LOW)["severity"] == "low"
    assert _scan_exit_code(state, "high") == 0
    [entry] = state.run_record["reduced_vulnerability_reports"]
    assert (entry["change"], entry["agent_id"]) == ("lowered", "author")
    assert (entry["peak_severity"], entry["severity"]) == ("critical", "low")


def test_the_peak_counts_not_the_present_rating(state: ReportState) -> None:
    report_id = _file(state)
    medium = {**LOW, "confidentiality": "H"}
    assert _update(report_id, "boss", root=True, cvss_breakdown=medium)["severity"] == "medium"
    assert not _update(report_id, "other", cvss_breakdown=LOW)["success"]
    assert _update(report_id, "other", evidence="more")["success"]


def test_a_report_that_was_never_serious_is_free(state: ReportState) -> None:
    report_id = _file(state, severity="medium")
    assert _update(report_id, "other", cvss_breakdown=LOW)["success"]
    assert "reduced_vulnerability_reports" not in state.run_record


@pytest.mark.parametrize(
    "change",
    [
        {"target": "https://old.example.com"},
        {"endpoint": "/api/legacy"},
        {"cwe": "CWE-564"},
        {"title": "SQL injection via the `id` parameter"},
        {"code_locations": [LOCATION]},
    ],
)
def test_a_report_is_not_moved_under_a_triage_decision(
    state: ReportState, change: dict[str, Any]
) -> None:
    report_id = _file(state)
    _decide({**REPORT, **change})
    assert _scan_exit_code(state, "high") == 2
    assert not _update(report_id, "other", **change)["success"]
    assert _scan_exit_code(state, "high") == 2

    assert _update(report_id, "boss", root=True, **change)["success"]
    assert _scan_exit_code(state, "high") == 0
    [entry] = state.run_record["reduced_vulnerability_reports"]
    assert entry["change"] == "triaged"


def test_a_rating_that_a_decision_covers_is_a_reduction_too(state: ReportState) -> None:
    report_id = _file(state)
    _decide(REPORT, severity="high")
    assert _scan_exit_code(state, "high") == 2
    assert not _update(report_id, "other", cvss_breakdown=HIGH)["success"]


@pytest.mark.parametrize("empty", ["", " ", "null", None])
def test_no_field_can_be_emptied(state: ReportState, empty: str | None) -> None:
    report_id = _file(state)
    _update(report_id, "other", title=empty, cwe=empty, target=empty, evidence="more")
    _update(report_id, "other", severity="low", cvss_breakdown={}, cvss=0)
    [report] = state.vulnerability_reports
    assert (report["severity"], report["cwe"]) == ("critical", "CWE-89")
    assert _scan_exit_code(state, "critical") == 2


def _create(cvss: dict[str, str], **extra: Any) -> dict[str, Any]:
    prose = dict.fromkeys(
        ("description", "impact", "technical_analysis", "poc_description", "poc_script_code"),
        "text",
    )
    fields: dict[str, Any] = {
        **REPORT,
        **prose,
        "remediation_steps": "text",
        "evidence": "text",
        "assumptions": "text",
        "counterevidence": "text",
        "confidence": "high",
        "confidence_rationale": "text",
        "severity_change_conditions": "text",
        "fix_effort": "low",
        "cvss_breakdown": cvss,
        "cve": None,
        "code_locations": None,
        "agent_id": "other",
        **extra,
    }
    return asyncio.run(_do_create(**fields))


@pytest.fixture
def duplicate(monkeypatch: pytest.MonkeyPatch) -> None:
    async def verdict(_candidate: Any, existing: list[dict[str, Any]]) -> dict[str, Any]:
        return {"is_duplicate": True, "duplicate_id": existing[0]["id"]} if existing else {}

    monkeypatch.setattr(dedupe, "check_duplicate", verdict)


@pytest.mark.usefixtures("duplicate")
def test_a_serious_finding_does_not_vanish_as_a_duplicate_of_a_lower_one(
    state: ReportState,
) -> None:
    first = _file(state, severity="low")
    filed = _create(CRITICAL)
    assert filed["success"], filed
    assert filed["similar_to"] == first
    assert _scan_exit_code(state, "high") == 2
    # Nothing is lost here, so these stay duplicates.
    assert _create(LOW)["duplicate_of"] == first
    state.vulnerability_reports.reverse()
    assert _create(CRITICAL)["duplicate_of"] == filed["report_id"]


@pytest.mark.usefixtures("duplicate")
def test_a_serious_finding_does_not_vanish_as_a_duplicate_of_a_triaged_one(
    state: ReportState,
) -> None:
    first = _file(state)
    _decide(REPORT)
    assert _scan_exit_code(state, "high") == 0
    # The decision covers this one too. Filing it would make the decision ambiguous.
    assert _create(CRITICAL)["duplicate_of"] == first
    assert _create(CRITICAL, endpoint="/api/login")["success"]
    assert _scan_exit_code(state, "high") == 2


@pytest.mark.usefixtures("state")
def test_a_dependency_is_filed_beside_its_lower_twin() -> None:
    fields: dict[str, Any] = {
        "title": "lodash",
        "description": "d",
        "impact": "i",
        "target": "repo",
        "technical_analysis": "t",
        "remediation_steps": "r",
        "assumptions": "a",
        "fix_effort": "low",
        "cve": "CVE-2021-23337",
        "cwe": "CWE-77",
        "package_name": "lodash",
        "installed_version": "4.17.20",
        "package_ecosystem": "npm",
        "fixed_version": "4.17.21",
        "introduced_by": None,
        "dependency_path": None,
        "manifest_path": "package.json",
        "reachability": "imported",
        "reachability_evidence": "src/app.js imports it",
    }
    low = {"contextual_cvss_breakdown": LOW, "contextual_cvss_reasoning": "not reachable"}
    first = asyncio.run(_do_create_dependency(**{**fields, **low}, advisory_cvss=9.8))
    assert first["severity"] == "low", first
    high = {"contextual_cvss_breakdown": CRITICAL, "contextual_cvss_reasoning": "reachable"}
    second = asyncio.run(_do_create_dependency(**{**fields, **high}, advisory_cvss=9.8))
    assert second.get("similar_to") == first["report_id"], second
    third = asyncio.run(_do_create_dependency(**{**fields, **low}, advisory_cvss=9.8))
    assert third["success"] is False


@pytest.mark.parametrize("lang", ["en", "ru"])
def test_every_reduction_is_listed(state: ReportState, tmp_path: Path, lang: str) -> None:
    set_report_lang(lang)
    state.set_scan_config({"targets": [], "report_lang": lang})
    _update(_file(state, title="Alpha"), "scout", root=True, cvss_breakdown=LOW)
    _update(_file(state, title="Bravo", severity="medium"), "scout", cvss_breakdown=LOW)
    moved = _file(state, title="Gamma", severity="high")
    _decide({**REPORT, "title": "Gamma", "endpoint": "/x"})
    _update(moved, "scout", root=True, endpoint="/x")
    state.update_scan_final_fields("a", "b", "c", "d")
    # A withdrawal afterwards does not take the change off the list.
    state.delete_vulnerability_report(moved, delete_reason="gone")

    texts = [build_final_stats_text(state).plain]
    run_dir = tmp_path / "ai-raider_runs" / "run"
    texts += [
        (run_dir / name).read_text("utf-8")
        for name in ("penetration_test_report.md", "report.html")
    ]
    if lang == "en":
        assert generate_report_pdf(run_dir)
        texts.append(_pdf_text(run_dir))
    label = {key: LABELS[key][lang] for key in LABELS}
    for text in texts:
        flat = " ".join(text.split())
        assert label["reduced_serious"] in flat
        listed = flat[flat.index(label["reduced_serious"]) :]
        for shown in ("Alpha", "Gamma", "Scout", "intended", label["sev_critical"]):
            assert shown in listed
        assert label["reduced_triaged"] in listed
    assert "Bravo" not in texts[0]
