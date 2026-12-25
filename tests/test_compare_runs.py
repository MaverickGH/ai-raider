from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from airaider.interface.findings_cli import run_compare
from airaider.report.fingerprint import identify
from airaider.report.i18n import set_report_lang
from airaider.report.lifecycle import PARTLY, TESTED, compare_runs, load_run, retest_status
from tests.lifecycle_helpers import code, make_run, route


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


@pytest.fixture(autouse=True)
def _workdir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("AIRAIDER_TRIAGE_FILE", raising=False)
    set_report_lang("en")
    yield
    set_report_lang("en")


def _coverage(*entries: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"entries": list(entries), "completeness": {"complete": True, "caveats": []}, **extra}


def _row(surface: str, risk: str, outcome: str = "no_issue_found") -> dict[str, Any]:
    return {"surface": surface, "risk_area": risk, "outcome": outcome, "evidence": "tried it"}


def test_a_clean_record_without_evidence_is_no_full_retest() -> None:
    row = _row("GET /orders/{id}", "SQL injection")
    identity = identify({"cwe": "CWE-89", "endpoint": "/orders/{id}", "method": "GET"})
    assert retest_status(identity, _coverage(row))[0] == TESTED
    assert retest_status(identity, _coverage({**row, "evidence": ""}))[0] == PARTLY


def _compare(capsys: pytest.CaptureFixture[str], *options: str) -> dict[str, Any]:
    capsys.readouterr()
    assert run_compare(["old", "new", "--format", "json", *options]) == 0
    result: dict[str, Any] = json.loads(capsys.readouterr().out)
    return result


def test_sections(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    csrf = {"cwe": "CWE-352", "title": "Missing CSRF token"}
    make_run(tmp_path, "old", [route("a"), code("b"), route("c", endpoint="/pay", **csrf)])
    new = [
        route("vuln-0001", title="Reworded: the `q` parameter is injectable"),
        code("vuln-0002", location={"snippet": "completely.different(call)"}),
        route("vuln-0003", endpoint="/login", cwe="CWE-307", title="No lockout"),
    ]
    make_run(tmp_path, "new", new, coverage=_coverage())
    result = _compare(capsys)
    assert [pair["old"]["id"] for pair in result["still_present"]] == ["a"]
    assert [pair["old"][0]["id"] for pair in result["possible_match"]] == ["b"]
    assert [finding["id"] for finding in result["new"]] == ["vuln-0003"]
    assert [finding["id"] for finding in result["not_observed"]] == ["c"]


@pytest.mark.parametrize(
    ("coverage", "area"),
    [
        (_coverage(_row("GET /api/search", "SQL injection")), "tested_again"),
        (_coverage(_row("GET /api/search", "SQL injection", "needs_follow_up")), "partly_tested"),
        (_coverage(_row("GET /api/search", "XSS")), "partly_tested"),
        (_coverage(_row("POST /login", "SQL injection")), "partly_tested"),
        (_coverage(_row("GET /api/searches", "XSS")), "not_tested"),
        (_coverage(_row("/api/search", "SQL injection", "not_applicable")), "not_tested"),
        (_coverage(), "not_tested"),
        (None, "no_coverage_data"),
        ({"entries": "broken"}, "no_coverage_data"),
    ],
)
def test_not_observed_uses_coverage(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], coverage: Any, area: str
) -> None:
    make_run(tmp_path, "old", [route()])
    make_run(tmp_path, "new", None, coverage=coverage)
    assert _compare(capsys)["not_observed"][0]["area"] == area
    assert run_compare(["old", "new"]) == 0
    text = capsys.readouterr().out
    assert "Not observed does not mean fixed" in text


def test_caveats_name_an_incomplete_or_narrower_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    make_run(tmp_path, "old", [route()])
    record = {"status": "stopped", "targets_info": [], "diff_scope": {"active": True}}
    make_run(tmp_path, "new", None, coverage=_coverage(), record=record)
    caveats = " ".join(_compare(capsys)["caveats"])
    assert "https://app.example.com" in caveats
    assert "stopped" in caveats
    assert "changed files" in caveats


def test_markdown_escapes_untrusted_text_and_supports_russian(tmp_path: Path) -> None:
    make_run(tmp_path, "old", None)
    make_run(tmp_path, "new", [route(title="<script>x</script> [a](javascript:b)\n# Fake")])
    output = tmp_path / "out.md"
    options = ["--format", "markdown", "--report-lang", "ru", "--output", str(output)]
    assert run_compare(["old", "new", *options]) == 0
    text = output.read_text(encoding="utf-8")
    assert "## Новые (1)" in text
    assert "<script>" not in text
    assert "[a](" not in text
    assert "\n# Fake" not in text


@pytest.mark.parametrize("name", ["missing", "..", ""])
def test_unknown_run_is_an_error(tmp_path: Path, name: str) -> None:
    make_run(tmp_path, "new", None)
    assert run_compare([name, "new"]) == 1


def test_missing_findings_file_is_not_a_clean_run(tmp_path: Path) -> None:
    make_run(tmp_path, "old", None, coverage=_coverage(summary={"findings_filed": 2}))
    make_run(tmp_path, "new", None)
    assert run_compare(["old", "new"]) == 1


@pytest.mark.parametrize("lost", ["old", "new"])
def test_a_run_without_enforcement_never_counts_as_tested_again(tmp_path: Path, lost: str) -> None:
    checked = {
        "surface": "/api/search",
        "risk_area": "SQL injection",
        "outcome": "no_issue_found",
        "evidence": "Ten payloads, no change in the answer.",
    }
    coverage = {"entries": [checked]}
    marker = {"enforcement_lost": True}
    old = make_run(tmp_path, "old", [route()], record=marker if lost == "old" else None)
    new = make_run(tmp_path, "new", [], coverage=coverage, record=marker if lost == "new" else None)

    result = compare_runs(load_run(old), load_run(new))

    [gone] = result["not_observed"]
    assert gone["area"] == ("not_tested" if lost == "new" else "tested_again")
    assert any(f"The {lost} run lost its network" in caveat for caveat in result["caveats"])
