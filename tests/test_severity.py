"""A severity off the scale and a withdrawn serious report are never hidden."""

from __future__ import annotations

import csv
import json
from typing import TYPE_CHECKING, Any

import pytest

from airaider.interface.main import findings_fail_build
from airaider.interface.utils import build_final_stats_text
from airaider.interface.viewer.report_pdf import generate_report_pdf
from airaider.report.audit import AuditContext, management_blocks
from airaider.report.i18n import LABELS, set_report_lang
from airaider.report.severity import peak_severity, severity_of
from airaider.report.state import ReportState
from tests.test_report_audit import _pdf_text


if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("High ", "high"),
        ("informational", "info"),
        ("none", "info"),
        ("severe", "unknown"),
        ("", "unknown"),
        (None, "unknown"),
        ("<b><i></b></i>", "unknown"),
        ({"severity": "critical"}, "unknown"),
        (9, "unknown"),
    ],
)
def test_severity(raw: Any, expected: str) -> None:
    finding = {"severity": raw}
    assert severity_of(finding) == expected
    assert findings_fail_build([finding], "critical") == (expected == "unknown")


def test_unknown_severity_looks_the_same_everywhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = ReportState("run")
    for severity in ("low", "medium", "severe"):
        state.add_vulnerability_report(title=f"is {severity}", severity=severity)
    state.update_scan_final_fields("a", "b", "c", "d")
    run_dir = tmp_path / "ai-raider_runs" / "run"

    html = (run_dir / "report.html").read_text("utf-8")
    assert "Unknown: 1</span>" in html
    assert ">UNKNOWN</span> is severe" in html
    assert html.index("is severe") < html.index("is medium")
    assert "Unknown: 1" in (run_dir / "penetration_test_report.md").read_text("utf-8")
    pdf = _pdf_text(run_dir)
    assert "UNKNOWN" in pdf
    card = (run_dir / "vulnerabilities" / "vuln-0003.md").read_text("utf-8")
    assert "UNKNOWN (severe)" in card
    with (run_dir / "vulnerabilities.csv").open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert [row["severity"] for row in rows] == ["UNKNOWN (severe)", "MEDIUM", "LOW"]
    sarif = json.loads((run_dir / "findings.sarif").read_text("utf-8"))
    results = {r["message"]["text"]: r["level"] for r in sarif["runs"][0]["results"]}
    assert [level for text, level in results.items() if "severe" in text] == ["warning"]
    assert "UNKNOWN: 1" in build_final_stats_text(state).plain


def test_lowering_a_report_first_does_not_hide_its_peak() -> None:
    history = [{"previous_severity": "critical"}, {"fields": ["title"]}, None]
    assert peak_severity({"severity": "low", "update_history": history}) == "critical"
    assert peak_severity({"severity": "low", "update_history": "x"}) == "low"


@pytest.mark.parametrize("lang", ["en", "ru"])
def test_serious_withdrawals_are_listed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lang: str
) -> None:
    monkeypatch.chdir(tmp_path)
    set_report_lang(lang)
    try:
        state = ReportState("run")
        state.set_scan_config({"targets": [], "report_lang": lang})
        for title, severity in (("Alpha", "critical"), ("Bravo", "low"), ("Gamma", "medium")):
            state.add_vulnerability_report(title=title, severity=severity)
        state.update_vulnerability_report("vuln-0001", {"severity": "low"}, update_reason="lower")
        for number in (1, 2):
            state.delete_vulnerability_report(
                f"vuln-000{number}",
                delete_reason=f"because{number}\x1b[2J",
                deleted_by_agent_name="Scout",
            )
        state.update_scan_final_fields("a", "b", "c", "d")
        console = build_final_stats_text(state).plain
        run_dir = tmp_path / "ai-raider_runs" / "run"
        files = [
            (run_dir / name).read_text("utf-8")
            for name in ("penetration_test_report.md", "report.html")
        ]
        if lang == "en":
            assert generate_report_pdf(run_dir)
            files.append(_pdf_text(run_dir))
    finally:
        set_report_lang("en")
    assert "\x1b" not in console
    for text in (console, *files):
        assert LABELS["withdrawn_serious"][lang] in text
        for shown in ("Alpha", "Scout", "because1", LABELS["sev_critical"][lang]):
            assert shown in text
        assert "Bravo" not in text


@pytest.mark.parametrize("withdrawn", [0, 1])
def test_the_summary_says_how_many_findings_its_table_leaves_out(withdrawn: int) -> None:
    findings = [{"id": f"vuln-{n:04}", "severity": "high"} for n in range(14)]
    gone = [{"id": "vuln-0099", "severity": "high", "title": "Gone"}] * withdrawn
    record = {"status": "completed", "deleted_vulnerability_reports": gone}
    blocks = management_blocks(AuditContext(record=record, findings=findings, coverage={}))
    kinds = [block.kind for block in blocks]
    assert blocks[kinds.index("table") + 1].text == LABELS["mgmt_more_fmt"]["en"].format(n=4)
    assert kinds.count("note") == 1
