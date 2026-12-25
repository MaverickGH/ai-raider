"""Audit sections, branding and the tester sign-off, from run files to finished reports."""

from __future__ import annotations

import hashlib
import html
import io
import json
import re
import string
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from PIL import Image
from pypdf import PdfReader

from airaider.audit import AuditLog
from airaider.config import apply_config_override
from airaider.core import run_files
from airaider.interface import report_cli
from airaider.interface.completions import completion_candidates
from airaider.interface.findings_cli import run_findings
from airaider.interface.report_cli import run_report
from airaider.interface.viewer import report_pdf
from airaider.report import signoff
from airaider.report.audit import AuditContext, engagement_blocks, review_notice, target_names
from airaider.report.branding import BrandingError, inspect_logo, load_branding
from airaider.report.engagement import read_engagement
from airaider.report.html import write_html_report_from_dir
from airaider.report.i18n import LABELS, set_report_lang
from airaider.report.markdown import write_markdown_report_from_dir
from airaider.report.retest import RetestSession, write_retest
from airaider.report.signoff import SIGNOFF_FILENAME, load_signoff
from airaider.report.state import ReportState
from tests.lifecycle_helpers import code, make_run, route


if TYPE_CHECKING:
    from collections.abc import Iterator


UNREVIEWED = {"en": "Not reviewed by a human tester", "ru": "Не проверено тестировщиком-человеком"}
POLICY = """
engagement: {name: Shop test, client: Example Retail, reference: SOW-7}
authorization: Contract 7
scope: {hosts: [a.example.test, {host: b.example.test, path: /v1, ports: [443]}]}
exclusions: {hosts: [pay.example.test]}
testing_window: {start: 2026-12-01, end: 2026-12-10, timezone: UTC}
limits: {max_requests_per_second: 5}
forbidden_actions: [denial_of_service]
"""


@pytest.fixture(autouse=True)
def _workdir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("AIRAIDER_TRIAGE_FILE", raising=False)
    set_report_lang("en")
    yield
    set_report_lang("en")


def _run(tmp_path: Path, **record: Any) -> Path:
    return make_run(tmp_path, "app", [route(), code()], record=record)


def _sign(*extra: str) -> int:
    return run_report(["sign", "app", "--tester", "Dana Lee", *extra])


def _read(run_dir: Path) -> dict[str, str]:
    names = ("penetration_test_report.md", "report.html")
    return {name: (run_dir / name).read_text(encoding="utf-8") for name in names}


def _pdf_text(run_dir: Path) -> str:
    pages = PdfReader(io.BytesIO(report_pdf.generate_report_pdf(run_dir))).pages
    return " ".join(" ".join((page.extract_text() or "").split()) for page in pages)


def _png(path: Path, size: tuple[int, int] = (40, 20), kind: str = "PNG") -> Path:
    Image.new("RGB", size, "red").save(path, kind)
    return path


# --- texts --------------------------------------------------------------------------


def test_labels_have_both_languages_with_the_same_placeholders() -> None:
    for key, texts in LABELS.items():
        assert texts["en"], key
        assert texts["ru"], key
        fields = [
            {name for _, name, _, _ in string.Formatter().parse(texts[lang]) if name}
            for lang in ("en", "ru")
        ]
        assert fields[0] == fields[1], key


@pytest.mark.parametrize("lang", ["en", "ru"])
def test_every_format_has_the_audit_sections_and_the_notice(tmp_path: Path, lang: str) -> None:
    run_dir = _run(tmp_path, report_lang=lang)
    assert run_report(["render", "app"]) == 0
    texts = [*_read(run_dir).values(), _pdf_text(run_dir)]
    if report_pdf._register_cyrillic_fonts() is None and lang == "ru":
        texts.pop()  # without a Cyrillic font the PDF falls back to English
    for text in texts:
        assert UNREVIEWED[lang] in text
        for part in ("management", "technical", "engagement", "coverage", "standards", "signoff"):
            assert LABELS[f"part_{part}"][lang] in text
        assert LABELS["cov_no_data"][lang] in text
        assert "WSTG-INPV-05" in text
        assert "NIST SP 800-115" in text


USAGE = {"cost": 1.4, "total_tokens": 98765, "agents": [{"model": "acme/secret-model"}]}


def _all_formats(run_dir: Path, lang: str) -> list[str]:
    texts = [*_read(run_dir).values()]
    if lang == "en" or report_pdf._register_cyrillic_fonts() is not None:
        texts.append(_pdf_text(run_dir))
    return texts


@pytest.mark.parametrize("lang", ["en", "ru"])
def test_no_format_tells_the_cost_by_default(tmp_path: Path, lang: str) -> None:
    run_dir = _run(tmp_path, report_lang=lang, llm_usage=USAGE)
    assert run_report(["render", "app"]) == 0
    for text in _all_formats(run_dir, lang):
        for hidden in ("1.40", LABELS["llm_cost"][lang], "secret-model", "98765", "98,765"):
            assert hidden not in text
        assert LABELS["models"][lang] not in text
        # That AI did the work is never hidden.
        assert LABELS["ai_statement"][lang][:40] in " ".join(text.split())


@pytest.mark.parametrize("estimate", [True, False])
@pytest.mark.parametrize("lang", ["en", "ru"])
@pytest.mark.parametrize("source", ["environment", "config"])
def test_the_setting_shows_the_cost_in_every_format(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: str, lang: str, estimate: bool
) -> None:
    if source == "environment":
        monkeypatch.setenv("AIRAIDER_REPORT_SHOW_COST", "true")
    else:
        config = tmp_path / "config.json"
        config.write_text('{"env": {"AIRAIDER_REPORT_SHOW_COST": "true"}}', encoding="utf-8")
        apply_config_override(config)
    usage = {**USAGE, "cost_is_estimate": estimate}
    run_dir = _run(tmp_path, report_lang=lang, llm_usage=usage)
    assert run_report(["render", "app"]) == 0
    marked = LABELS["llm_cost_estimate"][lang]
    label = marked if estimate else LABELS["llm_cost"][lang]
    assert f"- **{label}:** $1.40" in _read(run_dir)["penetration_test_report.md"]
    for text in _all_formats(run_dir, lang):
        assert "$1.40" in text
        assert "secret-model" in text
        assert (marked in text) is estimate


def test_show_cost_applies_to_everything_one_render_writes(tmp_path: Path) -> None:
    run_dir, pdf = _run(tmp_path, llm_usage=USAGE), tmp_path / "out.pdf"
    assert run_report(["render", "app", "--show-cost", "--pdf", str(pdf)]) == 0
    printed = " ".join(page.extract_text() for page in PdfReader(pdf).pages)
    for text in (*_read(run_dir).values(), printed):
        assert "$1.40" in text
        assert "secret-model" in text

    assert run_report(["render", "app"]) == 0
    assert not any("1.40" in text for text in _read(run_dir).values())


@pytest.mark.parametrize("shown", [True, False])
def test_the_reports_of_a_scan_follow_the_setting(
    monkeypatch: pytest.MonkeyPatch, shown: bool
) -> None:
    monkeypatch.setenv("AIRAIDER_REPORT_SHOW_COST", str(shown))
    state = ReportState("scan")
    state.record_observed_llm_cost(1.4)
    state.update_scan_final_fields("Summary", "Method", "Analysis", "Advice")
    run_dir = state.get_run_dir()
    assert json.loads((run_dir / "run.json").read_text())["llm_usage"]["cost"] == 1.4
    assert [("$1.40" in text) for text in _read(run_dir).values()] == [shown, shown]


def test_invalid_settings_hide_the_cost_and_do_not_stop_rendering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("AIRAIDER_REPORT_SHOW_COST", "perhaps")
    run_dir = _run(tmp_path, llm_usage=USAGE)
    assert run_report(["render", "app"]) == 0
    assert not any("1.40" in text for text in _read(run_dir).values())
    assert "does not show the LLM cost" in caplog.text


@pytest.mark.parametrize("usage", [None, [], {}, {"cost": None}, {"cost": True}, {"cost": "1"}])
def test_no_cost_is_shown_when_none_is_recorded(tmp_path: Path, usage: Any) -> None:
    run_dir = _run(tmp_path, llm_usage=usage)
    assert run_report(["render", "app", "--show-cost"]) == 0
    assert not any(LABELS["llm_cost"]["en"] in text for text in _read(run_dir).values())


def test_reports_never_claim_compliance() -> None:
    for key, texts in LABELS.items():
        if re.search(r"\b(compliant|certified|passed)\b", texts["en"]):
            assert re.search(r"\bnot\b", texts["en"]), key


def test_html_loads_nothing_and_escapes_run_text(tmp_path: Path) -> None:
    bad = "<script>alert(1)</script>"
    findings = [route(title=bad, cwe=bad)]
    record = {
        "targets_info": [{"original": bad}],
        "engagement": {"document": f"authorization: '{bad}'"},
    }
    coverage = {"entries": [{"surface": bad, "risk_area": bad, "outcome": "ruled_out"}]}
    run_dir = make_run(tmp_path, "app", findings, record=record, coverage=coverage)
    logo = str(_png(tmp_path / "logo.png"))
    assert run_report(["render", "app", "--client-name", bad, "--client-logo", logo]) == 0
    page = _read(run_dir)["report.html"]
    assert "<script" not in page
    assert all(
        src.startswith("data:image/png;base64,") for src in re.findall(r'src="([^"]*)', page)
    )
    assert not re.search(r"<link|@import|url\(", page)
    assert bad not in _read(run_dir)["penetration_test_report.md"]


def test_rendering_twice_keeps_the_agent_text_once(tmp_path: Path) -> None:
    run_dir = _run(tmp_path)
    old = "# Report\n\n**Generated:** now\n\n# Executive Summary\n\nOnly in this file.\n"
    (run_dir / "penetration_test_report.md").write_text(old, encoding="utf-8")
    for _ in range(3):
        write_markdown_report_from_dir(run_dir)
    assert run_report(["render", "app"]) == 0
    for text in _read(run_dir).values():
        assert text.count("Only in this file.") == 1
        assert text.count(LABELS["part_signoff"]["en"]) == 1


# --- engagement ---------------------------------------------------------------------


def test_engagement_policy_is_read(tmp_path: Path) -> None:
    run_dir = _run(tmp_path, engagement={"sha256": "ab" * 32, "document": POLICY})
    assert run_report(["render", "app"]) == 0
    for text in (*_read(run_dir).values(), _pdf_text(run_dir)):
        for value in ("Example Retail", "SOW-7", "pay.example.test", "b.example.test/v1:443"):
            assert value in text


@pytest.mark.parametrize(
    "value",
    [None, "x", [], {}, {"document": "a: [b"}, {"document": "- 1"}, {"document": {"scope": 3}}],
)
def test_a_missing_or_odd_policy_does_not_break_the_report(value: Any) -> None:
    record = {"engagement": value} if value is not None else {}
    read_engagement(record)
    text = str(engagement_blocks(AuditContext(record, [])))
    assert LABELS["exclusions_none"]["en"] in text


def test_limitations_name_what_was_not_done() -> None:
    record = {"status": "stopped", "scan_mode": "quick", "diff_scope": {"active": True}}
    text = str(engagement_blocks(AuditContext(record, [])))
    for key in ("lim_diff_scope", "lim_quick", "lim_no_coverage", "lim_no_certification"):
        assert LABELS[key]["en"] in text
    assert "status: stopped, not complete" in text


def test_targets_do_not_show_credentials() -> None:
    record = {"targets_info": [{"original": "https://bob:pw@app.example.test/x"}, None, 3]}
    assert target_names(record) == ["https://[REDACTED]@app.example.test/x", "3"]


@pytest.mark.parametrize("lang", ["en", "ru"])
def test_a_clean_record_without_evidence_is_named_in_the_report(tmp_path: Path, lang: str) -> None:
    entry = {"surface": "/pay", "risk_area": "WSTG-APIT-01", "outcome": "no_issue_found"}
    coverage = {"entries": [entry], "completeness": {"complete": True}}
    run_dir = make_run(tmp_path, "app", [route()], record={"report_lang": lang}, coverage=coverage)
    assert run_report(["render", "app"]) == 0
    markdown = _read(run_dir)["penetration_test_report.md"]
    assert LABELS["cov_no_evidence"][lang] in markdown
    assert "/pay (WSTG-APIT-01)" in markdown


@pytest.mark.parametrize("lang", ["en", "ru"])
def test_a_paused_run_is_shown_as_incomplete(tmp_path: Path, lang: str) -> None:
    coverage = {
        "entries": [
            {
                "surface": "/",
                "risk_area": "WSTG-APIT-01",
                "outcome": "no_issue_found",
                "evidence": "requests rejected",
            }
        ],
        "completeness": {"complete": True},
    }
    record = {"status": "paused", "pause": {"reason": "budget"}, "report_lang": lang}
    run_dir = make_run(tmp_path, "app", [route()], record=record, coverage=coverage)
    assert run_report(["render", "app"]) == 0
    status = LABELS["status_paused"][lang]
    markdown = _read(run_dir)["penetration_test_report.md"]
    assert LABELS["lim_incomplete_fmt"][lang].format(status=status) in markdown
    row = next(line for line in markdown.splitlines() if line.startswith("| WSTG-APIT"))
    assert f"| {LABELS['cov_partly_tested'][lang]} |" in row


def test_withdrawn_reports_are_counted_nowhere(tmp_path: Path) -> None:
    state = ReportState("app")
    low = code(title="Disproved one", severity="low")
    state.vulnerability_reports = [route(title="Real one"), low]
    state.save_run_data()
    assert state.delete_vulnerability_report("vuln-0002", delete_reason="escaped")
    state.update_scan_final_fields("Summary.", "Method.", "Analysis.", "Advice.")
    run_dir = tmp_path / "ai-raider_runs" / "app"
    # A stale index must not bring the report back.
    (run_dir / "vulnerabilities.json").write_text(json.dumps([route(), code()]), encoding="utf-8")
    assert run_report(["render", "app"]) == 0
    for text in (*_read(run_dir).values(), _pdf_text(run_dir)):
        assert "vuln-0001" in text
        assert "vuln-0002" not in text
        assert LABELS["lim_withdrawn_fmt"]["en"].format(n=1)[:50] in text
    assert _sign("--confirmed", "vuln-0002") == 1
    assert _sign("--confirmed", "vuln-0001") == 0
    document = load_signoff(run_dir)
    assert document is not None
    assert [item["id"] for item in document["findings"]] == ["vuln-0001"]


def test_russian_pdf_translates_values(tmp_path: Path) -> None:
    if report_pdf._register_cyrillic_fonts() is None:
        pytest.skip("no Cyrillic font")
    text = _pdf_text(_run(tmp_path, report_lang="ru", scan_mode="quick"))
    for value in ("завершён", "быстрый", "1 ч 0 мин 0 с", "ВЫСОКАЯ"):
        assert value in text
    for value in ("completed", "quick", "HIGH"):
        assert value not in text


# --- branding -----------------------------------------------------------------------


def test_branding_is_embedded(tmp_path: Path) -> None:
    run_dir = _run(tmp_path)
    logo = _png(tmp_path / "logo.jpg", kind="JPEG")
    options = ["--client-name", "Client Co", "--tester-name", "Test Co", "--tester-logo", str(logo)]
    pdf = tmp_path / "out.pdf"
    assert run_report(["render", "app", *options, "--pdf", str(pdf)]) == 0
    logo.unlink()
    page = _read(run_dir)["report.html"]
    assert "data:image/jpeg;base64," in page
    assert str(tmp_path) not in page
    text = PdfReader(pdf).pages[0].extract_text()
    assert "Client Co" in text
    assert "Test Co" in text
    # An option left out keeps its earlier value.
    assert run_report(["render", "app", "--client-name", "New Co"]) == 0
    assert load_branding(run_dir).tester.name == "Test Co"


def test_unsafe_logos_are_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    run_dir = _run(tmp_path)
    svg = tmp_path / "logo.svg"
    svg.write_text('<svg xmlns="http://www.w3.org/2000/svg"><script/></svg>', encoding="utf-8")
    assert run_report(["render", "app", "--client-logo", str(svg)]) == 1
    assert "PNG or JPEG" in capsys.readouterr().err
    assert run_report(["render", "app", "--client-logo", "missing.png"]) == 1
    assert not (run_dir / "report_branding.json").exists()
    with pytest.raises(BrandingError):
        inspect_logo(_png(tmp_path / "wide.png", (4001, 1)).read_bytes())
    with pytest.raises(BrandingError):
        inspect_logo(b"\x89PNG" + b"0" * 1_000_001)


def test_a_damaged_branding_file_is_left_out(tmp_path: Path) -> None:
    run_dir = _run(tmp_path)
    for text in ("{", "[]", '{"client": {"name": 3, "logo": "PHN2Zz4="}}'):
        (run_dir / "report_branding.json").write_text(text, encoding="utf-8")
        assert load_branding(run_dir).client.logo == b""
        assert run_report(["render", "app"]) == 0


# --- sign-off -----------------------------------------------------------------------


def test_sign_records_the_review_and_verify_accepts_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run_dir = _run(tmp_path)
    (tmp_path / "statement.txt").write_text("Reviewed by hand.", encoding="utf-8")
    options = ["--credentials", "OSCP", "--organization", "Test Co"]
    options += ["--statement-file", "statement.txt", "--confirmed", "vuln-0001"]
    assert _sign(*options) == 0
    document = load_signoff(run_dir)
    assert document is not None
    assert [f["review"] for f in document["findings"]] == ["confirmed", "not_reviewed"]
    assert document["record_sha256"] in capsys.readouterr().out
    for text in (*_read(run_dir).values(), _pdf_text(run_dir)):
        assert UNREVIEWED["en"] not in text
        assert "Dana Lee, OSCP, Test Co" in text
        assert "Reviewed by hand." in text
        assert "confirmed: 1, rejected: 0, not reviewed: 1" in text

    assert run_report(["verify", "app"]) == 0
    assert run_report(["verify", "app", "--digest", document["record_sha256"].upper()]) == 0
    assert run_report(["verify", "app", "--digest", "0" * 64]) == 2


def _edit_json(run_dir: Path, name: str, key: str, value: Any) -> None:
    path = run_dir / name
    data = json.loads(path.read_text(encoding="utf-8"))
    data[key] = value
    path.write_text(json.dumps(data), encoding="utf-8")


@pytest.mark.parametrize(
    ("change", "named"),
    [
        (lambda d: (d / "vulnerabilities.json").write_text("[]"), "vulnerabilities.json: changed"),
        (lambda d: (d / "vulnerabilities.json").unlink(), "vulnerabilities.json: missing"),
        (lambda d: (d / "coverage.json").write_text("{}"), "coverage.json: added"),
        (lambda d: (d / "report.html").write_text("x"), "report.html: changed"),
        (lambda d: (d / "penetration_test_report.md").unlink(), "report.md: missing"),
        (lambda d: _edit_json(d, "run.json", "status", "x"), "run.json: changed"),
        (
            lambda d: _edit_json(d, SIGNOFF_FILENAME, "tester", {"name": "Eve"}),
            "signoff.json: changed",
        ),
    ],
)
def test_verify_detects_changes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], change: Any, named: str
) -> None:
    run_dir = _run(tmp_path)
    assert _sign() == 0
    capsys.readouterr()
    change(run_dir)
    assert run_report(["verify", "app"]) == 2
    assert named in capsys.readouterr().out


def test_a_changed_run_is_shown_as_not_reviewed(tmp_path: Path) -> None:
    run_dir = _run(tmp_path)
    assert _sign("--confirmed", "vuln-0001", "vuln-0002") == 0
    (run_dir / "vulnerabilities.json").write_text(json.dumps([route()]), encoding="utf-8")
    assert run_report(["render", "app"]) == 0
    for text in (*_read(run_dir).values(), _pdf_text(run_dir)):
        assert UNREVIEWED["en"] in text
        assert "Confirmed" not in text


def test_triage_after_signing_ends_the_sign_off(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run_dir = _run(tmp_path)
    assert _sign("--confirmed", "vuln-0001") == 0
    decision = ["--state", "false_positive", "--reason", "x", "--author", "Dana"]
    assert run_findings(["triage", "vuln-0001", *decision]) == 0
    assert "sign again" in capsys.readouterr().out
    assert all(UNREVIEWED["en"] in text for text in _read(run_dir).values())
    assert run_report(["verify", "app"]) == 2


def test_a_resumed_run_is_not_shown_as_signed(tmp_path: Path) -> None:
    run_dir = _run(tmp_path)
    assert _sign() == 0
    state = ReportState("app")
    state.hydrate_from_run_dir()
    state.update_scan_final_fields("Summary.", "Method.", "Analysis.", "Advice.")
    for text in _read(run_dir).values():
        assert UNREVIEWED["en"] in text
        assert "Dana Lee" not in text
        assert text.count("Advice.") == 1
    assert run_report(["verify", "app"]) == 2


def _retested(tmp_path: Path) -> Path:
    run_dir = _run(tmp_path)
    session = RetestSession(original_run={"run_name": "old"}, findings=[route()], run_name="app")
    session.record(
        "vuln-0001", verdict="still_vulnerable", evidence="still works", target_reached=True
    )
    session.write_findings(run_dir)
    write_retest(run_dir, session.document(completed=True))
    return run_dir


def test_editing_the_retested_findings_ends_the_sign_off(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run_dir = _retested(tmp_path)
    assert _sign() == 0
    path = run_dir / "retest_findings.json"
    path.write_text(path.read_text("utf-8").replace("SQL injection", "Harmless banner"), "utf-8")

    assert run_report(["verify", "app"]) == 2
    assert "retest_findings.json: changed" in capsys.readouterr().out
    assert "Reviewed by" not in _pdf_text(run_dir)


_opened: list[str] | None = None


def _watch_open(event: str, args: tuple[Any, ...]) -> None:
    if _opened is not None and event == "open" and isinstance(args[0], str | Path):
        _opened.append(str(args[0]))


def test_the_sign_off_covers_every_file_the_reports_are_made_from(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    global _opened  # noqa: PLW0603
    run_dir = _retested(tmp_path)
    (run_dir / "coverage.json").write_text('{"entries": []}', encoding="utf-8")
    logo = str(_png(tmp_path / "logo.png"))
    assert run_report(["render", "app", "--client-name", "C", "--client-logo", logo]) == 0
    # The helper opens names relative to a directory handle, so the hook cannot see where.
    open_regular = run_files._open_regular

    def watched(path: Path, *args: Any) -> int:
        if _opened is not None:
            _opened.append(str(path))
        return open_regular(path, *args)

    monkeypatch.setattr(run_files, "_open_regular", watched)
    sys.addaudithook(_watch_open)
    _opened = []
    try:
        assert run_report(["render", "app", "--pdf", str(tmp_path / "out.pdf")]) == 0
        write_html_report_from_dir(run_dir)
        write_markdown_report_from_dir(run_dir)
    finally:
        opened, _opened = _opened, None
    inside = {
        Path(name).resolve().relative_to(run_dir.resolve()).as_posix()
        for name in opened
        if Path(name).is_file() and Path(name).resolve().is_relative_to(run_dir.resolve())
    }
    assert "retest_findings.json" in inside
    assert inside <= {*signoff._evidence_names(run_dir), *signoff._REPORTS, SIGNOFF_FILENAME}


@pytest.mark.parametrize("text", ["{", "[]", '{"schema_version": 1}', "\x00"])
def test_a_damaged_sign_off_can_be_replaced(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], text: str
) -> None:
    run_dir = _run(tmp_path)
    (run_dir / SIGNOFF_FILENAME).write_text(text, encoding="utf-8")
    assert _sign() == 1
    assert _sign("--replace") == 0
    assert "cannot be read and is replaced" in capsys.readouterr().out
    document = load_signoff(run_dir)
    assert document is not None
    digest = hashlib.sha256(text.encode()).hexdigest()
    assert document["replaces"] == {"unreadable_file_sha256": digest}
    assert run_report(["verify", "app"]) == 0


def test_signing_again_needs_replace_and_keeps_a_trace(tmp_path: Path) -> None:
    run_dir = _run(tmp_path)
    assert _sign() == 0
    first = load_signoff(run_dir)
    assert _sign("--rejected", "vuln-0001") == 1
    assert load_signoff(run_dir) == first
    assert _sign("--rejected", "vuln-0001", "--replace") == 0
    second = load_signoff(run_dir)
    assert first is not None
    assert second is not None
    assert second["replaces"]["record_sha256"] == first["record_sha256"]
    assert run_report(["verify", "app"]) == 0


@pytest.mark.parametrize(
    "options",
    [
        ["--confirmed", "vuln-0099"],
        ["--confirmed", "vuln-0001", "--rejected", "vuln-0001"],
        ["--tester", "  "],
        ["--credentials", "x" * 201],
        ["--statement-file", "missing.txt"],
    ],
)
def test_a_refused_sign_off_leaves_nothing_behind(tmp_path: Path, options: list[str]) -> None:
    run_dir = _run(tmp_path)
    assert _sign(*options) == 1
    assert not (run_dir / SIGNOFF_FILENAME).exists()
    assert run_report(["verify", "app"]) == 1


@pytest.mark.parametrize("signed_before", [False, True])
def test_a_failed_render_undoes_the_sign_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, signed_before: bool
) -> None:
    run_dir = _run(tmp_path)
    if signed_before:
        assert _sign() == 0
    before = load_signoff(run_dir)

    def fail(_run_dir: Path) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(report_cli, "_write_reports", fail)
    assert _sign("--replace") == 1
    assert load_signoff(run_dir) == before


def test_a_running_scan_cannot_be_signed(tmp_path: Path) -> None:
    _run(tmp_path, status="running")
    assert _sign() == 1


def test_symlinked_evidence_is_refused(tmp_path: Path) -> None:
    run_dir = _run(tmp_path)
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    (run_dir / "coverage.json").symlink_to(outside)
    assert _sign() == 1
    assert not (run_dir / SIGNOFF_FILENAME).exists()


@pytest.mark.parametrize("path", ["../outside", "/etc/hosts", "a/../../b", "", "a\\b"])
def test_a_record_cannot_name_files_outside_of_the_run(tmp_path: Path, path: str) -> None:
    run_dir = _run(tmp_path)
    assert _sign() == 0
    _edit_json(run_dir, SIGNOFF_FILENAME, "evidence", [{"path": path, "sha256": "0"}])
    assert run_report(["verify", "app"]) == 1


@pytest.mark.parametrize("text", ["", "{", "[]", '{"schema_version": 1}', '{"schema_version": 9}'])
def test_an_unreadable_record_counts_as_not_reviewed(tmp_path: Path, text: str) -> None:
    run_dir = _run(tmp_path)
    (run_dir / SIGNOFF_FILENAME).write_text(text, encoding="utf-8")
    assert run_report(["verify", "app"]) == 1
    assert run_report(["render", "app"]) == 0
    assert all(UNREVIEWED["en"] in page for page in _read(run_dir).values())


def test_rendering_does_not_break_a_signed_run(tmp_path: Path) -> None:
    _run(tmp_path)
    assert _sign() == 0
    assert run_report(["render", "app"]) == 1
    assert run_report(["render", "app", "--client-name", "X", "--pdf", "x.pdf"]) == 1
    assert not (tmp_path / "x.pdf").exists()
    assert run_report(["render", "app", "--pdf", "x.pdf"]) == 0
    assert run_report(["verify", "app"]) == 0


def test_notice_is_a_warning_until_every_finding_is_reviewed() -> None:
    signoff = {
        "tester": {"name": "Dana"},
        "signed_at": "2026-12-01T00:00:00+00:00",
        "findings": [{"id": "a", "review": "confirmed"}, {"id": "b", "review": "not_reviewed"}],
    }
    context = AuditContext({}, [], signoff_state="signed", signoff=signoff)
    assert review_notice(context).kind == "warning"
    signoff["findings"] = [{"id": "a", "review": "confirmed"}]
    assert review_notice(context).kind == "good"


# --- pdf ----------------------------------------------------------------------------


def test_pdf_lays_out_very_long_values(tmp_path: Path) -> None:
    long = "Очень длинный текст " * 600
    policy = json.dumps({"authorization": long, "scope": {"hosts": ["x" * 3000] * 4}})
    findings = [route(f"vuln-{n:04}", title=long, cwe=long, evidence="A" * 9000) for n in range(3)]
    run_dir = make_run(tmp_path, "app", findings, record={"engagement": {"document": policy}})
    assert "vuln-0002" in _pdf_text(run_dir)
    assert (report_pdf._SANS, report_pdf._MONO) == ("Helvetica", "Courier")


def test_pdf_code_keeps_its_indentation() -> None:
    assert report_pdf._code_markup("if x:\n\ty = '<b>'") == (
        "if x:<br/>&nbsp;&nbsp;&nbsp;&nbsp;y = &#x27;&lt;b&gt;&#x27;"
    )


def test_completion_knows_the_report_command(tmp_path: Path) -> None:
    assert "report" in completion_candidates([""])
    assert completion_candidates(["report", ""]) == ["render", "sign", "verify"]
    _run(tmp_path)
    assert completion_candidates(["report", "sign", ""]) == ["app"]


# --- audit log ----------------------------------------------------------------------


def _with_audit_log(tmp_path: Path, *, ended: bool = True) -> Path:
    run_dir = _run(tmp_path)
    log = AuditLog(run_dir, policy_sha256=None, required=True)
    log.open()
    log.append("action", {"tool": "exec_command", "summary": "id"})
    if ended:
        log.end("completed")
    log.close()
    _edit_json(run_dir, "run.json", "audit_log", log.head())
    return run_dir


def test_the_sign_off_covers_the_end_of_the_audit_log(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run_dir = _with_audit_log(tmp_path)
    assert _sign() == 0
    document = load_signoff(run_dir)
    assert document is not None
    final = json.loads((run_dir / "run.json").read_text())["audit_log"]["final_hash"]
    assert document["audit_log"]["final_hash"] == final
    assert final in capsys.readouterr().out
    for text in (*_read(run_dir).values(), _pdf_text(run_dir).replace(" ", "")):
        assert final in text
    assert run_report(["verify", "app"]) == 0

    with (run_dir / "audit.jsonl").open("a") as handle:
        handle.write("{}\n")
    assert run_report(["verify", "app"]) == 2
    assert "audit.jsonl: changed" in capsys.readouterr().out
    (run_dir / "audit.jsonl").unlink()
    assert run_report(["verify", "app"]) == 2
    assert "audit.jsonl: missing" in capsys.readouterr().out


def test_a_sign_off_from_before_the_audit_log_was_covered_stays_valid(tmp_path: Path) -> None:
    run_dir = _with_audit_log(tmp_path)
    assert _sign() == 0
    document = load_signoff(run_dir)
    assert document is not None
    del document["audit_log"]
    signoff._write(run_dir, document)
    assert run_report(["verify", "app"]) == 0
    # The covered copy cannot be turned into an old one unnoticed: the digest is another.
    assert signoff.signoff_view(run_dir)[0] == "signed"


def test_a_changed_audit_log_cannot_be_signed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run_dir = _with_audit_log(tmp_path)
    path = run_dir / "audit.jsonl"
    path.write_text(path.read_text().replace('"id"', '"ls"'))
    assert _sign() == 1
    assert "audit log was changed" in capsys.readouterr().err
    assert not (run_dir / SIGNOFF_FILENAME).exists()


def test_signing_warns_about_an_audit_log_that_was_not_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _with_audit_log(tmp_path, ended=False)
    assert _sign() == 0
    assert "does not cover the whole run" in capsys.readouterr().out
    assert run_report(["verify", "app"]) == 0


@pytest.mark.parametrize("sealed", ["x", {}, {"final_hash": 1, "sha256": "a"}])
def test_a_malformed_audit_log_entry_is_not_accepted(tmp_path: Path, sealed: Any) -> None:
    run_dir = _with_audit_log(tmp_path)
    assert _sign() == 0
    _edit_json(run_dir, SIGNOFF_FILENAME, "audit_log", sealed)
    assert run_report(["verify", "app"]) == 1


# --- what the rules of the engagement stopped ---------------------------------------


@pytest.mark.parametrize("lang", ["en", "ru"])
def test_every_format_names_what_the_engagement_kept_from_being_tested(
    tmp_path: Path, lang: str
) -> None:
    record = {
        "report_lang": lang,
        "engagement": {"document": POLICY},
        "enforcement_lost": True,
        "held_back_actions": {"count": 3, "targets": ["https://a.example.test/x"]},
    }
    entry = {"surface": "x", "risk_area": "XSS", "outcome": "ruled_out"}
    coverage = {"entries": [{**entry, "restricted_by": "out_of_scope"}]}
    run_dir = make_run(tmp_path, "app", [], record=record, coverage=coverage)
    assert run_report(["render", "app"]) == 0
    texts = [*_read(run_dir).values(), _pdf_text(run_dir)]
    if report_pdf._register_cyrillic_fonts() is None and lang == "ru":
        texts.pop()
    wanted = [
        LABELS["lim_held_back_fmt"][lang].format(n=3),
        LABELS["lim_forbidden_fmt"][lang].format(actions="denial_of_service"),
        LABELS["lim_out_of_scope_fmt"][lang].format(n=1),
        LABELS["unfinished_network_enforcement_lost"][lang],
        LABELS["results_incomplete"][lang],
    ]
    for text in texts:
        plain = html.unescape(text).replace("\\", "")
        for line in wanted:
            assert line in plain
