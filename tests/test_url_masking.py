"""Credentials in URLs stay out of the files people pass on."""

from __future__ import annotations

import io
import json
import time
from typing import TYPE_CHECKING, Any

import pytest
from pypdf import PdfReader

from airaider.interface.report_cli import run_report
from airaider.interface.utils import generate_run_name
from airaider.report import markdown
from airaider.report.fingerprint import identify
from airaider.report.retest import RetestSession, set_active_retest
from airaider.report.state import ReportState
from airaider.report.url_masking import mask_data, mask_urls


if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.parametrize(
    ("text", "masked"),
    [
        ("https://bob:pw@a.test/x", "https://[REDACTED]@a.test/x"),
        ("(https://ghp_0123456789abcdef@github.com/a)", "(https://[REDACTED]@github.com/a)"),
        ("postgres://u:p%40ss@db:5432/x", "postgres://[REDACTED]@db:5432/x"),
        ("/a?id=1&token=abcd1234#top", "/a?id=1&token=[REDACTED]#top"),
        ("/a?otp=1234&amp;apiKey=abcd", "/a?otp=[REDACTED]&amp;apiKey=[REDACTED]"),
        ("https://a.test/#id_token=abcd&x=1", "https://a.test/#id_token=[REDACTED]&x=1"),
        ("/a?X-Amz-Signature=0a1b2c", "/a?X-Amz-Signature=[REDACTED]"),
        ("/a?user[password]=hunter2", "/a?user[password]=[REDACTED]"),
        ("/a?key=AIzaSyA0123456789abcdef", "/a?key=[REDACTED]"),
        ("/a?next=eyJhbGciOiJI.eyJzdWIiOiIx.sig", "/a?next=[REDACTED]"),
        ("/a?token=realvalue' OR 1=1--", "/a?token=[REDACTED]' OR 1=1--"),
    ],
)
def test_credentials_are_masked(text: str, masked: str) -> None:
    assert mask_urls(text) == masked
    assert mask_urls(masked) == masked


def test_a_token_after_another_word_is_masked() -> None:
    text = "/a?next=abcdefghijkl.eyJhbGciOiJI.eyJzdWIiOiIx"
    assert mask_urls(text) == "/a?next=[REDACTED]"
    assert mask_urls("/a?b?c#d&token=abcd") == "/a?b?c#d&token=[REDACTED]"


@pytest.mark.parametrize(
    "text",
    [
        "?" * 60_000 + " =",
        "#" * 60_000 + " =",
        "/a?x=" + "eyJ" * 20_000,
        "/a?x=" + "a-" * 30_000 + "&y=1",
        "://" * 20_000 + "@",
        "?a=" * 20_000,
        "параметр" * 2_500,
        "`a`" + " " * 19_000,
        "`a` " * 5_000,
        "field" + " " * 19_000,
    ],
)
def test_hostile_text_takes_no_time(text: str) -> None:
    started = time.monotonic()
    mask_urls(text)
    identify({"title": text, "description": text, "endpoint": text, "target": text, "cwe": text})
    assert time.monotonic() - started < 1


@pytest.mark.parametrize(
    "text",
    [
        "https://trusted.example@evil.example/",
        "ssh://git@github.com/o/r.git",
        "/a?token='%20OR%201=1--",
        "/a?token=%3Cscript%3Ealert(1)%3C/script%3E",
        "/a?session=../../etc/passwd",
        "/a?key=name&author=bob&passenger=anna",
        "/a?token=",
        "password = getpass(); x = a if b else c",
        'url = base + "?token=" + token',
    ],
)
def test_payloads_and_ordinary_text_are_kept(text: str) -> None:
    assert mask_urls(text) == text


def test_hostile_text_is_masked_in_linear_time() -> None:
    started = time.monotonic()
    for text in ("://" * 50_000, "?a" * 100_000, "?a=" * 50_000, "://a:" * 50_000, "&;" * 99_999):
        mask_urls(text)
    assert time.monotonic() - started < 5


def test_masking_does_not_change_the_identity_of_a_finding() -> None:
    """Triage compares findings in memory with findings read from the masked files."""
    report = _finding()
    assert identify(report) == identify(mask_data(report))


def test_the_run_name_does_not_hold_credentials() -> None:
    target = {"type": "web_application", "details": {"target_url": URL}, "original": URL}
    assert generate_run_name([target]).startswith("example-test_")


SECRETS = ("URLPASS1", "QTOKEN1")
URL = "https://bob:URLPASS1@example.test/a?token=QTOKEN1"
TEXT = f"Request {URL} and read the reply."


def _finding() -> dict[str, Any]:
    prose = ("title", "description", "impact", "technical_analysis", "poc_description")
    more = ("poc_script_code", "remediation_steps", "evidence", "assumptions", "counterevidence")
    return {
        **dict.fromkeys((*prose, *more), TEXT),
        "id": "vuln-0001",
        "severity": "high",
        "timestamp": "2026-12-25 10:00:00 UTC",
        "cwe": "CWE-89",
        "target": URL,
        "endpoint": URL,
        "fix_verification": TEXT,
        "code_locations": [
            {"file": "a.py", "start_line": 1, "end_line": 1, "snippet": f"get('{URL}')"}
        ],
    }


def test_no_shareable_file_holds_credentials_from_a_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    target = {"type": "web_application", "details": {"target_url": URL}, "original": URL}
    session = RetestSession(original_run={"run_name": "o"}, findings=[_finding()], run_name="run")
    session.record(
        "vuln-0001",
        verdict="still_vulnerable",
        evidence=TEXT,
        control_evidence=TEXT,
        target_reached=True,
    )
    set_active_retest(session)
    try:
        state = ReportState("run")
        state.set_scan_config({"targets": [target], "user_instructions": TEXT})
        finding = {k: v for k, v in _finding().items() if k not in ("id", "timestamp")}
        report_id = state.add_vulnerability_report(**finding)
        state.update_vulnerability_report(report_id, {"severity": "low"}, update_reason=TEXT)
        gone = state.add_vulnerability_report(title=TEXT, severity="critical")
        state.delete_vulnerability_report(gone, delete_reason=TEXT)
        run_dir = tmp_path / "ai-raider_runs" / "run"
        session.write_findings(run_dir)
        state.update_scan_final_fields(TEXT, TEXT, TEXT, TEXT)
    finally:
        set_active_retest(None)
    _check(run_dir)

    # The plain report, used when the audit sections fail.
    markdown_report = markdown.write_markdown_report_from_dir
    assert run_report(["render", "run", "--pdf", str(tmp_path / "out.pdf")]) == 0
    assert markdown_report(run_dir)
    _check(run_dir)
    pages = PdfReader(io.BytesIO((tmp_path / "out.pdf").read_bytes())).pages
    text = "".join("".join((page.extract_text() or "").split()) for page in pages)
    assert "example.test" in text
    assert [secret for secret in SECRETS if secret in text] == []

    # A resume needs the real address, so the record keeps it. The docs say so.
    record = json.loads((run_dir / "run.json").read_text("utf-8"))
    assert record["targets_info"][0]["original"] == URL


def _check(run_dir: Path) -> None:
    files = [p for p in run_dir.rglob("*") if p.is_file() and ".state" not in p.parts]
    names = {path.name for path in files}
    assert {
        "report.html",
        "penetration_test_report.md",
        "findings.sarif",
        "vulnerabilities.json",
        "vulnerabilities.csv",
        "vuln-0001.md",
        "coverage.json",
        "retest.json",
        "retest_findings.json",
        "run.json",
    } <= names
    leaks = {
        path.name: [secret for secret in SECRETS if secret.encode() in path.read_bytes()]
        for path in files
        if path.name != "run.json"
    }
    assert {name: found for name, found in leaks.items() if found} == {}
