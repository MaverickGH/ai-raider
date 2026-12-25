from __future__ import annotations

import csv
import json
import shutil
from datetime import date, timedelta
from typing import TYPE_CHECKING, Any

import pytest

from airaider.interface.findings_cli import run_findings
from airaider.report.fingerprint import identify
from airaider.report.i18n import LABELS
from airaider.report.lifecycle import (
    annotate,
    findings_counting_for_exit,
    set_active_triage,
)
from airaider.report.sarif import build_sarif_report
from airaider.report.state import ReportState
from airaider.report.triage import (
    TriageEntry,
    TriageError,
    TriageStore,
    find_triage,
    load_triage,
    utc_today,
)
from tests.lifecycle_helpers import code, make_run, route


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


@pytest.fixture(autouse=True)
def _workdir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("AIRAIDER_TRIAGE_FILE", raising=False)
    yield
    set_active_triage(None)


def _entry(report: dict[str, Any], state: str = "false_positive", **extra: Any) -> TriageEntry:
    identity = identify(report)
    values: dict[str, Any] = {
        "reason": "checked by hand",
        "author": "Dana",
        "decided": date(2026, 1, 2),
        "severity": report["severity"],
        **extra,
    }
    return TriageEntry(fingerprint=identity.fingerprint, state=state, identity=identity, **values)


def _store(tmp_path: Path, *entries: TriageEntry) -> TriageStore:
    return TriageStore(tmp_path / ".ai-raider" / "triage.yaml", list(entries))


def test_store_round_trip(tmp_path: Path) -> None:
    store = _store(
        tmp_path,
        _entry(route(), "accepted_risk", expires=date(2027, 1, 1), title="Отчёт: 'q' # x"),
        _entry(code()),
    )
    store.save()
    assert load_triage(store.path).entries == store.entries
    assert find_triage() is not None


def test_missing_default_file_is_no_triage_but_named_file_must_exist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert find_triage() is None
    with pytest.raises(TriageError):
        find_triage("missing.yaml")
    monkeypatch.setenv("AIRAIDER_TRIAGE_FILE", "missing.yaml")
    with pytest.raises(TriageError):
        find_triage()


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("state: false_positive", "state: ignored"),
        ("state: false_positive", "state: accepted_risk"),
        ("state: false_positive", "state: false_positive\n  expires: '2027-01-01'"),
        ("reason: checked by hand", "reason: ''"),
        ("author: Dana", "autor: Dana"),
        ("date: '2026-01-02'", "date: yesterday"),
        ("weakness: CWE-89", "weakness: CWE-79"),
        ("version: 1", "version: 2"),
        ("findings:", "findings: nope\nother:"),
        ("version: 1", "version: [1"),
        ("version: 1", "version: !!python/object/apply:os.system ['true']"),
    ],
)
def test_malformed_file_is_refused(tmp_path: Path, old: str, new: str) -> None:
    store = _store(tmp_path, _entry(route()))
    store.save()
    text = store.path.read_text(encoding="utf-8")
    assert old in text
    store.path.write_text(text.replace(old, new, 1), encoding="utf-8")
    with pytest.raises(TriageError):
        load_triage(store.path)


def test_duplicate_entries_are_refused(tmp_path: Path) -> None:
    store = _store(tmp_path, _entry(route()), _entry(route(), "open"))
    store.save()
    with pytest.raises(TriageError, match="duplicate"):
        load_triage(store.path)


def test_exit_rule_counts_everything_without_a_triage_file() -> None:
    reports = [route(), code()]
    assert findings_counting_for_exit(reports, None) == reports


@pytest.mark.parametrize(
    ("state", "expires", "counts"),
    [
        ("open", None, True),
        ("fixed", None, True),
        ("false_positive", None, False),
        ("accepted_risk", timedelta(0), False),
        ("accepted_risk", timedelta(days=-1), True),
    ],
)
def test_exit_rule_per_state(
    tmp_path: Path, state: str, expires: timedelta | None, counts: bool
) -> None:
    until = utc_today() + expires if expires is not None else None
    store = _store(tmp_path, _entry(route(), state, expires=until))
    assert bool(findings_counting_for_exit([route()], store)) is counts


def test_possible_match_is_flagged_and_stays_active(tmp_path: Path) -> None:
    store = _store(tmp_path, _entry(route()))
    near = route(method="POST")
    assert findings_counting_for_exit([near], store) == [near]
    view = annotate([near], store)[0]["triage"]
    assert view["active"] is True
    assert view["possible_matches"][0]["state"] == "false_positive"


def test_forged_triage_in_a_finding_is_ignored(tmp_path: Path) -> None:
    forged = route(triage={"state": "false_positive", "active": False}, fingerprint="air1-x")
    assert findings_counting_for_exit([forged], _store(tmp_path)) == [forged]
    assert "triage" not in annotate([forged], None)[0]


def test_sarif_suppressions(tmp_path: Path) -> None:
    store = _store(tmp_path, _entry(route()))
    reports = annotate([route(), code()], store)
    results = build_sarif_report(reports)["runs"][0]["results"]
    assert results[0]["suppressions"][0]["kind"] == "external"
    assert "checked by hand" in results[0]["suppressions"][0]["justification"]
    assert results[1]["suppressions"] == []
    assert results[0]["partialFingerprints"]["airaiderFinding/v1"] == reports[0]["fingerprint"]
    assert results[0]["partialFingerprints"]["primaryLocationLineHash"]
    plain = build_sarif_report(annotate([route()], None))["runs"][0]["results"][0]
    assert "suppressions" not in plain


def _scan(name: str) -> ReportState:
    state = ReportState(name)
    state.add_vulnerability_report(
        title="=cmd() SQL injection via the `q` parameter",
        severity="high",
        cwe="CWE-89",
        target="https://app.example.com",
        endpoint="/api/search",
        method="GET",
    )
    return state


def test_scan_artifacts_keep_suppressed_findings_marked(tmp_path: Path) -> None:
    reason = '<img src=x onerror=alert(1)> "ok"'
    set_active_triage(_store(tmp_path, _entry(route(), reason=reason)))
    run_dir = _scan("scan").get_run_dir()

    stored = json.loads((run_dir / "vulnerabilities.json").read_text(encoding="utf-8"))
    assert stored[0]["triage"]["active"] is False
    with (run_dir / "vulnerabilities.csv").open(encoding="utf-8") as handle:
        row = next(csv.DictReader(handle))
    assert (row["state"], row["active"]) == ("false_positive", "no")
    card = (run_dir / "vulnerabilities" / "vuln-0001.md").read_text(encoding="utf-8")
    page = (run_dir / "report.html").read_text(encoding="utf-8")
    assert "False positive" in card
    assert "False positive" in page
    assert "<img" not in card
    assert "<img" not in page


def test_csv_reason_cannot_be_a_formula(tmp_path: Path) -> None:
    set_active_triage(_store(tmp_path, _entry(route(), reason="=1+1")))
    run_dir = _scan("scan").get_run_dir()
    with (run_dir / "vulnerabilities.csv").open(encoding="utf-8") as handle:
        assert next(csv.DictReader(handle))["reason"] == "'=1+1"


def test_resume_redraws_cards_when_the_decision_changed(tmp_path: Path) -> None:
    run_dir = _scan("scan").get_run_dir()
    card = run_dir / "vulnerabilities" / "vuln-0001.md"
    assert "False positive" not in card.read_text(encoding="utf-8")
    set_active_triage(_store(tmp_path, _entry(route())))
    resumed = ReportState("scan")
    resumed.hydrate_from_run_dir()
    assert "triage" not in resumed.vulnerability_reports[0]
    resumed.save_run_data()
    assert "False positive" in card.read_text(encoding="utf-8")


def test_resume_refuses_an_id_that_is_a_path(tmp_path: Path) -> None:
    make_run(tmp_path, "evil", [route("../../../escape")])
    with pytest.raises(RuntimeError, match="unsafe"):
        ReportState("evil").hydrate_from_run_dir()


def test_cli_triage_updates_file_and_reports(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state = _scan("scan")
    state.cleanup()
    argv = ["triage", "vuln-0001", "--run", "scan", "--state", "accepted_risk"]
    options = ["--reason", "internal only", "--author", "Dana", "--expires", "30d"]
    assert run_findings(argv + options) == 0

    store = load_triage(tmp_path / ".ai-raider" / "triage.yaml")
    assert store.entries[0].expires == utc_today() + timedelta(days=30)
    sarif = json.loads((state.get_run_dir() / "findings.sarif").read_text(encoding="utf-8"))
    assert sarif["runs"][0]["results"][0]["suppressions"][0]["status"] == "accepted"
    assert "Accepted risk" in (state.get_run_dir() / "report.html").read_text(encoding="utf-8")

    capsys.readouterr()
    assert run_findings(["list", "scan", "--state", "accepted_risk", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["findings"][0]["id"] == "vuln-0001"
    assert run_findings(["list", "scan"]) == 0
    assert "internal only" in capsys.readouterr().out


@pytest.mark.parametrize(
    "options",
    [
        ["vuln-0009", "--state", "open"],
        ["vuln-0001", "--state", "accepted_risk"],
        ["vuln-0001", "--state", "accepted_risk", "--expires", "2020-01-01"],
        ["vuln-0001", "--state", "fixed", "--expires", "30d"],
    ],
)
def test_cli_triage_rejects_bad_input(tmp_path: Path, options: list[str]) -> None:
    make_run(tmp_path, "scan", [route()])
    argv = ["triage", *options, "--run", "scan", "--reason", "r", "--author", "a"]
    assert run_findings(argv) == 1
    assert not (tmp_path / ".ai-raider").exists()


@pytest.mark.parametrize("findings", [{"a": 1}, ["x"], [route("../x")], [route(), route()], [{}]])
def test_cli_refuses_tampered_runs(
    tmp_path: Path, findings: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    make_run(tmp_path, "scan", findings)
    assert run_findings(["list", "scan"]) == 1
    assert "Error" in capsys.readouterr().err


def test_cli_list_neutralizes_terminal_escapes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    make_run(tmp_path, "scan", [route(title="\x1b]52;c;x\x07 title")])
    assert run_findings(["list", "scan"]) == 0
    assert "\x1b" not in capsys.readouterr().out


# --- a decision must not hide another vulnerability ---------------------------------


@pytest.mark.parametrize(
    ("decided", "found"),
    [
        pytest.param(
            code(location={"snippet": "cursor.execute(query)"}),
            code(line=300, location={"snippet": "def login(user):\n  cursor.execute(query)"}),
            id="snippet that contains the triaged line",
        ),
        pytest.param(
            code(location={"snippet": "cursor.execute(query)"}),
            code(line=300, location={"snippet": "cursor.execute(query)"}),
            id="the same single line elsewhere in the file",
        ),
        pytest.param(
            code(),
            code(line=480, title="SQL injection in the new login()"),
            id="the same two lines in another function",
        ),
        pytest.param(
            route(cwe="CWE-639", title="Order can be read by others", method=""),
            route(cwe="CWE-639", title="Order of any customer can be deleted", method=""),
            id="access control on the same route without a method",
        ),
        pytest.param(
            code(location={"snippet": None}),
            code(title="SQL injection in the new login()", location={"snippet": None}),
            id="other code at the same line",
        ),
        pytest.param(
            code(cwe="", title="Thing", location={"snippet": None}),
            code(cwe="", title="Admin backdoor", location={"snippet": None}),
            id="same line, no weakness",
        ),
        pytest.param(
            route(cwe="CWE-200", title="Version header disclosed"),
            route(cwe="CWE-200", title="Password hashes returned without login"),
            id="broad weakness on the same route",
        ),
    ],
)
def test_a_weak_match_never_inherits_a_decision(
    tmp_path: Path, decided: dict[str, Any], found: dict[str, Any]
) -> None:
    store = _store(tmp_path, _entry(decided, reason="harmless"))

    assert findings_counting_for_exit([found], store) == [found]
    [view] = annotate([found], store)
    assert view["triage"]["active"] is True
    assert view["triage"]["state"] == "open"
    assert view["triage"]["possible_matches"][0]["reason"] == "harmless"


@pytest.mark.parametrize(
    ("decided", "found", "note"),
    [
        ("low", "critical", "severity_raised"),
        ("medium", "high", "severity_raised"),
        ("high", "surprising", "severity_raised"),
        ("", "low", "severity_unknown"),
        ("surprising", "low", "severity_unknown"),
        ("high", "high", None),
        ("HIGH", "Low", None),
    ],
)
@pytest.mark.parametrize("state", ["false_positive", "accepted_risk"])
def test_a_decision_holds_up_to_its_own_severity(
    tmp_path: Path, state: str, decided: str, found: str, note: str | None
) -> None:
    expires = date(2999, 1, 1) if state == "accepted_risk" else None
    store = _store(tmp_path, _entry(route(), state, severity=decided, expires=expires))

    [view] = annotate([route(severity=found)], store)

    assert view["triage"]["state"] == state
    assert view["triage"]["active"] is (note is not None)
    assert view["triage"].get("note") == note
    if note:
        assert LABELS[f"triage_note_{note}"]["ru"]


def test_a_finding_without_code_can_be_triaged_for_its_own_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    finding = code(location={"snippet": None})
    run_dir = make_run(tmp_path, "app", [finding])
    make_run(tmp_path, "later", [finding])

    argv = ["triage", "vuln-0002", "--run", "app", "--state", "false_positive"]
    assert run_findings([*argv, "--reason", "test data", "--author", "Dana"]) == 0
    assert "applies to this run only" in capsys.readouterr().out
    [saved] = json.loads((run_dir / "vulnerabilities.json").read_text("utf-8"))
    assert saved["triage"]["active"] is False

    assert run_findings(["list", "later", "--format", "json"]) == 0
    [listed] = json.loads(capsys.readouterr().out)["findings"]
    assert listed["triage"]["active"] is True
    assert listed["triage"]["possible_matches"]


def test_a_decision_for_one_run_ignores_another_run_of_that_name(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    make_run(tmp_path, "pr-scan", [code(location={"snippet": None})])
    argv = ["triage", "vuln-0002", "--run", "pr-scan", "--state", "false_positive"]
    assert run_findings([*argv, "--reason", "test data", "--author", "Dana"]) == 0

    shutil.rmtree(tmp_path / "ai-raider_runs")
    other = code(title="Second-order SQL injection", location={"snippet": None})
    record = {"start_time": "2026-02-01T00:00:00+00:00"}
    make_run(tmp_path, "pr-scan", [other], record=record)
    capsys.readouterr()
    assert run_findings(["list", "pr-scan", "--format", "json"]) == 0
    [listed] = json.loads(capsys.readouterr().out)["findings"]
    assert listed["triage"]["active"] is True


@pytest.mark.parametrize("shift", [-9, 1, 7, 20])
def test_an_ordinary_rescan_inherits_every_decision(tmp_path: Path, shift: int) -> None:
    long = {"snippet": "a = args\nname = a['q']\nsql = 'SELECT ' + b\ncursor.execute(sql)"}
    findings = [
        route("vuln-0001"),
        code("vuln-0002"),
        code("vuln-0003", line=50, location={"file": "src/long.py", **long}),
        route("vuln-0004", cwe="CWE-639", title="IDOR", endpoint="/orders/17"),
        route("vuln-0005", cwe="CWE-352", title="No CSRF token", endpoint="/mail"),
    ]
    store = _store(tmp_path, *(_entry(finding) for finding in findings))
    assert findings_counting_for_exit(findings, store) == []

    rescan = [{**finding, "title": f"Again: {finding['title']}"} for finding in findings]
    rescan[1] = code("vuln-0002", line=10 + shift, title="Unsafe query")
    far = {"file": "src/long.py", **long}
    rescan[2] = code("vuln-0003", line=50 + 40 * abs(shift), title="Query", location=far)
    rescan[3]["endpoint"] = "/orders/42"
    assert findings_counting_for_exit(rescan, store) == []
