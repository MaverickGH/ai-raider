"""Test identities in the shared parts of a run: every report format, sign-off, masking."""

from __future__ import annotations

import io
import json
from typing import TYPE_CHECKING, Any

import pytest
from pypdf import PdfReader

from airaider.authn.redaction import add_secret, clear_secrets, redact, redact_data
from airaider.interface.report_cli import run_report
from airaider.interface.viewer import report_pdf
from airaider.report.i18n import LABELS, set_report_lang
from airaider.report.masking import mask_shared, mask_text
from airaider.report.url_masking import mask_urls
from airaider.tools.coverage import tools as coverage
from airaider.tools.notes import tools as notes
from airaider.tools.threat_model import tools as threat_model
from airaider.tools.todo import tools as todo
from tests.lifecycle_helpers import make_run, route


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


SESSION = "s3ss10n;abc&def-value"
AUTHENTICATION = {
    "complete": False,
    "identities": [{"name": "user_a", "method": "form", "sessions_issued": 2}],
    "problems": [{"identity": "admin<b>", "problem": "lost", "reason": "<img src=x>"}],
    "gaps": [
        {
            "identity": "user_a",
            "kind": "expired",
            "from": "2026-01-02T10:00:00+00:00",
            "to": "2026-01-02T10:05:00+00:00",
            "unrepeated": 2,
        }
    ],
    "warnings": [],
}


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    monkeypatch.chdir(tmp_path)
    clear_secrets()
    empty = tmp_path / "nothing"
    yield
    clear_secrets()
    set_report_lang("en")
    coverage.hydrate_coverage_from_disk(empty)
    notes.hydrate_notes_from_disk(empty)
    todo.hydrate_todos_from_disk(empty)
    threat_model.hydrate_threat_models_from_disk(empty)


def _texts(run_dir: Path) -> dict[str, str]:
    names = ("penetration_test_report.md", "report.html")
    texts = {name: (run_dir / name).read_text(encoding="utf-8") for name in names}
    pages = PdfReader(io.BytesIO(report_pdf.generate_report_pdf(run_dir))).pages
    texts["pdf"] = " ".join(" ".join((page.extract_text() or "").split()) for page in pages)
    return texts


@pytest.mark.parametrize("lang", ["en", "ru"])
@pytest.mark.parametrize("status", ["completed", "stopped"])
def test_every_format_shows_gaps_and_lost_logins(tmp_path: Path, status: str, lang: str) -> None:
    withdrawn = {**route("vuln-0009"), "peak_severity": "critical", "reason": "wrong"}
    record = {
        "authentication": AUTHENTICATION,
        "status": status,
        "report_lang": lang,
        "deleted_vulnerability_reports": [withdrawn],
    }
    run_dir = make_run(tmp_path, "app", [route()], record=record)
    assert run_report(["render", "app"]) == 0
    texts = _texts(run_dir)
    if lang == "ru" and report_pdf._register_cyrillic_fonts() is None:
        del texts["pdf"]  # without a Cyrillic font the PDF falls back to English
    for name, text in texts.items():
        for key in ("auth_incomplete", "auth_problem_lost", "auth_gaps_title", "auth_gap_expired"):
            assert LABELS[key][lang] in text, (name, key)
        assert LABELS["auth_gap_open_fmt"][lang].format(n=2) in text, name
        assert "2026-01-02 10:00:00 UTC" in text, name
        assert LABELS["withdrawn_serious"][lang] in text, name
        assert (LABELS["unfinished"][lang] in text) is (status == "stopped"), name
    for name in ("penetration_test_report.md", "report.html"):
        assert "admin<b>" not in texts[name]
        assert "<img src=x>" not in texts[name]


def test_sign_off_covers_the_authentication_record(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run_dir = make_run(tmp_path, "app", [route()], record={"authentication": AUTHENTICATION})
    assert run_report(["sign", "app", "--tester", "Dana Lee", "--confirmed", "vuln-0001"]) == 0
    assert run_report(["verify", "app"]) == 0
    for name, text in _texts(run_dir).items():
        # A review does not hide what was not tested.
        assert "Dana Lee" in text, name
        assert LABELS["auth_gaps_title"]["en"] in text, name

    path = run_dir / "run.json"
    record = json.loads(path.read_text(encoding="utf-8"))
    record["authentication"] = {**AUTHENTICATION, "complete": True, "problems": [], "gaps": []}
    path.write_text(json.dumps(record), encoding="utf-8")
    capsys.readouterr()
    assert run_report(["verify", "app"]) == 2
    assert "run.json: changed" in capsys.readouterr().out
    assert run_report(["render", "app"]) == 0
    assert "Dana Lee" not in _texts(run_dir)["report.html"]


# --- one masking order --------------------------------------------------------------


def test_a_known_secret_is_masked_before_urls_are() -> None:
    add_secret(SESSION, "user_a session")
    text = f"GET https://a.test/x?session={SESSION}&api_key=unknown-key-1 HTTP/1.1"
    masked = mask_text(text)
    assert "[REDACTED:user_a session]" in masked
    assert masked.endswith("&api_key=[REDACTED] HTTP/1.1")
    # The other order would leave the end of the session in the text.
    assert "abc&def-value" in redact(mask_urls(text))
    assert mask_text(masked) == masked


def test_url_masking_keeps_the_marker_of_a_known_secret_whole() -> None:
    marker = "[REDACTED:user_a password]"
    assert mask_urls(f"https://alice:{marker}@a.test/") == "https://[REDACTED]@a.test/"
    assert mask_urls(f"/a?token={marker}rest-of-it") == "/a?token=[REDACTED]"
    assert mask_urls(f"/a?token={marker}&sid=abcd1234") == f"/a?token={marker}&sid=[REDACTED]"


def test_the_stores_of_the_agents_mask_their_input(tmp_path: Path) -> None:
    add_secret(SESSION, "user_a session")
    text = f"https://bob:hunter22@a.test/x?token=unknown-token-1 with {SESSION} "
    for module, hydrate in (
        (coverage, coverage.hydrate_coverage_from_disk),
        (notes, notes.hydrate_notes_from_disk),
        (todo, todo.hydrate_todos_from_disk),
        (threat_model, threat_model.hydrate_threat_models_from_disk),
    ):
        assert module
        hydrate(tmp_path / "state")

    entry = coverage._record_impl(
        surface=text, risk_area="IDOR", outcome="no_issue_found", evidence=text,
        agent_id="a", agent_name="tester",
    )  # fmt: skip
    assert entry["success"], entry
    updated = coverage._update_impl(
        entry_id=entry["entry_id"], outcome="needs_follow_up", evidence=f"again {text}",
        agent_id="a", agent_name="tester",
    )  # fmt: skip
    assert updated["success"], updated
    note = notes._create_note_impl(text, text, "general", [text])
    assert note["success"], note
    assert notes._update_note_impl(note["note_id"], content=f"again {text}")["success"]
    tasks = todo._get_agent_todos("a")
    tasks["1"] = {"title": "old"}
    assert todo._apply_single_update(tasks, "1", title=text, description=text) is None
    todo._persist()
    sections = "Overview. Trust Boundaries. Attack Surface. Severity Calibration. "
    saved = threat_model._save_impl("https://a.test", f"{sections}{text * 8}", "tester")
    assert saved["success"], saved
    assert threat_model._amend_impl("https://a.test", text * 3, "tester")["success"]

    stored = [
        *coverage.get_coverage_entries(),
        notes._notes_storage,
        tasks,
        threat_model._MODELS,
        *(file.read_text(encoding="utf-8") for file in (tmp_path / "state").iterdir()),
    ]
    assert len(list((tmp_path / "state").iterdir())) == 4
    for item in map(str, stored):
        assert "[REDACTED:user_a session]" in item
        for secret in ("hunter22", "unknown-token-1", "s3ss10n", "def-value"):
            assert secret not in item


def test_redaction_offers_what_the_audit_log_installs() -> None:
    """``airaider.audit.set_redactor(redact, redact_data)`` calls them like this."""
    fields: dict[str, Any] = {"command": ["curl", SESSION], "nested": {"n": 1, "ok": True}}
    assert (redact(SESSION), redact_data(fields)) == (SESSION, fields)
    add_secret(SESSION, "user_a session")
    masked = redact_data(fields)
    assert masked == {"command": ["curl", "[REDACTED:user_a session]"], "nested": fields["nested"]}
    assert fields["command"][1] == SESSION
    assert json.dumps(masked)
    assert redact(f"a {SESSION} b") == "a [REDACTED:user_a session] b"
    assert mask_shared((SESSION, None)) == ["[REDACTED:user_a session]", None]
