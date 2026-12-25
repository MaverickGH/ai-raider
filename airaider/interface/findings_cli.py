"""``ai-raider findings`` and ``ai-raider compare``: triage decisions and run diffs.

Everything printed here may quote a scanned target, so terminal control bytes are made
visible and markdown is escaped.
"""

from __future__ import annotations

import argparse
import getpass
import json
import re
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from airaider.core.paths import latest_run_dir
from airaider.core.run_files import read_text
from airaider.core.runs_registry import warn_about_run
from airaider.interface.retest_cli import resolve_run
from airaider.interface.terminal_text import sanitize_terminal_text
from airaider.report.fingerprint import FINGERPRINT_RE, SAME, compare_identities, identify_all
from airaider.report.html import write_html_report_from_dir
from airaider.report.i18n import REPORT_LANGS, set_report_lang, t
from airaider.report.lifecycle import (
    RunFiles,
    RunFilesError,
    annotate,
    compare_runs,
    is_suppressed,
    load_run,
)
from airaider.report.markdown import write_markdown_report_from_dir
from airaider.report.retest import load_retest_document
from airaider.report.sarif import build_suppressions
from airaider.report.signoff import SIGNOFF_FILENAME
from airaider.report.triage import (
    ACCEPTED_RISK,
    STATES,
    TriageEntry,
    TriageError,
    TriageStore,
    find_triage,
    load_triage,
    parse_date,
    resolve_triage_path,
    utc_today,
)
from airaider.report.url_masking import mask_data
from airaider.report.writer import atomic_write_text, md_inline, write_vulnerabilities
from airaider.utils.git_command import run_git


if TYPE_CHECKING:
    from datetime import date


_ERRORS = (RunFilesError, TriageError)
_DAYS_RE = re.compile(r"^(\d{1,4})d$")


def _out(text: str = "") -> None:
    sys.stdout.write(text + "\n")


def _safe(value: Any) -> str:
    return sanitize_terminal_text(value)


def _fail(error: object) -> int:
    sys.stderr.write(f"Error: {_safe(error)}\n")
    return 1


def _add_triage_file(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--triage-file",
        metavar="PATH",
        help="Triage file (default: .ai-raider/triage.yaml, or AIRAIDER_TRIAGE_FILE)",
    )


def _run_dir(name: str | None) -> Path:
    if name:
        return resolve_run(name)
    latest = latest_run_dir()
    if latest is None:
        raise RunFilesError("No runs found under ./ai-raider_runs")
    warn_about_run(latest)
    return latest


# --- findings -----------------------------------------------------------------------


def run_findings(argv: list[str]) -> int:
    """Entry point for ``ai-raider findings``."""
    parser = argparse.ArgumentParser(
        prog="ai-raider findings", description="List recorded findings and decide what they are."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    listing = commands.add_parser("list", help="List the findings of a run with their state")
    listing.add_argument("run", nargs="?", help="Run name or directory (default: latest run)")
    listing.add_argument("--state", choices=STATES, help="Show only findings in this state")
    listing.add_argument("--format", choices=("text", "json"), default="text")
    _add_triage_file(listing)

    triage = commands.add_parser("triage", help="Record a decision about findings")
    triage.add_argument("finding", nargs="+", help="Finding id (vuln-0001) or fingerprint")
    triage.add_argument("--run", help="Run that recorded them (default: latest run)")
    triage.add_argument("--state", choices=STATES, required=True)
    triage.add_argument("--reason", required=True, help="Why; shown in every report")
    triage.add_argument("--author", help="Who decided (default: git user.name)")
    triage.add_argument(
        "--expires",
        metavar="DATE",
        help="Last day of an accepted_risk: YYYY-MM-DD, or 90d for 90 days from today",
    )
    _add_triage_file(triage)

    args = parser.parse_args(argv)
    try:
        return _list(args) if args.command == "list" else _triage(args)
    except _ERRORS as exc:
        return _fail(exc)
    except OSError as exc:
        return _fail(f"Cannot write the triage file: {exc}")


def _state_text(finding: dict[str, Any]) -> str:
    triage = finding.get("triage") or {}
    state = str(triage.get("state", "open"))
    if triage.get("note"):
        state += f" ({str(triage['note']).replace('_', ' ')})"
    return state


def _list(args: argparse.Namespace) -> int:
    run = load_run(_run_dir(args.run))
    findings = annotate(
        run.findings, find_triage(args.triage_file), run=run.name, started=run.started
    )
    if args.state:
        findings = [
            f for f in findings if (f.get("triage") or {}).get("state", "open") == args.state
        ]
    if args.format == "json":
        _out(json.dumps({"run": run.name, "findings": findings}, ensure_ascii=False, indent=2))
        return 0
    _out(f"Run {_safe(run.name)}: {len(findings)} finding(s)")
    for finding in findings:
        _out(
            f"\n{finding['id']}  {_safe(finding.get('severity', '')).upper()}  "
            f"{_state_text(finding)}\n"
            f"  {_safe(finding.get('title', ''))}\n"
            f"  {finding['fingerprint']}"
        )
        triage = finding.get("triage") or {}
        if triage.get("reason"):
            expires = f", expires {triage['expires']}" if triage.get("expires") else ""
            _out(
                f"  Reason: {_safe(triage['reason'])} "
                f"({_safe(triage['author'])}, {triage['date']}{expires})"
            )
        for match in triage.get("possible_matches", []):
            _out(
                f"  Possible match, not applied: {match['fingerprint']} "
                f"{match['state']}: {_safe(match['reason'])}"
            )
    return 0


def _default_author() -> str:
    try:
        result = run_git(None, "config", "user.name", timeout=5)
    except (OSError, subprocess.SubprocessError):
        pass
    else:
        if name := result.stdout.decode("utf-8", errors="replace").strip():
            return name
    try:
        return getpass.getuser()
    except (OSError, KeyError, ImportError):
        return ""


def _expiry(value: str | None, state: str) -> date | None:
    if state != ACCEPTED_RISK:
        if value:
            raise TriageError("--expires is only valid with --state accepted_risk")
        return None
    if not value:
        raise TriageError("accepted_risk needs --expires, for example --expires 90d")
    if days := _DAYS_RE.match(value.strip()):
        return utc_today() + timedelta(days=int(days.group(1)))
    try:
        expires = parse_date(value)
    except (TypeError, ValueError):
        raise TriageError("--expires must be YYYY-MM-DD or a number of days like 90d") from None
    if expires < utc_today():
        raise TriageError("--expires is in the past")
    return expires


def _select(run: RunFiles, wanted: list[str]) -> list[int]:
    fingerprints = [identity.fingerprint for identity in identify_all(run.findings)]
    selected: list[int] = []
    for name in wanted:
        source = (
            fingerprints if FINGERPRINT_RE.match(name) else [str(f["id"]) for f in run.findings]
        )
        if name not in source:
            raise RunFilesError(f"Run {run.name} has no finding {name}")
        selected.append(source.index(name))
    return selected


def _triage(args: argparse.Namespace) -> int:
    run = load_run(_run_dir(args.run))
    path, _ = resolve_triage_path(args.triage_file)
    # A missing file is created here, even when it was named explicitly.
    store = load_triage(path) if path.exists() else TriageStore(path)
    reason, author = args.reason.strip(), (args.author or _default_author()).strip()
    if not reason:
        raise TriageError("--reason cannot be empty")
    if not author:
        raise TriageError("Cannot tell who is deciding; pass --author")
    expires = _expiry(args.expires, args.state)

    identities = identify_all(run.findings)
    for index in _select(run, args.finding):
        finding = run.findings[index]
        entry = TriageEntry(
            fingerprint=identities[index].fingerprint,
            state=args.state,
            reason=reason,
            author=author,
            decided=utc_today(),
            identity=identities[index],
            expires=expires,
            title=str(finding.get("title") or "")[:300].strip(),
            severity=str(finding.get("severity") or "")[:20].strip(),
            run=f"{run.name}/{finding['id']}",
            run_started=run.started,
        )
        store.put(entry)
        _out(f"{finding['id']} is now {args.state}: {entry.fingerprint}")
        if compare_identities(entry.identity, entry.identity) != SAME:
            _out(
                "  This finding lacks code, a weakness, or the method of an access control "
                "problem, so the decision applies to this run only. Later runs show it as a "
                "possible match."
            )
    store.save()
    load_triage(path)
    _out(f"Saved {_safe(path)}")
    _refresh_artifacts(run, store)
    return 0


def _refresh_artifacts(run: RunFiles, store: TriageStore) -> None:
    """Show the decision in the reports already written for this run."""
    if run.record.get("status") == "running":
        _out("The run has not finished, so its reports were not updated.")
        return
    findings = annotate(run.findings, store, run=run.name, started=run.started)
    set_report_lang(str(run.record.get("report_lang") or "en"))
    try:
        write_vulnerabilities(run.path, findings, set())
        _refresh_sarif(run.path / "findings.sarif", findings)
        if (run.path / "penetration_test_report.md").is_file():
            write_markdown_report_from_dir(run.path)
        write_html_report_from_dir(run.path)
    except (OSError, KeyError, TypeError, AttributeError, ValueError) as exc:
        sys.stderr.write(
            f"Warning: the decision is saved, but the reports of {_safe(run.name)} "
            f"could not be fully updated: {_safe(exc)}\n"
        )
    else:
        _out(f"Updated the reports of {_safe(run.name)}")
    if (run.path / SIGNOFF_FILENAME).exists():
        _out("The tester sign-off no longer matches this run; review it and sign again.")


def _refresh_sarif(path: Path, findings: list[dict[str, Any]]) -> None:
    """Edit suppressions in place: a rebuild would lose the scanned commit."""
    if not path.is_file():
        return
    document = json.loads(read_text(path))
    by_id = {finding["id"]: finding for finding in findings}
    for run in document["runs"]:
        for result in run["results"]:
            result["suppressions"] = []
            details = (result.get("properties") or {}).get("airaider") or {}
            finding = by_id.get(details.get("id"))
            if finding is None:
                continue
            details["triage"] = finding["triage"]
            result.setdefault("partialFingerprints", {})["airaiderFinding/v1"] = finding[
                "fingerprint"
            ]
            result["suppressions"] = build_suppressions(finding)
    text = json.dumps(mask_data(document), ensure_ascii=False, indent=2)
    atomic_write_text(path, text + "\n")


# --- compare ------------------------------------------------------------------------


def run_compare(argv: list[str]) -> int:
    """Entry point for ``ai-raider compare``."""
    parser = argparse.ArgumentParser(
        prog="ai-raider compare",
        description="Compare the findings of two runs. 'Not observed' never means 'fixed'.",
    )
    parser.add_argument("old_run", help="Earlier run: name or directory")
    parser.add_argument("new_run", help="Later run: name or directory")
    parser.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    parser.add_argument("--output", metavar="PATH", help="Write to a file instead of the terminal")
    parser.add_argument("--report-lang", choices=REPORT_LANGS, help="Language of labels")
    _add_triage_file(parser)
    args = parser.parse_args(argv)
    if args.report_lang:
        set_report_lang(args.report_lang)

    try:
        old, new = load_run(resolve_run(args.old_run)), load_run(resolve_run(args.new_run))
        retest = load_retest_document(new.path, new.record)
        verdicts = {}
        if retest is not None and retest["original_run"].get("run_name") == old.name:
            verdicts = {result["finding_id"]: result for result in retest["results"]}
        comparison = compare_runs(old, new, store=find_triage(args.triage_file), verdicts=verdicts)
    except _ERRORS as exc:
        return _fail(exc)

    # A run from before URLs were masked still holds them as they were.
    comparison = mask_data(comparison)
    if args.format == "json":
        text = json.dumps(comparison, ensure_ascii=False, indent=2)
    elif args.format == "markdown":
        text = render_comparison(comparison, markdown=True)
    else:
        text = render_comparison(comparison, markdown=False)
    if not args.output:
        _out(text)
        return 0
    try:
        atomic_write_text(Path(args.output).expanduser(), text + "\n")
    except OSError as exc:
        return _fail(f"Cannot write {args.output}: {exc}")
    return 0


def render_comparison(comparison: dict[str, Any], *, markdown: bool) -> str:
    """Render a comparison as text or markdown, with labels in the report language."""
    esc = md_inline if markdown else _safe

    def line(finding: dict[str, Any]) -> str:
        severity = esc(finding.get("severity", "")).upper()
        where = finding.get("endpoint") or finding.get("location") or finding.get("target") or ""
        place = " ".join(str(part) for part in (finding.get("method"), where) if part)
        text = f"{esc(finding['id'])} [{severity}] {esc(finding.get('title', ''))}"
        if place:
            text += f" ({esc(place)})"
        if is_suppressed(finding):
            text += f" - {t('triage_' + finding['triage']['state'])}"
        return text

    def heading(key: str, count: int) -> list[str]:
        title = f"{t(f'cmp_{key}')} ({count})"
        return [f"## {title}", ""] if markdown else [title]

    def retest_note(verdict: dict[str, Any] | None) -> str:
        return f" - retest: {t('retest_' + verdict['verdict'])}" if verdict else ""

    names = t("cmp_runs_fmt").format(old=esc(comparison["old_run"]), new=esc(comparison["new_run"]))
    lines = [f"# {t('cmp_title')}" if markdown else t("cmp_title"), "", names, ""]
    sections: dict[str, list[str]] = {
        "new": [line(finding) for finding in comparison["new"]],
        "still_present": [
            f"{line(pair['old'])} -> {esc(pair['new']['id'])}"
            if pair["new"]
            else f"{line(pair['old'])}{retest_note(pair['retest'])}"
            for pair in comparison["still_present"]
        ],
        "possible_match": [
            f"{line(pair['new'])} - {t('cmp_similar_to')}: "
            + "; ".join(line(candidate) for candidate in pair["old"])
            for pair in comparison["possible_match"]
        ],
        "not_observed": [
            f"{line(finding)} - {t('area_' + finding['area'])}{retest_note(finding.get('retest'))}"
            for finding in comparison["not_observed"]
        ],
    }
    for key, items in sections.items():
        lines += heading(key, len(items))
        note = {"possible_match": "cmp_possible_note", "not_observed": "cmp_not_observed_note"}
        if items and key in note:
            lines += [t(note[key]), ""] if markdown else [f"  {t(note[key])}"]
        prefix = "- " if markdown else "  "
        lines += [f"{prefix}{item}" for item in items or [t("cmp_none")]]
        lines.append("")
    if comparison["caveats"]:
        title = t("cmp_caveats")
        lines += [f"## {title}", ""] if markdown else [title]
        lines += [f"{'- ' if markdown else '  '}{esc(item)}" for item in comparison["caveats"]]
    return "\n".join(lines).rstrip()


__all__ = ["render_comparison", "run_compare", "run_findings"]
