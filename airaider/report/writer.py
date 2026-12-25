"""Artifact writers for AiRaider scan reports."""

from __future__ import annotations

import csv
import html
import io
import json
import logging
import re
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from pygments.lexers import PythonLexer, get_lexer_by_name, guess_lexer
from pygments.lexers.special import TextLexer
from pygments.util import ClassNotFound

from airaider.core.paths import run_record_path
from airaider.report.i18n import t
from airaider.report.md_text import md_code, md_prose
from airaider.report.severity import UNKNOWN, severity_of, severity_rank
from airaider.report.standards import map_finding
from airaider.report.url_masking import mask_data, mask_urls
from airaider.utils.surrogates import replace_surrogates


if TYPE_CHECKING:
    from pygments.lexer import Lexer

logger = logging.getLogger(__name__)

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

_FENCE_RE = re.compile(r"^```([^\n`]*)\r?\n(.*?)\r?\n?```$", re.DOTALL)
_BACKTICK_RUN = re.compile(r"`+")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_MD_SPECIAL_RE = re.compile(r"([\\`*_\[\]|#!~])")

# Everything after this line in the markdown report is generated, not model prose.
RETEST_MARKER = "<!-- ai-raider:retest -->"


def is_safe_id(value: Any) -> bool:
    """Whether a finding id can be used as a file name."""
    return isinstance(value, str) and _SAFE_ID_RE.fullmatch(value) is not None


def md_inline(value: object) -> str:
    """Return untrusted text as one line of inert markdown."""
    text = html.escape(" ".join(str(value).split()), quote=False)
    return _MD_SPECIAL_RE.sub(r"\\\1", text)


def csv_safe(value: object) -> str:
    """Return ``value`` as a CSV cell a spreadsheet will not treat as a formula.

    Excel, LibreOffice and Sheets evaluate a cell whose first character is one of
    ``= + - @``, tab or carriage return. The :mod:`csv` module quotes CSV syntax
    but has no notion of formula triggers, so such a value reaches the cell intact
    and is executed on open (CWE-1236). Vulnerability titles quote text from the
    scanned target, which is exactly the attacker-influenced input this guards
    against.

    Prefixing with an apostrophe is the standard mitigation (OWASP): the rest of
    the cell is kept as literal text instead of being evaluated. Excel shows the
    apostrophe when it opens a ``.csv`` directly, which is cosmetic — the point is
    that nothing runs.
    """
    text = str(value)
    if text.startswith(_CSV_FORMULA_PREFIXES):
        return "'" + text
    return text


def safe_fence(content: str) -> str:
    """Return a backtick fence that ``content`` cannot break out of.

    Per CommonMark a fenced code block is closed only by a run of backticks at
    least as long as the opening fence. LLM-authored, attacker-influenced values
    (PoC scripts, code snippets) may contain their own ``` runs, so we open with
    a fence one backtick longer than the longest run inside ``content`` (never
    fewer than three). Everything in ``content`` then renders verbatim.
    """
    longest = max((len(m.group()) for m in _BACKTICK_RUN.finditer(content)), default=0)
    return "`" * max(3, longest + 1)


def parse_fenced_code(raw: str) -> tuple[str | None, str]:
    """Split an optionally fenced code string into ``(language, code)``.

    Agent-generated code fields (e.g. ``poc_script_code``) are stored wrapped in
    a markdown fence carrying the language, like ``` ```python\n...\n``` ```.
    Return the fence's language tag and the inner code, or ``(None, raw)`` when
    the value isn't fenced.
    """
    match = _FENCE_RE.match(raw.strip())
    if not match:
        return None, raw
    info = match.group(1).strip()
    language = info.split()[0] if info else None
    return (language or None), match.group(2)


def resolve_lexer(language: str | None, code: str) -> Lexer:
    """Pick a pygments lexer for ``code``.

    Prefer the explicit fence ``language`` when it names a known lexer, otherwise
    auto-detect from the source. Fall back to Python when detection is
    inconclusive, since legacy (unfenced) PoC scripts are Python.
    """
    if language:
        try:
            return get_lexer_by_name(language)
        except ClassNotFound:
            pass
    try:
        lexer = guess_lexer(code)
    except ClassNotFound:
        return cast("Lexer", PythonLexer())
    # ``guess_lexer`` returns the plain-text lexer when it can't detect anything.
    if isinstance(lexer, TextLexer):
        return cast("Lexer", PythonLexer())
    return lexer


def guess_language_name(code: str) -> str:
    """Return a markdown fence tag for ``code``, defaulting to ``python`` when
    auto-detection is inconclusive."""
    try:
        lexer = guess_lexer(code)
    except ClassNotFound:
        return "python"
    if isinstance(lexer, TextLexer) or not lexer.aliases:
        return "python"
    return str(lexer.aliases[0])


def read_run_record(run_dir: Path) -> dict[str, Any]:
    path = run_record_path(run_dir)
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"run.json at {path} is unreadable: {exc}") from exc
    if not isinstance(data, dict):
        raise TypeError(f"run.json at {path} is not an object")
    return data


def write_run_record(run_dir: Path, run_record: dict[str, Any]) -> None:
    atomic_write_text(
        run_record_path(run_dir),
        json.dumps(run_record, ensure_ascii=False, indent=2, default=str),
    )


def write_executive_report(
    run_dir: Path, final_scan_result: str, retest: dict[str, Any] | None = None
) -> None:
    path = run_dir / "penetration_test_report.md"
    generated = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    text = f"# {t('report_title')}\n\n**{t('generated')}:** {generated}\n\n"
    text += f"{md_prose(final_scan_result)}\n"
    if retest is not None:
        text += f"\n{RETEST_MARKER}\n\n{render_retest_md(retest)}\n"
    atomic_write_text(path, mask_urls(text))
    logger.info("Saved final penetration test report to: %s", path)


def render_retest_md(document: dict[str, Any]) -> str:
    """Render the retest section. Every value in it is untrusted."""
    run = document["original_run"].get("run_name") or "unknown"
    lines = [
        f"# {t('retest_section')}\n",
        t("retest_of_fmt").format(run=md_inline(run)),
        "",
        " | ".join(
            f"**{t(f'retest_{verdict}')}:** {count}"
            for verdict, count in document["summary"].items()
        ),
        "",
    ]
    for result in document["results"]:
        lines.append(f"## {result['finding_id']}: {md_inline(result.get('title', ''))}\n")
        lines.append(f"**{t('retest_verdict')}:** {t('retest_' + result['verdict'])}")
        if result.get("reason"):
            lines.append(f"({t('retest_why_' + result['reason'])})")
        lines.append("")
        for label, key in (
            (t("retest_date"), "date"),
            (t("severity"), "severity"),
            (t("detected"), "detected"),
            (t("target"), "target"),
            (t("endpoint"), "endpoint"),
            (t("method"), "method"),
            ("CVE", "cve"),
            ("CWE", "cwe"),
        ):
            if result.get(key):
                lines.append(f"- **{label}:** {md_inline(result[key])}")
        lines.append("")
        for label, key in (
            (t("retest_original_evidence"), "original_evidence"),
            (t("retest_evidence"), "evidence"),
            (t("retest_control"), "control_evidence"),
        ):
            if result.get(key):
                fence = safe_fence(result[key])
                lines.extend([f"**{label}:**\n", f"{fence}text", result[key], fence, ""])
    return "\n".join(lines)


def triage_lines(report: dict[str, Any]) -> list[tuple[str, str]]:
    """The triage decision on a finding as ``(label, text)`` rows, empty when untriaged."""
    triage = report.get("triage")
    if not isinstance(triage, dict):
        return []
    rows: list[tuple[str, str]] = []
    if triage.get("reason"):
        state = t(f"triage_{triage.get('state')}")
        note = triage.get("note")
        rows.append((t("triage"), f"{state} ({t(f'triage_note_{note}')})" if note else state))
        rows.extend(
            (label, str(triage[key]))
            for label, key in (
                (t("reason"), "reason"),
                (t("author"), "author"),
                (t("date"), "date"),
                (t("expires"), "expires"),
            )
            if triage.get(key)
        )
    possible = triage.get("possible_matches")
    for match in possible if isinstance(possible, list) else []:
        if isinstance(match, dict):
            state = t(f"triage_{match.get('state')}")
            rows.append((t("triage_possible"), f"{state}: {match.get('reason', '')}"))
    return rows


def standards_rows(report: dict[str, Any]) -> list[tuple[str, str]]:
    """``(standard, references)`` of one finding, with "not mapped" spelled out."""
    return [
        (
            f"{mapping.name} {mapping.version}",
            "; ".join(f"{ref.id} {ref.title}" for ref in mapping.references) or t("not_mapped"),
        )
        for mapping in map_finding(report)
    ]


def write_vulnerabilities(
    run_dir: Path,
    vulnerability_reports: list[dict[str, Any]],
    saved_vuln_ids: set[str],
) -> int:
    vuln_dir = run_dir / "vulnerabilities"
    vuln_dir.mkdir(exist_ok=True)
    vulnerability_reports = mask_data(vulnerability_reports)

    new_reports = [r for r in vulnerability_reports if r["id"] not in saved_vuln_ids]

    for report in new_reports:
        if not is_safe_id(report["id"]):
            # Kept in the JSON and CSV index; only the file name would be dangerous.
            logger.error("Finding id %r is not a safe file name; card not written", report["id"])
            continue
        atomic_write_text(
            vuln_dir / f"{report['id']}.md",
            render_vulnerability_md(report),
        )
        saved_vuln_ids.add(report["id"])

    sorted_reports = sorted(
        vulnerability_reports,
        key=lambda r: (severity_rank(r), str(r.get("timestamp"))),
    )
    csv_path = run_dir / "vulnerabilities.csv"
    csv_buf = io.StringIO()
    fieldnames = ["id", "title", "severity", "timestamp", "file"]
    triaged = any("triage" in report for report in sorted_reports)
    if triaged:
        fieldnames += ["state", "active", "reason", "fingerprint"]
    csv_writer = csv.DictWriter(csv_buf, fieldnames=fieldnames, lineterminator="\r\n")
    csv_writer.writeheader()
    for report in sorted_reports:
        triage = report.get("triage") or {}
        state_columns = {
            "state": csv_safe(triage.get("state", "")),
            "active": csv_safe("yes" if triage.get("active", True) else "no"),
            "reason": csv_safe(triage.get("reason", "")),
            "fingerprint": csv_safe(report.get("fingerprint", "")),
        }
        csv_writer.writerow(
            {
                "id": csv_safe(report["id"]),
                "title": csv_safe(report.get("title")),
                "severity": csv_safe(_severity_text(report)),
                "timestamp": csv_safe(report.get("timestamp")),
                "file": csv_safe(f"vulnerabilities/{report['id']}.md"),
                **(state_columns if triaged else {}),
            },
        )
    atomic_write_text(csv_path, csv_buf.getvalue())

    atomic_write_text(
        run_dir / "vulnerabilities.json",
        json.dumps(vulnerability_reports, ensure_ascii=False, indent=2, default=str),
    )

    if new_reports:
        logger.info(
            "Saved %d new vulnerability report(s) to: %s",
            len(new_reports),
            vuln_dir,
        )
    logger.info("Updated vulnerability index: %s", csv_path)
    return len(new_reports)


def atomic_write_text(path: Path, payload: str) -> None:
    """Write *payload* to *path* via a sibling temp file and an atomic rename.

    ``newline=""`` disables newline translation so *payload* lands byte-for-byte:
    the CSV index carries its own ``\\r\\n`` terminators, which text mode would turn
    into ``\\r\\r\\n`` on Windows. The file is readable by its owner only.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        newline="",
        dir=str(path.parent),
        prefix=f".{path.name}.",
        suffix=".tmp",
        delete=False,
    ) as tmp:
        tmp_path = Path(tmp.name)
        try:
            tmp.write(replace_surrogates(payload))
            tmp.close()
            tmp_path.replace(path)
        except BaseException:
            tmp.close()
            tmp_path.unlink(missing_ok=True)
            raise


def _severity_text(report: dict[str, Any]) -> str:
    """The severity as filed, marked when it is not on the scale."""
    raw = str(report.get("severity") or "").strip()
    if severity_of(report) != UNKNOWN:
        return raw.upper()
    label = t("sev_unknown").upper()
    return f"{label} ({raw})" if raw and raw.lower() != UNKNOWN else label


def render_vulnerability_md(report: dict[str, Any]) -> str:  # noqa: PLR0912, PLR0915
    report = mask_data(report)
    lines: list[str] = [
        f"# {md_inline(report.get('title') or t('untitled'))}\n",
        f"**ID:** {md_inline(report.get('id', 'unknown'))}",
        f"**{t('severity')}:** {md_inline(_severity_text(report))}",
        f"**{t('detected')}:** {md_inline(report.get('timestamp', 'unknown'))}",
    ]

    dep_meta = report.get("dependency_metadata") or {}
    metadata: list[tuple[str, Any]] = [
        (t("target"), report.get("target")),
        (t("package"), dep_meta.get("package_name")),
        (t("ecosystem"), dep_meta.get("package_ecosystem")),
        (t("installed_version"), dep_meta.get("installed_version")),
        (t("fixed_version"), dep_meta.get("fixed_version")),
        (t("introduced_by"), dep_meta.get("introduced_by")),
        (t("dependency_path"), dep_meta.get("dependency_path")),
        (t("endpoint"), report.get("endpoint")),
        (t("method"), report.get("method")),
        ("CVE", report.get("cve")),
        ("CWE", report.get("cwe")),
    ]
    cvss = report.get("cvss")
    if cvss is not None:
        metadata.append(("CVSS", cvss))
    advisory_cvss = dep_meta.get("advisory_cvss")
    if advisory_cvss is not None and advisory_cvss != cvss:
        metadata.append((t("advisory_cvss"), advisory_cvss))
    if dep_meta.get("contextual_cvss_vector"):
        metadata.append((t("contextual_cvss_vector"), dep_meta["contextual_cvss_vector"]))
    if report.get("confidence"):
        metadata.append((t("confidence"), str(report["confidence"]).title()))
    if report.get("fix_effort"):
        metadata.append((t("fix_effort"), str(report["fix_effort"]).title()))
    for label, value in metadata:
        if value:
            lines.append(f"**{label}:** {md_inline(value)}")
    lines.extend(f"**{label}:** {md_inline(value)}" for label, value in triage_lines(report))

    lines.append("")
    lines.append(f"## {t('description')}\n")
    lines.append(md_prose(report.get("description") or t("no_description")))
    lines.append("")

    if report.get("evidence"):
        lines.append(f"## {t('evidence')}\n")
        lines.append(md_prose(report["evidence"]))
        lines.append("")

    if report.get("impact"):
        lines.append(f"## {t('impact')}\n")
        lines.append(md_prose(report["impact"]))
        lines.append("")

    if report.get("counterevidence"):
        lines.append(f"## {t('counterevidence')}\n")
        lines.append(md_prose(report["counterevidence"]))
        lines.append("")

    if report.get("confidence_rationale"):
        lines.append(f"## {t('confidence_rationale')}\n")
        lines.append(md_prose(report["confidence_rationale"]))
        lines.append("")

    if report.get("severity_change_conditions"):
        lines.append(f"## {t('severity_change')}\n")
        lines.append(md_prose(report["severity_change_conditions"]))
        lines.append("")

    if report.get("technical_analysis"):
        lines.append(f"## {t('technical_analysis')}\n")
        lines.append(md_prose(report["technical_analysis"]))
        lines.append("")

    if dep_meta.get("contextual_cvss_reasoning"):
        lines.append(f"## {t('contextual_cvss')}\n")
        lines.append(md_prose(dep_meta["contextual_cvss_reasoning"]))
        lines.append("")

    if report.get("poc_description") or report.get("poc_script_code"):
        lines.append("## Proof of Concept (PoC)\n")
        if report.get("poc_description"):
            lines.append(md_prose(report["poc_description"]))
            lines.append("")
        if report.get("poc_script_code"):
            language, code = parse_fenced_code(str(report["poc_script_code"]))
            fence_lang = language or guess_language_name(code)
            fence = safe_fence(code)
            lines.append(f"{fence}{fence_lang}")
            lines.append(code)
            lines.append(fence)
            lines.append("")

    if report.get("code_locations"):
        lines.append(f"## {t('code_analysis')}\n")
        for i, loc in enumerate(report["code_locations"]):
            file_ref = loc.get("file", "unknown")
            line_ref = ""
            if loc.get("start_line") is not None:
                if loc.get("end_line") and loc["end_line"] != loc["start_line"]:
                    line_ref = f" ({t('lines')} {loc['start_line']}-{loc['end_line']})"
                else:
                    line_ref = f" ({t('line')} {loc['start_line']})"
            lines.append(f"**{t('location')} {i + 1}:** {md_code(file_ref)}{line_ref}")
            if loc.get("label"):
                lines.append(f"  {md_inline(loc['label'])}")
            if loc.get("snippet"):
                snippet = str(loc["snippet"])
                fence = safe_fence(snippet)
                lines.append(f"  {fence}")
                lines.extend(f"  {ln}" for ln in snippet.splitlines())
                lines.append(f"  {fence}")
            if loc.get("fix_before") or loc.get("fix_after"):
                lines.append(f"\n  **{t('suggested_fix')}:**")
                fence = safe_fence(f"{loc.get('fix_before')}\n{loc.get('fix_after')}")
                lines.append(f"{fence}diff")
                if loc.get("fix_before"):
                    lines.extend(f"- {ln}" for ln in str(loc["fix_before"]).splitlines())
                if loc.get("fix_after"):
                    lines.extend(f"+ {ln}" for ln in str(loc["fix_after"]).splitlines())
                lines.append(fence)
            lines.append("")

    if report.get("remediation_steps"):
        lines.append(f"## {t('remediation')}\n")
        lines.append(md_prose(report["remediation_steps"]))
        lines.append("")

    if report.get("fix_verification"):
        lines.append(f"## {t('fix_verification')}\n")
        lines.append(md_prose(report["fix_verification"]))
        lines.append("")

    if report.get("assumptions"):
        lines.append(f"## {t('assumptions')}\n")
        lines.append(md_prose(report["assumptions"]))
        lines.append("")

    lines.append(f"## {t('part_standards')}\n")
    lines.extend(f"- **{name}:** {md_inline(value)}" for name, value in standards_rows(report))
    lines.append("")

    lines.extend(render_update_history(report.get("update_history")))

    return "\n".join(lines)


def render_update_history(history: Any) -> list[str]:
    """Render the audit trail of every revision a report has received."""
    if not isinstance(history, list):
        return []
    entries: list[dict[str, Any]] = [
        cast("dict[str, Any]", e) for e in history if isinstance(e, dict)
    ]
    if not entries:
        return []

    lines = [f"## {t('change_history')}\n"]
    for entry in entries:
        author = md_inline(entry.get("agent_name") or entry.get("agent_id") or t("agent"))
        raw_fields = entry.get("fields")
        fields: list[Any] = raw_fields if isinstance(raw_fields, list) else []
        changed = md_prose(", ".join(str(field) for field in fields))
        timestamp = md_inline(entry.get("timestamp") or "unknown")
        lines.append(f"**{timestamp}** — {author} {t('updated_fields')}: {changed}")
        raw_dropped = entry.get("dropped_fields")
        if isinstance(raw_dropped, list) and raw_dropped:
            dropped = md_prose(", ".join(str(field) for field in raw_dropped))
            lines.append(f"  {t('removed_stale')}: {dropped}")
        for key, label in (
            ("previous_severity", t("prev_severity")),
            ("previous_cvss", "CVSS"),
            ("previous_confidence", t("prev_confidence")),
        ):
            if entry.get(key) is not None:
                lines.append(f"  {t('previous')} ({label}): {md_inline(entry[key])}")
        if entry.get("reason"):
            lines.append(f"  {t('reason')}: {md_inline(entry['reason'])}")
        lines.append("")
    return lines
