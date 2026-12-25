"""The Markdown report: a summary for management, a technical part and the sign-off.

Everything outside of the agent's own prose is generated and escaped here.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from airaider.core.run_files import read_text
from airaider.report.audit import (
    AuditContext,
    Block,
    branding_fields,
    coverage_blocks,
    engagement_blocks,
    load_context,
    management_blocks,
    prose,
    review_notice,
    signoff_blocks,
    standards_blocks,
)
from airaider.report.i18n import set_report_lang, t
from airaider.report.md_text import md_prose
from airaider.report.retest import load_retest_document
from airaider.report.url_masking import mask_data, mask_urls
from airaider.report.writer import (
    RETEST_MARKER,
    atomic_write_text,
    md_inline,
    render_retest_md,
)


if TYPE_CHECKING:
    from pathlib import Path


REPORT_FILENAME = "penetration_test_report.md"
# Prose that exists only in the Markdown file sits between these lines, so that the file
# can be rendered again without nesting one report inside another.
_BODY = "<!-- ai-raider:prose -->"
_BODY_END = "<!-- ai-raider:prose-end -->"
_GENERATED = "<!-- ai-raider:generated -->"


def _row(cells: tuple[str, ...]) -> str:
    return "| " + " | ".join(md_inline(cell) for cell in cells) + " |"


def render_blocks(blocks: list[Block]) -> str:
    parts: list[str] = []
    for block in blocks:
        if block.kind == "heading":
            parts.append(f"## {md_inline(block.text)}")
        elif block.kind in ("warning", "good"):
            parts.append(f"> **{md_inline(block.text)}**")
        elif block.kind == "fields":
            parts.append("\n".join(f"- **{md_inline(k)}:** {md_inline(v)}" for k, v in block.rows))
        elif block.kind == "list":
            parts.append("\n".join(f"- {md_inline(item)}" for (item,) in block.rows))
        elif block.kind == "table":
            rule = "|" + " --- |" * len(block.head)
            parts.append("\n".join([_row(block.head), rule, *map(_row, block.rows)]))
        else:
            parts.append(md_inline(block.text))
    return "\n\n".join(parts)


def render_markdown_report(
    context: AuditContext, text: str = "", retest: dict[str, Any] | None = None
) -> str:
    """Render the report. ``text`` is used when the run record holds no prose of its own."""
    text, retest = mask_urls(text), mask_data(retest)
    summary, details = prose(context.record)
    generated = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    parts = [
        f"# {t('report_title')}",
        f"**{t('generated')}:** {generated}",
        _GENERATED,
        render_blocks([review_notice(context)]),
    ]
    if fields := branding_fields(context):
        parts.append(render_blocks([Block("fields", rows=fields)]))
    parts += [f"# {t('part_management')}", render_blocks(management_blocks(context))]
    if summary:
        parts += [f"# {t('exec_summary')}", f"*{t('ai_written')}*", md_prose(summary)]
    elif not details and text.strip():
        parts += [f"*{t('ai_written')}*", _BODY, md_prose(text.strip()), _BODY_END]
    parts += [
        f"# {t('part_technical')}",
        f"# {t('part_engagement')}",
        render_blocks(engagement_blocks(context)),
    ]
    for label, value in details:
        parts += [f"# {label}", f"*{t('ai_written')}*", md_prose(value)]
    parts += [
        f"# {t('part_coverage')}",
        render_blocks(coverage_blocks(context)),
        f"# {t('part_standards')}",
        render_blocks(standards_blocks(context)),
    ]
    if retest is not None:
        parts += [RETEST_MARKER, render_retest_md(retest).rstrip()]
    parts += [f"# {t('part_signoff')}", render_blocks(signoff_blocks(context))]
    return "\n\n".join(parts) + "\n"


def write_markdown_report(
    run_dir: Path, context: AuditContext, text: str = "", retest: dict[str, Any] | None = None
) -> Path:
    path = run_dir / REPORT_FILENAME
    atomic_write_text(path, render_markdown_report(context, text, retest))
    return path


def read_prose(run_dir: Path) -> str:
    """The agent's prose from an existing report, for runs whose record does not hold it."""
    try:
        text = read_text(run_dir / REPORT_FILENAME)
    except (OSError, UnicodeDecodeError):
        return ""
    if _BODY in text:
        return text.split(_BODY, 1)[1].rsplit(_BODY_END, 1)[0].strip()
    if _GENERATED in text:
        return ""
    text = text.split(RETEST_MARKER, 1)[0]
    # Drop the markdown title + generated line; keep the body the model produced.
    lines = text.splitlines()
    start = 0
    for i, line in enumerate(lines[:5]):
        if line.startswith(("**", "# ")):
            start = i + 1
    return "\n".join(lines[start:]).strip()


def write_markdown_report_from_dir(run_dir: Path, *, show_cost: bool | None = None) -> Path:
    """Render the Markdown report again from the files of a run."""
    record = json.loads(read_text(run_dir / "run.json"))
    if lang := record.get("report_lang"):
        set_report_lang(lang)
    try:
        findings = json.loads(read_text(run_dir / "vulnerabilities.json"))
    except FileNotFoundError:
        findings = []
    context = load_context(run_dir, record, findings, show_cost=show_cost)
    retest = load_retest_document(run_dir, record)
    return write_markdown_report(run_dir, context, read_prose(run_dir), retest)


__all__ = [
    "read_prose",
    "render_blocks",
    "render_markdown_report",
    "write_markdown_report",
    "write_markdown_report_from_dir",
]
