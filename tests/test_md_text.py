"""Quotes from a target cannot become active content of a Markdown report."""

from __future__ import annotations

import random
from typing import TYPE_CHECKING

import pytest
from markdown_it import MarkdownIt

from airaider.report.md_text import md_code, md_prose
from airaider.report.state import ReportState
from airaider.report.writer import render_vulnerability_md


if TYPE_CHECKING:
    from pathlib import Path


RENDERER = MarkdownIt("commonmark", {"html": True}).enable("table")
BAD = "<img src=https://evil.test/a onerror=x> ![p](https://evil.test/b) <!-- c"


def active(text: str) -> list[str]:
    tokens = RENDERER.parse(text)
    inner = [child for token in tokens for child in (token, *(token.children or ()))]
    return [t.type for t in inner if t.type in ("html_block", "html_inline", "image")]


@pytest.mark.parametrize(
    "text",
    [
        BAD,
        f"<div>\n\n{BAD}",
        f"- ```\n  code\n  ```\n{BAD}",
        f"# a `\nb` {BAD} `c`",
        f"a ` | {BAD} ` b",
        f"| a | b |\n| --- | --- |\n| ` | {BAD} ` |",
        f"\\` {BAD} `",
        f"\\\\![x](https://evil.test) {BAD}",
        f"``` {BAD} ``",
        f"> ```\n{BAD}",
        f"text\n\n    code\n{BAD}",
        f"![r][x]\n\n[x]: https://evil.test\n{BAD}",
        f"a\r{BAD}",
    ],
)
def test_html_and_images_are_inert(text: str) -> None:
    once = md_prose(text)
    assert active(once) == []
    assert md_prose(once) == once


def test_random_text_is_inert() -> None:
    rng = random.Random(7)  # noqa: S311
    pieces = ["`", "``", "```", "~~~", "\n", "\n\n", "> ", "- ", "    ", "|", "\\", "a", " "]
    pieces += ["<img src=x>", "</p>", "<!--", "-->", "![a](b)", "[a]: b", "<a title='", "'>", "#"]
    for _ in range(4000):
        text = "".join(rng.choices(pieces, k=rng.randint(2, 14)))
        assert active(md_prose(text)) == [], text


@pytest.mark.parametrize(
    "text",
    [
        "**bold** and `<script>` and <https://docs.test/a>",
        "```html\n<img src=x>\n![a](b)\n```\nafter",
        "    <indented code>\n\n1 < 2 && a -> b",
        "| a | b |\n| --- | --- |\n| 1 | 2 |",
    ],
)
def test_ordinary_formatting_and_code_stay(text: str) -> None:
    assert md_prose(text) == text


def test_an_open_code_block_does_not_swallow_what_follows() -> None:
    assert md_prose("a\n```\nb") == "a\n```\nb\n```"
    assert md_prose("```\nb\n```") == "```\nb\n```"


def test_code_span_holds_backticks() -> None:
    for value in ("a.py", "a`b", "``a", "", "a\nb"):
        inline = RENDERER.parse(md_code(value))[1].children or []
        assert [t.type for t in inline] == ["code_inline"]


def test_no_field_of_a_card_or_report_is_active(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    text = f"`x` {BAD}"
    prose = ("title", "description", "impact", "technical_analysis", "poc_description", "evidence")
    more = ("remediation_steps", "assumptions", "counterevidence", "target", "endpoint", "method")
    location = {
        "file": f"a` {BAD}",
        "label": text,
        "start_line": 1,
        "end_line": 1,
        "snippet": f"```\n{BAD}",
        "fix_before": f"```\n{BAD}",
        "fix_after": f"\n```\n{BAD}",
    }
    report = {**dict.fromkeys((*prose, *more), text), "code_locations": [location]}
    state = ReportState("run")
    report_id = state.add_vulnerability_report(**report, severity="high")  # type: ignore[arg-type]
    state.update_vulnerability_report(
        report_id, {"severity": BAD}, update_reason=text, updated_by_agent_name=BAD
    )
    state.update_scan_final_fields(text, text, text, text)
    card = render_vulnerability_md(state.vulnerability_reports[0])
    assert active(card) == []
    assert BAD in card, "code blocks keep the original text"
    main = (tmp_path / "ai-raider_runs" / "run" / "penetration_test_report.md").read_text("utf-8")
    assert "html_inline" not in active(main)
    assert "image" not in active(main)
