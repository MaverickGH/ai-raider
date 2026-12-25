"""Agent text inside a Markdown report: formatting stays, active content does not.

An agent quotes what a target sent. Raw HTML and images in such a quote would run or load
in the viewer of whoever reads the report, and an image address tells the sender about it.
"""

from __future__ import annotations

import re

from markdown_it import MarkdownIt


# With HTML off, the parser sees the text as it reads after the escaping below.
_PARSER = MarkdownIt("commonmark", {"html": False}).enable("table")
_CHECKER = MarkdownIt("commonmark", {"html": True}).enable("table")
_ACTIVE = ("html_block", "html_inline", "image")
_TOKEN_RE = re.compile(
    r"(?P<escaped>\\[!-/:-@\[-`{-~])"
    r"|(?P<link><https?://[^\s<>\"'`]*>)"
    r"|(?P<tag><(?=[A-Za-z/!?]))"
    r"|(?P<image>!(?=\[))"
)
_SPAN_RE = re.compile(r"(?<!`)(?P<ticks>`+)(?!`)[^\n|]*?(?<!`)(?P=ticks)(?!`)")
_TOKEN_OR_SPAN_RE = re.compile(f"{_TOKEN_RE.pattern}|{_SPAN_RE.pattern}|`+")


def _defuse(match: re.Match[str]) -> str:
    if match["tag"] is not None:
        return "&lt;"
    if match["image"] is not None:
        return "\\!"
    return match.group()


def md_prose(value: object) -> str:
    """*value* as Markdown without raw HTML and images, except inside of code blocks.

    A code block the text leaves open is closed, so that it cannot swallow what follows.
    """
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    code: set[int] = set()
    end = ""
    for token in _PARSER.parse(text):
        if token.type not in ("fence", "code_block") or token.map is None:
            continue
        first, last = token.map
        code.update(range(first, last))
        if token.type == "fence" and last >= len(lines):
            closing = lines[-1].strip(" \t>")
            closed = last - first > 1 and set(closing) == {token.markup[0]}
            if not closed or len(closing) < len(token.markup):
                end = f"\n{token.markup}"
    # Code spans stay as they are. Where the text is built so that a span is not one for a
    # renderer, everything outside of code blocks is escaped.
    result = _escape(lines, code, _TOKEN_OR_SPAN_RE) + end
    return _escape(lines, code, _TOKEN_RE) + end if _is_active(result) else result


def _is_active(text: str) -> bool:
    tokens = _CHECKER.parse(text)
    return any(
        inner.type in _ACTIVE for token in tokens for inner in (token, *(token.children or ()))
    )


def _escape(lines: list[str], code: set[int], pattern: re.Pattern[str]) -> str:
    parts: list[str] = []
    prose: list[str] = []
    for number, line in enumerate(lines):
        if number in code:
            parts += [pattern.sub(_defuse, "\n".join(prose))] if prose else []
            prose = []
            parts.append(line)
        else:
            prose.append(line)
    parts += [pattern.sub(_defuse, "\n".join(prose))] if prose else []
    return "\n".join(parts)


def md_code(value: object) -> str:
    """*value* as one inert code span."""
    text = " ".join(str(value).split()) or " "
    ticks = "`"
    while ticks in text:
        ticks += "`"
    space = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{ticks}{space}{text}{space}{ticks}"


__all__ = ["md_code", "md_prose"]
