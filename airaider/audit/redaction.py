"""The one place where secrets leave an audit entry before it is written.

``set_redactor`` takes the two plain callables of a component that knows the scan's own
secrets. The patterns here run as well, for the usual forms of a credential nobody
registered. They are best effort: a secret in an unusual form stays in the entry.
"""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Callable


logger = logging.getLogger(__name__)

REDACTED = "[redacted]"
WITHHELD = "[withheld: redaction failed]"

_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Credential headers, up to the end of the line or the quoted shell argument.
    (
        re.compile(
            r"\b((?:proxy-)?authorization|(?:set-)?cookie|x-(?:api|auth)-(?:key|token))"
            r"(\\?[\"']?\s*[:=]\s*\\?[\"']?)[^\r\n\"'\\]+",
            re.IGNORECASE,
        ),
        rf"\1\2{REDACTED}",
    ),
    (re.compile(r"(\b[a-z][a-z0-9+.-]{0,20}://)[^\s/@\"']+@", re.IGNORECASE), rf"\1{REDACTED}@"),
    (
        re.compile(
            r"((?:password|passwd|pwd|secret|api[_-]?key|token|session[_-]?id)"
            r"\\?[\"']?\s*[=:]\s*\\?[\"']?)(?!\[redacted\])[^\s&\"',;}\\]+",
            re.IGNORECASE,
        ),
        rf"\1{REDACTED}",
    ),
    (re.compile(r"(\s(?:-u|--user)[ =]?[\"']?[^\s:\"']+:)[^\s\"']+"), rf"\1{REDACTED}"),
    (re.compile(r"\beyJ[\w-]{8,}\.[\w-]+\.[\w-]*"), REDACTED),
)

_hook: dict[str, Any] = {}


def set_redactor(
    redact: Callable[[str], str] | None = None,
    redact_data: Callable[[Any], Any] | None = None,
) -> None:
    """Install the scan's known-secret redaction, or remove it when called with nothing."""
    _hook.clear()
    if redact is not None:
        _hook["text"] = redact
    if redact_data is not None:
        _hook["data"] = redact_data


def _patterns(value: Any) -> Any:
    if isinstance(value, str):
        for pattern, replacement in _PATTERNS:
            value = pattern.sub(replacement, value)
        return value
    if isinstance(value, dict):
        return {key: _patterns(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_patterns(item) for item in value]
    return value


def redact_text(text: str) -> str:
    try:
        return str(_patterns(_hook["text"](text) if "text" in _hook else text))
    except Exception:
        logger.exception("Audit redaction failed; the text is withheld")
        return WITHHELD


def redact_fields(fields: dict[str, Any]) -> dict[str, Any]:
    """Redact every value. One that cannot be redacted is withheld, never written as it is."""
    try:
        if "data" in _hook:
            fields = {str(k): v for k, v in dict(_hook["data"](fields)).items()}
        elif "text" in _hook:
            fields = {k: _each_text(v, _hook["text"]) for k, v in fields.items()}
        return {k: _patterns(v) for k, v in fields.items()}
    except Exception:
        logger.exception("Audit redaction failed; the entry's details are withheld")
        return dict.fromkeys(fields, WITHHELD)


def _each_text(value: Any, redact: Callable[[str], str]) -> Any:
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {key: _each_text(item, redact) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_each_text(item, redact) for item in value]
    return value
