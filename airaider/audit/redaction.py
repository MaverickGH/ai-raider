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

# A value in quotes counts up to the closing quote, also where the quotes are escaped.
_QUOTED = r"(?P<q>\\*[\"'])(?:(?!(?P=q))(?:\\.|[^\r\n]))*(?P=q)?"
_NAMES = (
    r"(?:(?<![a-z])pass|password|passwd|passphrase|pwd|secret|token|credential|session[_-]?id"
    r"|api[_-]?key|access[_-]?key|private[_-]?key|encryption[_-]?key)"
)


def _value_after(before: str, bare: str) -> re.Pattern[str]:
    """Find ``before`` and the secret that follows it, in quotes or not."""
    return re.compile(rf"(?P<keep>{before})(?!\\*[\"']?\[redacted\])(?:{_QUOTED}|{bare})", re.I)


def _hide(match: re.Match[str]) -> str:
    quote = match["q"] or ""
    return f"{match['keep']}{quote}{REDACTED}{quote}"


_ARGUMENT = r"[^\s\"';|&]+"
_VALUES: tuple[re.Pattern[str], ...] = (
    # password=X, "token": "X", AWS_SECRET_ACCESS_KEY=X
    _value_after(rf"{_NAMES}\\*[\"']?\s*[=:]\s*", r"[^\s&\"',;}\\]+"),
    # --password X, --oauth2-bearer X
    _value_after(
        r"(?<!\S)--(?:[\w-]+-)?(?:pass(?:word|wd|phrase)?|token|secret|api-key|bearer)(?:\s+|=)",
        _ARGUMENT,
    ),
    # Short options mean a password only for some programs. Their -P is a file of passwords.
    _value_after(r"\b(?:mysql\w*|mariadb\S*)\b[^\r\n]*?\s(?-i:-p)(?=\S)", _ARGUMENT),
    _value_after(
        r"\b(?:hydra|medusa|ncrack|nxc|netexec|crackmapexec|cme|sshpass|smbmap|evil-winrm|kerbrute)"
        r"(?:\.py)?\b[^\r\n]*?\s(?-i:-p)\s*",
        _ARGUMENT,
    ),
    _value_after(
        r"\b(?:nxc|netexec|crackmapexec|cme|evil-winrm)\b[^\r\n]*?\s(?-i:-H)\s+",
        _ARGUMENT,
    ),
    _value_after(r"\bldap(?:search|modify|add|delete|whoami)\b[^\r\n]*?\s(?-i:-w)\s*", _ARGUMENT),
    _value_after(r"\bredis-cli\b[^\r\n]*?\s(?-i:-a)\s+", _ARGUMENT),
    # Cookies given to curl. Without a "=" the argument names a file.
    _value_after(
        r"\bcurl\b[^\r\n]*?\s(?:(?-i:-\w*b)|--cookie)[ =]?(?=[\"']?[^\s\"'=]+=)", _ARGUMENT
    ),
)
_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Credential headers, up to the end of the line or the quoted shell argument.
    (
        re.compile(
            r"\b((?:proxy-)?authorization|(?:set-)?cookie|private-token"
            r"|x-(?:[\w-]+-)?(?:key|token|session|secret|auth|password)(?:-id)?)"
            r"(\\?[\"']?\s*[:=]\s*\\?[\"']?)[^\r\n\"'\\]+",
            re.IGNORECASE,
        ),
        rf"\1\2{REDACTED}",
    ),
    (re.compile(r"(\b[a-z][a-z0-9+.-]{0,20}://)[^\s/@\"']+@", re.IGNORECASE), rf"\1{REDACTED}@"),
    # curl -u name:password, smbclient -U name%password
    (
        re.compile(
            r"(\s(?:-\w*u|--user|--proxy-user|-U)[ =]?)(?:(['\"])([^:%'\"\r\n]+[:%])"
            r"(?:(?!\2)[^\r\n])*|([^\s:%\"']+[:%])[^\s\"']+)"
        ),
        rf"\1\2\3\4{REDACTED}",
    ),
    (re.compile(r"\beyJ[\w-]{8,}\.[\w-]+\.[\w-]*"), REDACTED),
    # Keys that can be told by their form.
    (
        re.compile(
            r"\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_\w{16,}|github_pat_\w{20,}"
            r"|glpat-[\w-]{16,}|xox[abeprs]-[\w-]{10,}|sk-[\w-]{20,})"
        ),
        REDACTED,
    ),
    (
        re.compile(r"-----BEGIN ([A-Z ]*PRIVATE KEY)-----.*?(?:-----END \1-----|\Z)", re.DOTALL),
        REDACTED,
    ),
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
        for secret in _VALUES:
            value = secret.sub(_hide, value)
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
