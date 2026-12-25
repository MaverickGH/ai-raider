"""Masking of credentials inside URLs, for every file of a run that people pass on.

It works on the form of a URL alone: user info, and query or fragment values whose name
says that they are secret. It needs no list of known values, so it also covers URLs that
an agent or a target came up with. Text without a URL or a query string is not touched.

A proof of concept must stay readable, so a value that is visibly an injection payload is
kept, and so is a host in front of an ``@`` (``https://trusted.example@evil.example``).

It runs after the masking of known values (:mod:`airaider.report.masking`) and leaves the
markers of that step whole, although they contain a space.

This module uses only the standard library and keeps no state.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote


MARKER = "[REDACTED]"

#: A marker of :mod:`airaider.authn.redaction`, which says whose secret it replaced.
_KNOWN = r"\[REDACTED:[^\]\n]*\]"
_KNOWN_RE = re.compile(_KNOWN)
_USERINFO_RE = re.compile(rf"(?<=://)((?:{_KNOWN}|(?!{_KNOWN})[^\s/?#<>\"`\\])+)@")
_HOST_RE = re.compile(r"(?=.{1,64}\Z)[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,10}")
# The part before "=" stops at the next "?" or "#", or many of them would take quadratic time.
_QUERY_RE = re.compile(
    rf"[?#](?:{_KNOWN}|(?!{_KNOWN})[^\s<>\"`\\?#=])*=(?:{_KNOWN}|(?!{_KNOWN})[^\s<>\"`\\])*"
)
_PAIR_RE = re.compile(r"((?:^[?#]|[&;?#])(?:amp;)?)([^=&;?#]{1,100})=([^&;#']+)")

_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SECRET_NAME_RE = re.compile(
    r"(?:^|_)(?:token|secret|password|passwd|passphrase|pwd|pass|apikey|api_key|access_key"
    r"|private_key|auth|authorization|credentials?|session|sessionid|sessid|sid|jwt|sig"
    r"|signature|otp)(?:_|$)"
)
# Whole words only, for the same reason: a search inside of a long word would start over.
_JWT_RE = re.compile(r"(?<![\w-])([\w-]{11,})\.(?=[\w-]{8})")
_PAYLOAD_RE = re.compile(r"[\s'\"<>(){}|`$\\]|\.\./")
_MIN_SECRET = 4
#: "key" also names ordinary things, so there the value has to look like a key as well.
_MIN_KEY = 16


def _is_secret(name: str, value: str) -> bool:
    value = _KNOWN_RE.sub("", value)
    if any("eyJ" in match.group(1)[:-8] for match in _JWT_RE.finditer(value)):
        return True
    if len(value) < _MIN_SECRET or value == MARKER or _PAYLOAD_RE.search(unquote(value)):
        return False
    words = re.sub(r"[^a-z0-9]+", "_", _CAMEL_RE.sub("_", unquote(name)).lower()).strip("_")
    if _SECRET_NAME_RE.search(words):
        return True
    return words == "key" and len(value) >= _MIN_KEY


def _mask_pair(match: re.Match[str]) -> str:
    start, name, value = match.groups()
    return f"{start}{name}={MARKER}" if _is_secret(name, value) else match.group()


def _mask_userinfo(match: re.Match[str]) -> str:
    user = match.group(1)
    harmless = user == "git" or (":" not in user and _HOST_RE.fullmatch(user))
    return match.group() if harmless else f"{MARKER}@"


def mask_urls(text: str) -> str:
    """*text* with the credentials in its URLs and query strings replaced by a marker."""
    if "://" in text:
        text = _USERINFO_RE.sub(_mask_userinfo, text)
    if "=" in text:
        text = _QUERY_RE.sub(lambda query: _PAIR_RE.sub(_mask_pair, query.group()), text)
    return text


def mask_data(value: Any) -> Any:
    """A copy of *value* with :func:`mask_urls` applied to every string in it."""
    if isinstance(value, str):
        return mask_urls(value)
    if isinstance(value, dict):
        return {mask_data(key): mask_data(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [mask_data(item) for item in value]
    return value


__all__ = ["MARKER", "mask_data", "mask_urls"]
