"""Text that can always be written to a file.

A model or a target can produce half of a UTF-16 pair. Python keeps it in a string, but it
cannot be encoded, so a single one used to stop every report of the run from being written.
"""

from __future__ import annotations

from typing import Any


def replace_surrogates(text: str) -> str:
    """*text* with split pairs joined and lone halves replaced by U+FFFD."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    return text


def writable(value: Any) -> Any:
    """*value* with :func:`replace_surrogates` applied to every string in it."""
    if isinstance(value, str):
        return replace_surrogates(value)
    if isinstance(value, dict):
        return {writable(key): writable(item) for key, item in value.items()}
    if isinstance(value, list):
        return [writable(item) for item in value]
    return value
