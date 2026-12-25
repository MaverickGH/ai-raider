"""Masking of known secret values in everything a run writes or shows to a model.

The registry holds the values themselves (passwords, one-time codes, session cookies,
tokens), so it can find them in any text no matter who put them there. It knows the usual
encodings of a value: URL-encoding, base64 (also as a part of a longer base64 string),
hex, JSON and HTML escapes. It cannot find a value that was transformed in another way,
for example reversed, hashed or split over two lines.

This module uses only the standard library: logging and the report writers import it.
"""

from __future__ import annotations

import base64
import json
import re
import threading
from dataclasses import dataclass
from typing import Any


#: Shorter values also occur in ordinary text, so they cannot be masked reliably.
MIN_SECRET_LENGTH = 4

_MIN_BASE64_CORE = 5
_FIELD_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,40}")
_HTML_NAMES = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;"}
_JSON_ESCAPES = {"\n": "n", "\r": "r", "\t": "t", "\b": "b", "\f": "f"}


@dataclass(frozen=True)
class _Entry:
    value: str
    marker: str
    #: Text that must be present before the slower pattern is worth running.
    probe: str
    pattern: re.Pattern[str]
    literals: tuple[str, ...]

    def apply(self, text: str) -> str:
        if self.probe in text:
            text = self.pattern.sub(lambda _match: self.marker, text)
        for literal in self.literals:
            if literal in text:
                text = text.replace(literal, self.marker)
        return text


def _percent(char: str) -> str:
    return "".join(f"%{byte:02X}" for byte in char.encode("utf-8", "surrogatepass"))


def _char_pattern(char: str) -> str:
    """Every way one special character is commonly written inside encoded text."""
    if char.isascii() and char.isalnum():
        return char
    units = char.encode("utf-16-be", "surrogatepass")
    escaped = "".join(rf"\\+u{units[index : index + 2].hex()}" for index in range(0, len(units), 2))
    options = [
        # JSON escapes quotes, slashes and backslashes, once per level of nesting.
        rf"\\*{re.escape(char)}",
        f"(?i:{_percent(char)})",
        f"(?i:{escaped})",
        f"&#0*{ord(char)};",
        f"(?i:&#x0*{ord(char):x};)",
    ]
    if char == " ":
        options.append(r"\+")
    if char in _HTML_NAMES:
        options.append(_HTML_NAMES[char])
    if char in _JSON_ESCAPES:
        options.append(rf"\\+{_JSON_ESCAPES[char]}")
    return f"(?:{'|'.join(options)})"


def _base64_forms(raw: bytes) -> set[str]:
    """The value encoded alone, and its stable part inside a longer encoded string."""
    forms: set[str] = set()
    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        whole = encode(raw).decode("ascii")
        forms |= {whole, whole.rstrip("=")}
        for shift in range(3):
            encoded = encode(b"\0" * shift + raw).decode("ascii").rstrip("=")
            start = (shift * 8 + 5) // 6
            end = (shift + len(raw)) * 8 // 6
            forms.add(encoded[start:end])
    return {form for form in forms if len(form) >= _MIN_BASE64_CORE}


def _build_entry(value: str, label: str, *, code: bool) -> _Entry:
    raw = value.encode("utf-8", "surrogatepass")
    body = "".join(_char_pattern(char) for char in value)
    if code:
        body = rf"(?<!\d){body}(?!\d)"
    literals = _base64_forms(raw)
    literals |= {raw.hex(), raw.hex().upper()}
    fully_encoded = "".join(_percent(char) for char in value)
    literals |= {fully_encoded, fully_encoded.lower()}
    marker = f"[REDACTED:{label}]" if label and value not in label else "[REDACTED]"
    return _Entry(
        value=value,
        marker=marker,
        probe=max(re.split(r"[^A-Za-z0-9]+", value), key=len),
        pattern=re.compile(body),
        literals=tuple(sorted(literals, key=len, reverse=True)),
    )


class Redactor:
    """Thread-safe registry of secret values."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: tuple[_Entry, ...] = ()

    def __bool__(self) -> bool:
        return bool(self._entries)

    def add(self, value: str, label: str = "", *, code: bool = False) -> None:
        """Mask ``value`` from now on. ``code`` is for short numbers such as a TOTP."""
        if len(value) < MIN_SECRET_LENGTH:
            return
        with self._lock:
            if any(entry.value == value for entry in self._entries):
                return
            entry = _build_entry(value, label, code=code)
            # Longest first, so a secret that contains another one is masked whole.
            self._entries = tuple(
                sorted((*self._entries, entry), key=lambda item: len(item.value), reverse=True)
            )

    def clear(self) -> None:
        with self._lock:
            self._entries = ()

    def redact(self, text: str) -> str:
        for entry in self._entries:
            text = entry.apply(text)
        return text

    def redact_data(self, value: Any) -> Any:
        """``value`` with every string in it masked; containers are copied."""
        if not self._entries:
            return value
        if isinstance(value, str):
            return self.redact(value)
        if isinstance(value, dict):
            return {self._redact_key(key): self.redact_data(item) for key, item in value.items()}
        if type(value) in (list, tuple):
            return type(value)(self.redact_data(item) for item in value)
        # Structured tool output of the agents SDK.
        text = getattr(value, "text", None)
        copy = getattr(value, "model_copy", None)
        if isinstance(text, str) and callable(copy):
            return copy(update={"text": self.redact(text)})
        return value

    def redact_bytes(self, content: bytes) -> bytes | None:
        """Mask file content; ``None`` for a binary file that holds a secret.

        Replacing text inside a binary file would only damage it, and a patch stores such
        files compressed, where nobody could see the secret. The caller leaves them out.
        """
        if not self._entries:
            return content
        text = content.decode("utf-8", "surrogateescape")
        masked = self.redact(text)
        if b"\0" not in content:
            return masked.encode("utf-8", "surrogateescape")
        # Without the zero bytes, UTF-16 and UTF-32 text reads like ASCII.
        plain = text.replace("\0", "")
        return content if masked == text and self.redact(plain) == plain else None

    def _redact_key(self, key: Any) -> Any:
        # A password such as "status" must not rename the fields of a report.
        if not isinstance(key, str) or _FIELD_NAME.fullmatch(key):
            return key
        return self.redact(key)

    def redact_json(self, text: str) -> str:
        """Mask a serialized JSON document without damaging its structure."""
        if not self._entries or self.redact(text) == text:
            return text
        try:
            document = json.loads(text)
        except ValueError:
            return self.redact(text)
        return json.dumps(self.redact_data(document), ensure_ascii=False, indent=2)


_active = Redactor()


def add_secret(value: str, label: str = "", *, code: bool = False) -> None:
    _active.add(value, label, code=code)


def clear_secrets() -> None:
    _active.clear()


def redact(text: str) -> str:
    return _active.redact(text)


def redact_data(value: Any) -> Any:
    return _active.redact_data(value)


def redact_bytes(content: bytes) -> bytes | None:
    return _active.redact_bytes(content)


def redact_file_text(name: str, text: str) -> str:
    """Mask the text of a file about to be written, by its file name."""
    if name.endswith((".json", ".sarif")):
        return _active.redact_json(text)
    return _active.redact(text)
