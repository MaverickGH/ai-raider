"""Masking of known secret values in everything a run writes or shows to a model.

The registry holds the values themselves (passwords, one-time codes, session cookies,
tokens), so it can find them in any text no matter who put them there. It knows the usual
encodings of a value: URL-encoding, base64 (also as a part of a longer base64 string),
hex, JSON, HTML and shell escapes, also applied several times. It cannot find a value that
was transformed in another way, for example reversed, hashed or split over two lines.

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
#: Shorter numbers are usually counts or line numbers, which a report must keep.
_MIN_NUMBER = 6
#: From this length on, a mixed value is specific enough to look for it in lower case too.
_MIN_SPECIFIC = 12
#: Repeated escapes are followed up to this number. Without a limit, a long run of them
#: takes a time that grows with its square.
_DEEP = "{0,64}"
#: A complete time as this program writes it. It holds no secret, but a code can be in it.
_OWN_TIME = re.compile(
    r"\d{4}-\d\d-\d\d(?:T\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)| \d\d:\d\d:\d\d UTC)"
)
#: Longer values are cookies and tokens. The target chooses them, and patterns for escapes
#: that were URL-encoded afterwards would make preparing 5,000 characters take seconds.
_MAX_TYPED = 256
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


def _specific(value: str) -> bool:
    return len(value) >= _MIN_SPECIFIC and any(not char.isalpha() for char in value)


def _escape_char(char: str, encoded: bool) -> str:
    """A character of an escape sequence, as it is or URL-encoded together with the text."""
    if not encoded:
        return re.escape(char)
    return f"(?:{re.escape(char)}|(?i:%(?:25){_DEEP}{ord(char):02x}))"


def _char_pattern(char: str, *, encoded_escapes: bool = True) -> str:
    """Every way one special character is commonly written inside encoded text."""
    if char.isascii() and char.isalnum():
        return char
    units = char.encode("utf-16-be", "surrogatepass")
    back, ampersand, hash_, end = (_escape_char(part, encoded_escapes) for part in "\\&#;")
    entity = f"{ampersand}(?:amp{end}){_DEEP}"
    codes = [units[index : index + 2].hex() for index in range(0, len(units), 2)]
    escaped = "".join(f"{back}{{1,64}}u{code}" for code in codes)
    options = [
        # JSON escapes quotes, slashes and backslashes, once per level of nesting. Text that
        # was escaped can then be URL-encoded: %26, and %2526 when that happened twice.
        f"{back}{_DEEP}(?:{re.escape(char)}|(?i:{_percent(char).replace('%', f'%(?:25){_DEEP}')}))",
        f"(?i:{escaped})",
        # &#39; and &amp;#39;
        f"{entity}{hash_}0{_DEEP}{ord(char)}{end}",
        f"(?i:{entity}{hash_}x0{_DEEP}{ord(char):x}{end})",
    ]
    if char == " ":
        options.append(r"\+")
    if char in _HTML_NAMES:
        options.append(f"{entity}{_HTML_NAMES[char][1:-1]}{end}")
    if char == "'":
        # How a shell writes a quote inside a quoted string.
        options[:0] = [
            "".join(_escape_char(part, encoded_escapes) for part in quote)
            for quote in ("'\\''", "'\"'\"'")
        ]
    if char in _JSON_ESCAPES:
        options.append(f"{back}{{1,64}}{_JSON_ESCAPES[char]}")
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
    short = len(value) <= _MAX_TYPED
    body = "".join(_char_pattern(char, encoded_escapes=short) for char in value)
    if code:
        body = rf"(?<!\d){body}(?!\d)"
    literals = _base64_forms(raw)
    literals |= {raw.hex(), raw.hex().upper()}
    fully_encoded = "".join(_percent(char) for char in value)
    literals |= {fully_encoded, fully_encoded.lower()}
    if _specific(value):
        literals |= {value.lower(), value.upper()}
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

    def redact_cut(self, text: str) -> str:
        """Mask a text that was cut at its end, where only the start of a secret may be left."""
        text = self.redact(text)
        for entry in self._entries:
            for form in (entry.value, *entry.literals):
                longest = min(len(form) - 1, len(text))
                for size in range(longest, MIN_SECRET_LENGTH - 1, -1):
                    if text.endswith(form[:size]):
                        return f"{text[:-size]}{entry.marker}"
        return text

    def redact_data(self, value: Any) -> Any:
        """``value`` with every string in it masked; containers are copied."""
        if not self._entries:
            return value
        if isinstance(value, str):
            return value if _OWN_TIME.fullmatch(value) else self.redact(value)
        if isinstance(value, int | float) and not isinstance(value, bool):
            return self._redact_number(value)
        if isinstance(value, dict):
            return {self._redact_key(key): self.redact_data(item) for key, item in value.items()}
        if type(value) in (list, tuple):
            return type(value)(self.redact_data(item) for item in value)
        return self._redact_output(value)

    def _redact_output(self, value: Any) -> Any:
        """Structured tool output of the agents SDK; anything else is returned as it is."""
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
        if not isinstance(key, str):
            return key
        if _FIELD_NAME.fullmatch(key) and not (self._is_secret(key) and _specific(key)):
            # A password such as "status" must not rename the fields of a report.
            return key
        return self.redact(key)

    def _is_secret(self, text: str) -> bool:
        return any(entry.value == text for entry in self._entries)

    def _redact_number(self, number: float) -> Any:
        """A secret of digits only, which JSON may hold as a number."""
        text = str(number)
        long_enough = len(text) >= _MIN_NUMBER
        return self.redact(text) if long_enough and self._is_secret(text) else number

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


def redact_cut(text: str) -> str:
    return _active.redact_cut(text)


def redact_data(value: Any) -> Any:
    return _active.redact_data(value)


def redact_bytes(content: bytes) -> bytes | None:
    return _active.redact_bytes(content)


def redact_file_text(name: str, text: str) -> str:
    """Mask the text of a file about to be written, by its file name."""
    if name.endswith((".json", ".sarif")):
        return _active.redact_json(text)
    return _active.redact(text)
