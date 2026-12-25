"""The triage file: human decisions about findings, kept under version control.

``.ai-raider/triage.yaml`` holds one entry per decision::

    version: 1
    findings:
      - fingerprint: air1-0f3c...
        state: accepted_risk
        reason: Internal tool, removed in Q2
        author: Dana
        date: '2026-12-25'
        expires: '2027-03-31'
        title: SQL injection in /search
        match: {kind: route, weakness: CWE-89, ...}

``match`` is the readable form of the fingerprint, and the two must agree, so a
reviewer of a pull request can trust what they read. Loading is strict: a file that
suppresses findings must never be half understood, so any mistake raises
:class:`TriageError` and stops the run.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import yaml

from airaider.core.run_files import read_text
from airaider.report.fingerprint import FINGERPRINT_RE, Identity
from airaider.report.writer import atomic_write_text


TRIAGE_ENV = "AIRAIDER_TRIAGE_FILE"
DEFAULT_TRIAGE_PATH = Path(".ai-raider") / "triage.yaml"
TRIAGE_VERSION = 1

OPEN = "open"
FALSE_POSITIVE = "false_positive"
ACCEPTED_RISK = "accepted_risk"
FIXED = "fixed"
STATES = (OPEN, FALSE_POSITIVE, ACCEPTED_RISK, FIXED)

MAX_FILE_BYTES = 5_000_000
_REQUIRED = ("fingerprint", "state", "reason", "author", "date", "match")
_OPTIONAL_TEXT = ("title", "severity", "run", "run_started")

_HEADER = """\
# AI-Raider triage decisions. Commit this file and review its changes like code:
# false_positive and unexpired accepted_risk entries stop findings from failing a scan.
# Managed by `ai-raider findings triage`, which rewrites the file and drops comments.
"""


class TriageError(ValueError):
    """The triage file cannot be trusted as written."""


@dataclass(frozen=True)
class TriageEntry:
    fingerprint: str
    state: str
    reason: str
    author: str
    decided: date
    identity: Identity
    expires: date | None = None
    title: str = ""
    severity: str = ""
    run: str = ""
    run_started: str = ""

    def expired(self, today: date | None = None) -> bool:
        """An acceptance holds through its expiry day (UTC)."""
        return self.expires is not None and (today or utc_today()) > self.expires

    def suppresses(self, today: date | None = None) -> bool:
        if self.state == FALSE_POSITIVE:
            return True
        return self.state == ACCEPTED_RISK and not self.expired(today)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "fingerprint": self.fingerprint,
            "state": self.state,
            "reason": self.reason,
            "author": self.author,
            "date": self.decided.isoformat(),
        }
        if self.expires:
            data["expires"] = self.expires.isoformat()
        for key in _OPTIONAL_TEXT:
            if value := getattr(self, key):
                data[key] = value
        data["match"] = self.identity.to_dict()
        return data


@dataclass
class TriageStore:
    path: Path
    entries: list[TriageEntry] = field(default_factory=list)

    def put(self, entry: TriageEntry) -> None:
        """Add a decision, replacing an earlier one for the same fingerprint."""
        for index, existing in enumerate(self.entries):
            if existing.fingerprint == entry.fingerprint:
                self.entries[index] = entry
                return
        self.entries.append(entry)

    def save(self) -> None:
        _refuse_linked_directory(self.path)
        document = {
            "version": TRIAGE_VERSION,
            "findings": [entry.to_dict() for entry in self.entries],
        }
        text = yaml.safe_dump(document, sort_keys=False, allow_unicode=True, width=100)
        atomic_write_text(self.path, _HEADER + text)


def utc_today() -> date:
    return datetime.now(UTC).date()


def parse_date(value: Any) -> date:
    """Accept a YAML date or an ISO ``YYYY-MM-DD`` string."""
    if isinstance(value, datetime):
        raise TypeError("must be a date without a time")
    if isinstance(value, date):
        return value
    if isinstance(value, str) and len(value.strip()) == 10:
        return date.fromisoformat(value.strip())
    raise ValueError("must be a date in the form YYYY-MM-DD")


def resolve_triage_path(explicit: str | None = None) -> tuple[Path, bool]:
    """Return ``(path, named)``: the flag, else the environment, else the default."""
    named = (explicit or os.environ.get(TRIAGE_ENV) or "").strip()
    if named:
        return Path(named).expanduser(), True
    return Path.cwd() / DEFAULT_TRIAGE_PATH, False


def _text_field(raw: dict[str, Any], key: str) -> str:
    value = raw.get(key)
    if not isinstance(value, str) or not value.strip():
        raise TriageError(f"{key} must be a non-empty string")
    return value.strip()


def _date_field(raw: dict[str, Any], key: str) -> date:
    try:
        return parse_date(raw.get(key))
    except (TypeError, ValueError):
        raise TriageError(f"{key} must be a date in the form YYYY-MM-DD") from None


def _parse_entry(raw: Any) -> TriageEntry:
    if not isinstance(raw, dict):
        raise TriageError("must be a mapping")
    unknown = sorted(str(key) for key in raw if key not in (*_REQUIRED, "expires", *_OPTIONAL_TEXT))
    if unknown:
        raise TriageError(f"unknown fields: {', '.join(unknown)}")
    missing = [key for key in _REQUIRED if key not in raw]
    if missing:
        raise TriageError(f"missing fields: {', '.join(missing)}")

    fingerprint = _text_field(raw, "fingerprint")
    if not FINGERPRINT_RE.match(fingerprint):
        raise TriageError("fingerprint is not in the form air1-<32 hex digits>")
    try:
        identity = Identity.from_dict(raw["match"])
    except ValueError as exc:
        raise TriageError(f"match {exc}") from None
    if identity.fingerprint != fingerprint:
        raise TriageError(
            "match does not describe this fingerprint; re-create the entry with "
            "`ai-raider findings triage` instead of editing it by hand"
        )

    state = raw["state"]
    if state not in STATES:
        raise TriageError(f"state must be one of: {', '.join(STATES)}")
    if state == ACCEPTED_RISK and raw.get("expires") is None:
        raise TriageError("accepted_risk needs an expires date")
    if state != ACCEPTED_RISK and raw.get("expires") is not None:
        raise TriageError("expires is only valid for accepted_risk")
    return TriageEntry(
        fingerprint=fingerprint,
        state=state,
        reason=_text_field(raw, "reason"),
        author=_text_field(raw, "author"),
        decided=_date_field(raw, "date"),
        identity=identity,
        expires=_date_field(raw, "expires") if state == ACCEPTED_RISK else None,
        **{
            key: _text_field(raw, key)
            for key in ("title", "severity", "run", "run_started")
            if key in raw
        },
    )


def _refuse_linked_directory(path: Path) -> None:
    """Agents can write in a scanned checkout, so ``.ai-raider`` there may be their link."""
    if path.parent.name == Path(DEFAULT_TRIAGE_PATH).parent.name and path.parent.is_symlink():
        raise TriageError(f"{path.parent} is a symbolic link; triage decisions are not kept there")


def load_triage(path: Path) -> TriageStore:
    """Read and fully validate a triage file."""
    try:
        _refuse_linked_directory(path)
        if path.stat().st_size > MAX_FILE_BYTES:
            raise TriageError(f"Triage file {path} is too large")
        text = read_text(path)
    except (OSError, UnicodeDecodeError) as exc:
        raise TriageError(f"Cannot read triage file {path}: {exc}") from exc
    return parse_triage(text, path)


def parse_triage(text: str, path: Path) -> TriageStore:
    """Fully validate the text of a triage file; *path* names it in messages."""
    try:
        document = yaml.safe_load(text)
    except (yaml.YAMLError, RecursionError, ValueError) as exc:
        raise TriageError(f"Cannot read triage file {path}: {exc}") from exc
    if not isinstance(document, dict) or set(document) - {"version", "findings"}:
        raise TriageError(f"Triage file {path} must contain only 'version' and 'findings'")
    if type(document.get("version")) is not int or document["version"] != TRIAGE_VERSION:
        raise TriageError(f"Triage file {path} must declare version: {TRIAGE_VERSION}")
    raw_entries = document.get("findings")
    if raw_entries is None:
        raw_entries = []
    if not isinstance(raw_entries, list):
        raise TriageError(f"Triage file {path}: findings must be a list")

    store = TriageStore(path)
    seen: set[str] = set()
    for index, raw in enumerate(raw_entries, start=1):
        try:
            entry = _parse_entry(raw)
        except TriageError as exc:
            raise TriageError(f"Triage file {path}, entry {index}: {exc}") from None
        if entry.fingerprint in seen:
            raise TriageError(f"Triage file {path}, entry {index}: duplicate fingerprint")
        seen.add(entry.fingerprint)
        store.entries.append(entry)
    return store


def find_triage(explicit: str | None = None) -> TriageStore | None:
    """Load the file in use, or ``None`` when the default one does not exist.

    A path the user named must exist: scanning without the decisions they asked for
    would be a silent change of outcome.
    """
    path, named = resolve_triage_path(explicit)
    if not named and not os.path.lexists(path):
        return None
    return load_triage(path)


__all__ = [
    "ACCEPTED_RISK",
    "FALSE_POSITIVE",
    "FIXED",
    "MAX_FILE_BYTES",
    "OPEN",
    "STATES",
    "TriageEntry",
    "TriageError",
    "TriageStore",
    "find_triage",
    "load_triage",
    "parse_date",
    "parse_triage",
    "resolve_triage_path",
    "utc_today",
]
