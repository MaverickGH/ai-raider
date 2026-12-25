"""Structured ground truth: what a target is known to contain, and on what evidence."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import yaml

from benchmarks.harness.common import BENCH_ROOT, BenchError, load_yaml, sha256_text


if TYPE_CHECKING:
    from pathlib import Path


# Who confirmed which file. Apart from the ground truth, so that a confirmation does
# not change the suite digest of runs that are already stored.
CONFIRMATIONS = BENCH_ROOT / "truth-confirmations.yaml"
SEVERITIES = ("critical", "high", "medium", "low", "info")
# present: the vulnerability is in this target.
# patched: it was fixed in this target, so reporting it is a confirmed false positive.
STATES = ("present", "patched")
_CWE_RE = re.compile(r"^CWE-\d+$")


@dataclass(frozen=True)
class Entry:
    """One known vulnerability.

    ``cwe``, ``endpoints`` and ``parameters`` list the accepted alternatives.
    Empty ``endpoints`` or ``parameters`` means the field does not apply, for
    example a weak JWT signing key, which has no single endpoint.
    """

    id: str
    title: str
    cwe: tuple[str, ...]
    endpoints: tuple[str, ...]
    parameters: tuple[str, ...]
    severity: str
    evidence: str
    method: str | None = None
    state: str = "present"


@dataclass(frozen=True)
class GroundTruth:
    entries: tuple[Entry, ...]
    complete: bool
    source: str
    # How the entries were checked, in words; shown next to every result.
    verification: str = "not stated"
    # Hash of the file, and the person who confirmed exactly this content.
    digest: str = ""
    confirmed_by: str | None = None
    confirmed_on: str | None = None

    @property
    def present(self) -> tuple[Entry, ...]:
        return tuple(e for e in self.entries if e.state == "present")

    @property
    def patched(self) -> tuple[Entry, ...]:
        return tuple(e for e in self.entries if e.state == "patched")


def _strings(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        return (raw,)
    return tuple(str(item) for item in raw)


def _entry(raw: Any, where: str) -> Entry:
    if not isinstance(raw, dict):
        raise BenchError(f"{where}: entry is not a mapping")
    unknown = set(raw) - set(Entry.__dataclass_fields__)
    if unknown:
        raise BenchError(f"{where}: unknown fields {sorted(unknown)}")
    missing = [f for f in ("id", "title", "cwe", "severity", "evidence") if not raw.get(f)]
    if missing:
        raise BenchError(f"{where}: missing {missing} in {raw.get('id', '?')}")
    entry = Entry(
        id=str(raw["id"]),
        title=str(raw["title"]),
        cwe=_strings(raw["cwe"]),
        endpoints=_strings(raw.get("endpoints")),
        parameters=_strings(raw.get("parameters")),
        severity=str(raw["severity"]),
        evidence=str(raw["evidence"]),
        method=str(raw["method"]).upper() if raw.get("method") else None,
        state=str(raw.get("state", "present")),
    )
    if entry.severity not in SEVERITIES:
        raise BenchError(f"{where}: {entry.id}: severity must be one of {SEVERITIES}")
    if entry.state not in STATES:
        raise BenchError(f"{where}: {entry.id}: state must be one of {STATES}")
    if not all(_CWE_RE.match(c) for c in entry.cwe):
        raise BenchError(f"{where}: {entry.id}: bad CWE in {entry.cwe}")
    return entry


def confirmation_key(path: Path) -> str:
    resolved = path.resolve()
    return str(resolved.relative_to(BENCH_ROOT) if resolved.is_relative_to(BENCH_ROOT) else path)


def _confirmation(path: Path, digest: str) -> tuple[str | None, str | None]:
    """The recorded person and date, unless the file changed since then."""
    try:
        raw = load_yaml(CONFIRMATIONS.read_text(encoding="utf-8")) or {}
    except FileNotFoundError:
        return None, None
    except (OSError, yaml.YAMLError) as exc:
        raise BenchError(f"cannot read {CONFIRMATIONS}: {exc}") from exc
    if not isinstance(raw, dict):
        raise BenchError(f"{CONFIRMATIONS}: expected ground-truth file -> confirmation")
    item = raw.get(confirmation_key(path))
    if item is None:
        return None, None
    if not isinstance(item, dict) or not all(item.get(k) for k in ("by", "date", "sha256")):
        raise BenchError(f"{CONFIRMATIONS}: {path.name} needs 'by', 'date' and 'sha256'")
    if item["sha256"] != digest:
        return None, None
    return str(item["by"]), str(item["date"])


def load_ground_truth(path: Path) -> GroundTruth:
    try:
        text = path.read_text(encoding="utf-8")
        raw = load_yaml(text)
    except (OSError, yaml.YAMLError) as exc:
        raise BenchError(f"cannot read ground truth {path}: {exc}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("entries"), list):
        raise BenchError(f"{path}: expected a mapping with an 'entries' list")
    entries = tuple(_entry(item, path.name) for item in raw["entries"])
    ids = [e.id for e in entries]
    if len(ids) != len(set(ids)):
        raise BenchError(f"{path}: duplicate entry ids")
    verification = raw.get("verification")
    if not isinstance(verification, str) or not verification.strip():
        raise BenchError(f"{path}: 'verification' must say how the entries were checked")
    digest = sha256_text(text)
    by, on = _confirmation(path, digest)
    return GroundTruth(
        entries,
        complete=bool(raw.get("complete", False)),
        source=str(raw.get("source", "")),
        verification=verification.strip(),
        digest=digest,
        confirmed_by=by,
        confirmed_on=on,
    )
