"""The tester's sign-off: who reviewed a run, what they decided, and what they looked at.

``signoff.json`` names a person, records a review state for every finding, and lists the
SHA-256 of each file of the run. Comparing those hashes later shows that something changed.

This is an integrity record, not a signature. It proves neither who wrote it nor when:
anyone who can write to the run directory can replace the files and the record together.
Keeping the printed digest of the record somewhere else closes part of that gap, and a
real signature over it (for example with GPG or a document signing service) closes the rest.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any

from airaider.audit.log import AUDIT_LOG_NAME, verify_audit_log
from airaider.audit.log import RUN_RECORD_KEY as AUDIT_RUN_RECORD_KEY
from airaider.core.paths import RUN_RECORD_FILENAME
from airaider.report.fingerprint import identify_all
from airaider.report.writer import atomic_write_text


if TYPE_CHECKING:
    from airaider.report.lifecycle import RunFiles


SIGNOFF_FILENAME = "signoff.json"
SIGNOFF_VERSION = 1

CONFIRMED = "confirmed"
REJECTED = "rejected"
NOT_REVIEWED = "not_reviewed"
REVIEW_STATES = (CONFIRMED, REJECTED, NOT_REVIEWED)

# How a report describes the sign-off.
UNSIGNED = "unsigned"
SIGNED = "signed"
CHANGED = "changed"

#: What the tester reviews. The reports are derived from it and are hashed separately,
#: because they are rendered again to show the sign-off.
_EVIDENCE = (
    RUN_RECORD_FILENAME,
    "vulnerabilities.json",
    "vulnerabilities.csv",
    "coverage.json",
    "retest.json",
    "retest_findings.json",
    "findings.sarif",
    "report_branding.json",
)
_EVIDENCE_DIR = "vulnerabilities"
_REPORTS = ("penetration_test_report.md", "report.html")
_REQUIRED_TEXT = ("signed_at", "record_sha256")
_MAX_BYTES = 50_000_000


class SignoffError(ValueError):
    """The run cannot be signed, or its sign-off record cannot be read."""


def _sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _hash_files(run_dir: Path, names: list[str]) -> list[dict[str, Any]]:
    artifacts: list[dict[str, Any]] = []
    for name in names:
        path = run_dir / name
        if path.is_symlink():
            raise SignoffError(f"{name} is a symbolic link; a run directory holds plain files")
        if path.is_file():
            artifacts.append({"path": name, "sha256": _sha256(path), "size": path.stat().st_size})
    return artifacts


def _evidence_names(run_dir: Path) -> list[str]:
    cards = run_dir / _EVIDENCE_DIR
    if cards.is_symlink():
        raise SignoffError(f"{_EVIDENCE_DIR} is a symbolic link; a run directory holds plain files")
    names = sorted(p.name for p in cards.iterdir()) if cards.is_dir() else []
    return [*_EVIDENCE, *(f"{_EVIDENCE_DIR}/{name}" for name in names)]


def _seal_audit_log(run: RunFiles) -> dict[str, Any] | None:
    """The end of the run's audit log, or ``None`` for a run without one.

    An entry of its own rather than one more evidence file: records signed before this
    existed do not have it, and must stay valid.
    """
    path = run.path / AUDIT_LOG_NAME
    recorded = run.record.get(AUDIT_RUN_RECORD_KEY)
    if recorded is None and not path.exists() and not path.is_symlink():
        return None
    if path.is_symlink():
        raise SignoffError(
            f"{AUDIT_LOG_NAME} is a symbolic link; a run directory holds plain files"
        )
    found = verify_audit_log(path, recorded)
    if found.problems:
        raise SignoffError(
            f"the audit log was changed after the run ({found.problems[0]}); see "
            f"'ai-raider audit verify {run.name}'"
        )
    return {
        "file": AUDIT_LOG_NAME,
        "entries": found.entries,
        "final_hash": found.final_hash,
        "status": found.status,
        "sha256": _sha256(path),
    }


def _audit_log_changes(run_dir: Path, document: dict[str, Any]) -> list[str]:
    sealed = document.get(AUDIT_RUN_RECORD_KEY)
    if sealed is None:
        return []
    path = run_dir / AUDIT_LOG_NAME
    if path.is_symlink() or not path.is_file():
        return [f"{AUDIT_LOG_NAME}: missing"]
    return [] if _sha256(path) == sealed["sha256"] else [f"{AUDIT_LOG_NAME}: changed"]


def _digest(document: dict[str, Any]) -> str:
    content = {key: value for key, value in document.items() if key != "record_sha256"}
    canonical = json.dumps(content, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8", errors="surrogatepass")).hexdigest()


def _write(run_dir: Path, document: dict[str, Any]) -> None:
    document["record_sha256"] = _digest(document)
    text = json.dumps(document, ensure_ascii=False, indent=2) + "\n"
    atomic_write_text(run_dir / SIGNOFF_FILENAME, text)


def create_signoff(
    run: RunFiles,
    *,
    tester: dict[str, str],
    reviews: dict[str, str],
    statement: str = "",
    tool_version: str | None = None,
    replaces: dict[str, Any] | None = None,
    replaces_damaged: str | None = None,
) -> dict[str, Any]:
    """Record the review of *run* and the hashes of its evidence.

    ``replaces`` is the earlier record, or ``replaces_damaged`` the SHA-256 of one that
    could not be read. ``reviews`` maps finding ids to a state; every finding it does not
    name is recorded as not reviewed. Call :func:`seal_reports` after the reports are
    rendered again.
    """
    known = {finding["id"] for finding in run.findings}
    if unknown := sorted(set(reviews) - known):
        raise SignoffError(f"Run {run.name} has no finding {', '.join(unknown)}")
    identities = identify_all(run.findings)
    document: dict[str, Any] = {
        "schema_version": SIGNOFF_VERSION,
        "run_id": run.record.get("run_id"),
        "run_name": run.name,
        "signed_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "tester": tester,
        "statement": statement,
        "tool_version": tool_version,
        "findings": [
            {
                "id": finding["id"],
                "fingerprint": identity.fingerprint,
                "title": str(finding.get("title") or ""),
                "severity": str(finding.get("severity") or ""),
                "review": reviews.get(finding["id"], NOT_REVIEWED),
            }
            for finding, identity in zip(run.findings, identities, strict=True)
        ],
        "evidence": _hash_files(run.path, _evidence_names(run.path)),
        "reports": [],
    }
    if sealed := _seal_audit_log(run):
        document[AUDIT_RUN_RECORD_KEY] = sealed
    if replaces:
        document["replaces"] = {
            "signed_at": replaces["signed_at"],
            "tester": replaces["tester"],
            "record_sha256": replaces["record_sha256"],
        }
    elif replaces_damaged:
        document["replaces"] = {"unreadable_file_sha256": replaces_damaged}
    _write(run.path, document)
    return document


def seal_reports(run_dir: Path, document: dict[str, Any]) -> dict[str, Any]:
    """Add the hashes of the rendered reports and finish the record."""
    document["reports"] = _hash_files(run_dir, list(_REPORTS))
    _write(run_dir, document)
    return document


def _check_artifacts(raw: Any, key: str) -> None:
    if not isinstance(raw, list):
        raise SignoffError(f"{SIGNOFF_FILENAME}: {key} must be a list")
    for item in raw:
        name = item.get("path") if isinstance(item, dict) else None
        if not isinstance(name, str) or not isinstance(item.get("sha256"), str):
            raise SignoffError(f"{SIGNOFF_FILENAME}: {key} has a malformed entry")
        parts = PurePosixPath(name).parts
        if not parts or name.startswith("/") or "\\" in name or ".." in parts:
            raise SignoffError(f"{SIGNOFF_FILENAME}: {key} names a path outside the run")


def load_signoff(run_dir: Path) -> dict[str, Any] | None:
    """Read and validate the sign-off, or ``None`` when the run is not signed."""
    path = run_dir / SIGNOFF_FILENAME
    if not path.exists() and not path.is_symlink():
        return None
    try:
        if path.is_symlink() or path.stat().st_size > _MAX_BYTES:
            raise SignoffError(f"{path} is not a plain sign-off record")
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        if isinstance(exc, SignoffError):
            raise
        raise SignoffError(f"Cannot read {path}: {exc}") from exc
    if not isinstance(document, dict) or document.get("schema_version") != SIGNOFF_VERSION:
        raise SignoffError(f"{path} is not a sign-off record of version {SIGNOFF_VERSION}")
    tester = document.get("tester")
    if not isinstance(tester, dict) or not isinstance(tester.get("name"), str):
        raise SignoffError(f"{path} does not name a tester")
    if not all(isinstance(document.get(key), str) for key in _REQUIRED_TEXT):
        raise SignoffError(f"{path} is incomplete")
    findings = document.get("findings")
    if not isinstance(findings, list) or not all(
        isinstance(item, dict) and item.get("review") in REVIEW_STATES and "id" in item
        for item in findings
    ):
        raise SignoffError(f"{path} has a malformed list of findings")
    _check_artifacts(document.get("evidence"), "evidence")
    _check_artifacts(document.get("reports"), "reports")
    sealed = document.get(AUDIT_RUN_RECORD_KEY)
    if sealed is not None and not (
        isinstance(sealed, dict)
        and all(isinstance(sealed.get(key), str) for key in ("final_hash", "sha256"))
    ):
        raise SignoffError(f"{path} has a malformed audit log entry")
    return document


def _differences(run_dir: Path, recorded: list[dict[str, Any]], names: list[str]) -> list[str]:
    try:
        present = {item["path"]: item["sha256"] for item in _hash_files(run_dir, names)}
    except SignoffError as exc:
        return [str(exc)]
    signed = {item["path"]: item["sha256"] for item in recorded}
    problems = [f"{name}: missing" for name in signed if name not in present]
    problems += [
        f"{name}: changed" for name in signed if name in present and present[name] != signed[name]
    ]
    problems += [f"{name}: added after the sign-off" for name in present if name not in signed]
    return sorted(problems)


def evidence_changes(run_dir: Path, document: dict[str, Any]) -> list[str]:
    """What differs from the reviewed evidence, including edits to the record itself."""
    problems = []
    if _digest(document) != document["record_sha256"]:
        problems.append(f"{SIGNOFF_FILENAME}: changed")
    problems += _differences(run_dir, document["evidence"], _evidence_names(run_dir))
    return problems + _audit_log_changes(run_dir, document)


def verify_signoff(run_dir: Path, document: dict[str, Any]) -> list[str]:
    """Every difference between the run directory and the sign-off, empty when intact."""
    return evidence_changes(run_dir, document) + _differences(
        run_dir, document["reports"], list(_REPORTS)
    )


def signoff_view(run_dir: Path) -> tuple[str, dict[str, Any] | None]:
    """``(state, record)`` for a report. An unreadable record never counts as signed."""
    try:
        document = load_signoff(run_dir)
        if document is None:
            return UNSIGNED, None
        return (CHANGED if evidence_changes(run_dir, document) else SIGNED), document
    except (SignoffError, OSError):
        return CHANGED, None


def review_of(document: dict[str, Any] | None, finding_id: Any) -> str:
    for item in (document or {}).get("findings", []):
        if item["id"] == finding_id:
            return str(item["review"])
    return NOT_REVIEWED


__all__ = [
    "CHANGED",
    "CONFIRMED",
    "NOT_REVIEWED",
    "REJECTED",
    "REVIEW_STATES",
    "SIGNED",
    "SIGNOFF_FILENAME",
    "UNSIGNED",
    "SignoffError",
    "create_signoff",
    "evidence_changes",
    "load_signoff",
    "review_of",
    "seal_reports",
    "signoff_view",
    "verify_signoff",
]
