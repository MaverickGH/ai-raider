"""Retest results: did a recorded finding survive the fix?

A retest is an ordinary scan with a short list of things to check. Agents record one
verdict per finding; this module decides what the report may say about it. ``fixed`` is
the only verdict that closes work, so it is the one that has to be earned:

- the run completed, so nobody was cut off by a budget, a rate limit or a crash;
- the agent reached the target and any login it needed worked;
- it said what it tried and how it knows the feature was really exercised;
- no action that may have been part of the proof was stopped by the rules of the test.

Anything less, including silence, is ``inconclusive``. The agent's own claim is kept
beside the published verdict so that a reader can see where they differ.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from airaider.authn import clock
from airaider.core.paths import runtime_state_dir
from airaider.engagement.restrictions import HELD_BACK_KEY, HeldBack
from airaider.report.authentication import identity_failed, in_gap, session_gaps
from airaider.report.coverage_evidence import not_run_wording
from airaider.report.fingerprint import identify_all
from airaider.report.lifecycle import (
    RunFiles,
    RunFilesError,
    _read_json,
    check_findings,
    proves_absence,
)
from airaider.report.url_masking import mask_data
from airaider.report.writer import atomic_write_text


if TYPE_CHECKING:
    from pathlib import Path


RETEST_FILENAME = "retest.json"
RETEST_FINDINGS_FILENAME = "retest_findings.json"

VERDICT_FIXED = "fixed"
VERDICT_VULNERABLE = "still_vulnerable"
VERDICT_INCONCLUSIVE = "inconclusive"
VERDICTS = (VERDICT_FIXED, VERDICT_VULNERABLE, VERDICT_INCONCLUSIVE)
AUTHENTICATION = ("not_required", "succeeded", "failed")

#: Why a verdict is inconclusive. Each has a ``retest_why_<code>`` report label.
REASONS = (
    "not_retested",
    "run_incomplete",
    "target_unreachable",
    "login_failed",
    "session_gap",
    "no_proof",
    "did_not_run",
    "action_stopped",
    "out_of_scope",
    "agent_inconclusive",
)

_MAX_EVIDENCE = 20_000
_SUMMARY_KEYS = ("title", "severity", "cwe", "cve", "target", "endpoint", "method")


def _clean(value: Any, limit: int) -> str:
    return str(value or "").strip()[:limit]


def judge(  # noqa: PLR0911 - one guard per reason
    recorded: dict[str, Any] | None,
    *,
    completed: bool,
    out_of_scope: bool = False,
    login_incomplete: bool = False,
    gaps: list[dict[str, Any]] | None = None,
    stopped: bool = False,
) -> tuple[str, str]:
    """Return the publishable ``(verdict, reason code)`` for one finding.

    ``stopped`` says that an action which may belong to its test did not run.
    """
    if out_of_scope:
        return VERDICT_INCONCLUSIVE, "out_of_scope"
    if not recorded or recorded.get("verdict") not in VERDICTS:
        return VERDICT_INCONCLUSIVE, "login_failed" if login_incomplete else "not_retested"
    claimed = recorded["verdict"]
    if recorded.get("target_reached") is not True:
        return VERDICT_INCONCLUSIVE, "target_unreachable"
    if claimed == VERDICT_INCONCLUSIVE:
        failed = recorded.get("authentication") == "failed"
        return VERDICT_INCONCLUSIVE, "login_failed" if failed else "agent_inconclusive"
    if not recorded.get("evidence"):
        return VERDICT_INCONCLUSIVE, "no_proof"
    if claimed == VERDICT_VULNERABLE:
        return VERDICT_VULNERABLE, ""
    # Without its session a request is refused, which looks just like a fix.
    if login_incomplete or recorded.get("authentication") not in ("not_required", "succeeded"):
        return VERDICT_INCONCLUSIVE, "login_failed"
    if in_gap(recorded, gaps or []) is not None:
        return VERDICT_INCONCLUSIVE, "session_gap"
    if not recorded.get("control_evidence"):
        return VERDICT_INCONCLUSIVE, "no_proof"
    if any(
        not_run_wording(VERDICT_FIXED, str(recorded.get(key)))
        for key in ("evidence", "control_evidence")
    ):
        return VERDICT_INCONCLUSIVE, "did_not_run"
    if stopped:
        return VERDICT_INCONCLUSIVE, "action_stopped"
    if not completed:
        return VERDICT_INCONCLUSIVE, "run_incomplete"
    return VERDICT_FIXED, ""


@dataclass
class RetestSession:
    """The findings under retest and what has been recorded about them so far."""

    original_run: dict[str, Any]
    findings: list[dict[str, Any]]
    out_of_scope: set[str] = field(default_factory=set)
    recorded: dict[str, dict[str, Any]] = field(default_factory=dict)
    run_name: str = ""
    #: A test identity of this run did not work for all or a part of it.
    login_incomplete: bool = False
    #: Periods without a confirmed session; a fix cannot be proven in one.
    gaps: list[dict[str, Any]] = field(default_factory=list)
    #: Actions of this run that the policy or the approvals stopped.
    held_back: HeldBack = field(default_factory=HeldBack)
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @classmethod
    def plan(cls, run: RunFiles, finding_ids: list[str] | None = None) -> RetestSession:
        """Select the findings of *run* to verify again (all of them by default)."""
        if not run.findings:
            raise RunFilesError(f"Run {run.name} has no recorded findings to retest")
        known = {finding["id"]: finding for finding in run.findings}
        wanted = list(dict.fromkeys(finding_ids or known))
        if gone := [i for i in wanted if i not in known and i in run.withdrawn]:
            raise RunFilesError(
                f"Run {run.name} withdrew {', '.join(gone)} as disproved, "
                "so there is nothing to retest"
            )
        if missing := [finding_id for finding_id in wanted if finding_id not in known]:
            raise RunFilesError(
                f"Run {run.name} has no finding {', '.join(missing)}. "
                f"Recorded findings: {', '.join(known)}"
            )
        return cls(
            original_run={
                "run_name": run.name,
                "start_time": run.record.get("start_time"),
                "end_time": run.record.get("end_time"),
            },
            findings=[known[finding_id] for finding_id in wanted],
        )

    def _stopped(self, finding: dict[str, Any]) -> bool:
        return self.held_back.may_concern(
            str(finding.get("target") or ""), str(finding.get("endpoint") or "")
        )

    @property
    def testable(self) -> list[dict[str, Any]]:
        return [f for f in self.findings if f["id"] not in self.out_of_scope]

    def record(
        self,
        finding_id: str,
        *,
        verdict: str,
        evidence: str,
        control_evidence: str = "",
        target_reached: bool = False,
        authentication: str = "not_required",
        agent_name: str | None = None,
        at: float | None = None,
    ) -> dict[str, Any]:
        """Store an agent's verdict and tell it how the verdict will be published."""
        errors: list[str] = []
        valid_ids = [finding["id"] for finding in self.testable]
        if finding_id not in valid_ids:
            errors.append(f"finding_id must be one of: {', '.join(valid_ids)}")
        if verdict not in VERDICTS:
            errors.append(f"verdict must be one of: {', '.join(VERDICTS)}")
        if authentication not in AUTHENTICATION:
            errors.append(f"authentication must be one of: {', '.join(AUTHENTICATION)}")
        if not _clean(evidence, _MAX_EVIDENCE):
            errors.append("evidence cannot be empty: state what you ran and what came back")
        if verdict == VERDICT_FIXED and not _clean(control_evidence, _MAX_EVIDENCE):
            errors.append(
                "control_evidence is required for 'fixed': show that the affected feature "
                "still works and was really exercised, so a blocked or broken request is "
                "not mistaken for a fix"
            )
        if errors:
            return {"success": False, "error": "Validation failed", "errors": errors}

        entry = {
            "verdict": verdict,
            "evidence": _clean(evidence, _MAX_EVIDENCE),
            "control_evidence": _clean(control_evidence, _MAX_EVIDENCE),
            "target_reached": target_reached is True,
            "authentication": authentication,
            "date": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "at": at or clock.now(),
        }
        if agent_name:
            entry["recorded_by"] = agent_name
        with self._lock:
            previous = self.recorded.get(finding_id)
            if previous:
                history = [*previous.get("history", [])]
                history.append({k: previous.get(k) for k in ("verdict", "date", "recorded_by")})
                entry["history"] = history
            self.recorded[finding_id] = entry
        finding = next(f for f in self.testable if f["id"] == finding_id)
        published, reason = judge(entry, completed=True, stopped=self._stopped(finding))
        result: dict[str, Any] = {
            "success": True,
            "finding_id": finding_id,
            "verdict": published,
            "remaining": [i for i in valid_ids if i not in self.recorded],
        }
        if published != verdict:
            result["note"] = f"Recorded as {published} ({reason}), not {verdict}."
        return result

    def results(self, *, completed: bool) -> list[dict[str, Any]]:
        identities = identify_all(self.findings)
        with self._lock:
            recorded = dict(self.recorded)
        results: list[dict[str, Any]] = []
        for finding, identity in zip(self.findings, identities, strict=True):
            finding_id = finding["id"]
            entry = recorded.get(finding_id)
            verdict, reason = judge(
                entry,
                completed=completed,
                out_of_scope=finding_id in self.out_of_scope,
                login_incomplete=self.login_incomplete,
                gaps=self.gaps,
                stopped=self._stopped(finding),
            )
            result: dict[str, Any] = {
                "finding_id": finding_id,
                "fingerprint": identity.fingerprint,
                **{key: _clean(finding.get(key), 500) for key in _SUMMARY_KEYS if finding.get(key)},
                "detected": _clean(finding.get("timestamp"), 100),
                "original_evidence": _clean(finding.get("evidence"), _MAX_EVIDENCE),
                "verdict": verdict,
            }
            if reason:
                result["reason"] = reason
            if entry:
                result["date"] = _clean(entry.get("date"), 100)
                result["evidence"] = _clean(entry.get("evidence"), _MAX_EVIDENCE)
                result["control_evidence"] = _clean(entry.get("control_evidence"), _MAX_EVIDENCE)
                result["recorded"] = entry
            results.append(result)
        return results

    def document(self, *, completed: bool) -> dict[str, Any]:
        results = self.results(completed=completed)
        return {
            "schema_version": 1,
            "original_run": self.original_run,
            "retest_run": self.run_name,
            "created_at": self.created_at,
            "summary": {v: sum(r["verdict"] == v for r in results) for v in VERDICTS},
            "out_of_scope": sorted(self.out_of_scope),
            "results": results,
        }

    def still_vulnerable(self, *, completed: bool) -> list[dict[str, Any]]:
        """The original findings that were reproduced."""
        hits = {
            result["finding_id"]
            for result in self.results(completed=completed)
            if result["verdict"] == VERDICT_VULNERABLE
        }
        return [finding for finding in self.findings if finding["id"] in hits]

    def write_findings(self, run_dir: Path) -> Path:
        """Keep the findings with the run and return the file to place in the sandbox.

        The proofs of concept in both are data; nothing on the host runs them. The
        sandbox copy leaves out findings that must not be tested.
        """
        atomic_write_text(
            run_dir / RETEST_FINDINGS_FILENAME,
            json.dumps(mask_data(self.findings), ensure_ascii=False, indent=2),
        )
        path = runtime_state_dir(run_dir) / "retest_input.json"
        atomic_write_text(path, json.dumps(self.testable, ensure_ascii=False, indent=2))
        return path


def write_retest(run_dir: Path, document: dict[str, Any]) -> None:
    atomic_write_text(
        run_dir / RETEST_FILENAME,
        json.dumps(mask_data(document), ensure_ascii=False, indent=2, default=str),
    )


def load_session(run_dir: Path) -> RetestSession | None:
    """Rebuild a session from a run directory, or ``None`` when it is not a retest."""
    path = run_dir / RETEST_FILENAME
    if not path.is_file():
        return None
    document = _read_json(path)
    if not isinstance(document, dict) or not isinstance(document.get("results"), list):
        raise RunFilesError(f"{path} is malformed")
    findings_path = run_dir / RETEST_FINDINGS_FILENAME
    findings = check_findings(_read_json(findings_path), str(findings_path))
    known = {finding["id"] for finding in findings}

    recorded: dict[str, dict[str, Any]] = {}
    for result in document["results"]:
        if not isinstance(result, dict) or result.get("finding_id") not in known:
            raise RunFilesError(f"{path} refers to findings that were not under retest")
        entry = result.get("recorded")
        if entry is None:
            continue
        if not isinstance(entry, dict) or not isinstance(entry.get("history", []), list):
            raise RunFilesError(f"{path} has a malformed verdict")
        recorded[result["finding_id"]] = entry
    original = document.get("original_run")
    if not isinstance(original, dict):
        raise RunFilesError(f"{path} does not name the original run")
    raw_scope = document.get("out_of_scope")
    out_of_scope = {str(i) for i in raw_scope} if isinstance(raw_scope, list) else set()
    return RetestSession(
        original_run=original,
        findings=findings,
        out_of_scope=out_of_scope,
        recorded=recorded,
        run_name=_clean(document.get("retest_run"), 200) or run_dir.name,
        created_at=_clean(document.get("created_at"), 100),
    )


def load_retest_document(run_dir: Path, run_record: dict[str, Any]) -> dict[str, Any] | None:
    """The retest results of a run on disk, judged again rather than read back."""
    session = load_session(run_dir)
    if session is None:
        return None
    session.login_incomplete = identity_failed(run_record)
    session.gaps = session_gaps(run_record)
    session.held_back = HeldBack(run_record.get(HELD_BACK_KEY))
    return session.document(completed=proves_absence(run_record))


_active: RetestSession | None = None


def set_active_retest(session: RetestSession | None) -> None:
    global _active  # noqa: PLW0603
    _active = session


def active_retest(run_name: str | None = None) -> RetestSession | None:
    """The session of this process, only for the run it belongs to when one is named."""
    if _active is None or (run_name is not None and _active.run_name != run_name):
        return None
    return _active


__all__ = [
    "REASONS",
    "RETEST_FILENAME",
    "RETEST_FINDINGS_FILENAME",
    "VERDICTS",
    "VERDICT_FIXED",
    "VERDICT_INCONCLUSIVE",
    "VERDICT_VULNERABLE",
    "RetestSession",
    "active_retest",
    "judge",
    "load_retest_document",
    "load_session",
    "set_active_retest",
    "write_retest",
]
