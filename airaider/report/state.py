import asyncio
import json
import logging
import math
import re
import subprocess
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional, cast
from uuid import uuid4

from airaider.audit import RUN_RECORD_KEY as AUDIT_RUN_RECORD_KEY
from airaider.audit import get_active_audit_log
from airaider.authn import active_auth
from airaider.authn.redaction import redact_data
from airaider.config import codex
from airaider.config.loader import load_settings
from airaider.core.paths import run_dir_for, runtime_state_dir
from airaider.core.run_files import make_dir, move, read_text
from airaider.engagement import get_active_policy
from airaider.engagement.restrictions import HELD_BACK_KEY, HeldBack
from airaider.engagement.run import (
    ENFORCEMENT_LOST_KEY,
    enforcement_was_lost,
    note_masked_policy,
)
from airaider.report.audit import AuditContext, load_context
from airaider.report.authentication import (
    authentication_notice,
    identity_failed,
    session_gaps,
    settle_gaps,
)
from airaider.report.coverage import write_coverage
from airaider.report.html import write_html_report
from airaider.report.i18n import get_report_lang, t
from airaider.report.lifecycle import (
    DERIVED_KEYS,
    active_triage,
    active_triage_source,
    annotate,
    is_suppressed,
    proves_absence,
)
from airaider.report.markdown import write_markdown_report
from airaider.report.not_tested import add_not_tested
from airaider.report.pricing import resolve_litellm_model
from airaider.report.retest import active_retest, write_retest
from airaider.report.sarif import write_sarif
from airaider.report.severity import peak_severity, reduction, serious_reductions
from airaider.report.signoff import CHANGED, SIGNED
from airaider.report.unfinished import STATUS_REASONS, is_finished
from airaider.report.writer import (
    is_safe_id,
    read_run_record,
    write_executive_report,
    write_run_record,
    write_vulnerabilities,
)
from airaider.telemetry import posthog, scarf
from airaider.utils.git_command import run_git
from airaider.utils.surrogates import writable


if TYPE_CHECKING:
    from agents.usage import Usage


logger = logging.getLogger(__name__)

# Token usage changes after every model reply, and one save rewrites every
# artifact, so usage-triggered saves are spaced out: at least this many seconds
# apart, and at least this multiple of how long the last save took.
_USAGE_SAVE_MIN_INTERVAL = 5.0
_USAGE_SAVE_COST_MULTIPLE = 20.0

_global_report_state: Optional["ReportState"] = None

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]+")


class ReductionRefusedError(PermissionError):
    """The caller may not take a report that was high or critical below that."""


class ReportRollbackError(RuntimeError):
    """Raised when a failed deletion could not rewrite the on-disk indexes.

    The report is still on file in memory; the indexes are rewritten from
    memory on the next save.
    """

    def __init__(self, report_id: str, *, cause: BaseException) -> None:
        self.report_id = report_id
        self.cause = cause
        super().__init__(
            f"Deletion of report '{report_id}' failed ({cause}) and the on-disk indexes "
            "could not be restored; the report is still on file and the indexes are "
            "rewritten on the next save"
        )


def _airaider_version() -> str | None:
    """Best-effort package version for the SARIF tool.driver.version field."""
    try:
        return version("ai-raider-agent")
    except PackageNotFoundError:
        return None


# Content a revision may replace. The identity of the finding (id, timestamp,
# finding_class) and its original author stay put. dependency_metadata is
# replaced whole, so a caller carries the package identity over itself.
UPDATABLE_REPORT_FIELDS = frozenset(
    {
        "title",
        "dependency_metadata",
        "severity",
        "description",
        "impact",
        "target",
        "technical_analysis",
        "poc_description",
        "poc_script_code",
        "remediation_steps",
        "evidence",
        "assumptions",
        "counterevidence",
        "confidence",
        "confidence_rationale",
        "severity_change_conditions",
        "fix_effort",
        "cvss",
        "cvss_breakdown",
        "endpoint",
        "method",
        "cve",
        "cwe",
        "code_locations",
        "http_exchange_ids",
        "fix_verification",
        "fix_pr_body",
    }
)

_LOWERCASE_REPORT_FIELDS = frozenset({"severity", "confidence", "fix_effort"})

# Fields that only describe another field. A revision may raise the rating or
# replace the locations without restating the reasoning behind the old one, and
# that leftover reasoning then contradicts the finding it annotates
# ("confidence: high" beside a rationale calling the evidence unconfirmed). When
# the field they describe changes and the update carries no replacement, they
# are dropped rather than kept.
_DEPENDENT_REPORT_FIELDS: dict[str, tuple[str, ...]] = {
    "confidence": ("confidence_rationale",),
    "severity": ("severity_change_conditions",),
    "cvss": ("cvss_breakdown",),
    "code_locations": ("fix_verification",),
}


def _clean_title(title: str) -> str:
    """Return a single-line finding title.

    A title quotes text from the scanned target, so it can carry newlines, tabs or
    other control characters. Those break every artifact that renders the title on
    one line, such as the markdown heading, the CSV cell and the TUI list. Control
    characters become spaces and runs of whitespace collapse to one space.
    """
    return " ".join(_CONTROL_CHARS.sub(" ", title).split())


def _number(value: Any) -> int | float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0


def _parse_repo_full_name(uri: str) -> str | None:
    """Extract ``owner/repo`` from a git URL or slug, else None."""
    text = uri.strip().removesuffix(".git")
    if not text:
        return None
    if "@" in text and ":" in text.split("@", 1)[1]:
        # scp-style: git@host:owner/repo
        text = text.split("@", 1)[1].split(":", 1)[1]
    elif "://" in text:
        # https://host/owner/repo
        host_and_path = text.split("://", 1)[1]
        text = host_and_path.split("/", 1)[1] if "/" in host_and_path else host_and_path
    parts = [p for p in text.split("/") if p]
    if len(parts) >= 2:
        return "/".join(parts[-2:])
    return None


def _git_head(repo_path: str) -> tuple[str | None, str | None]:
    """Best-effort ``(commit_sha, branch)`` for a cloned repo, or ``(None, None)``.

    Used to populate SARIF versionControlProvenance. Failures (missing git,
    non-repo path, detached HEAD, timeout) degrade to None so the SARIF
    emit is never blocked by a provenance lookup.
    """
    path = Path(repo_path)
    if not path.is_dir():
        return None, None

    def _run(args: list[str]) -> str | None:
        try:
            result = run_git(path, *args, timeout=5)
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None
        return result.stdout.decode("utf-8", errors="replace").strip() or None

    commit = _run(["rev-parse", "HEAD"])
    branch = _run(["rev-parse", "--abbrev-ref", "HEAD"])
    if branch == "HEAD":  # detached HEAD carries no branch name
        branch = None
    return commit, branch


def get_global_report_state() -> Optional["ReportState"]:
    return _global_report_state


def set_global_report_state(report_state: Optional["ReportState"]) -> None:
    global _global_report_state  # noqa: PLW0603
    _global_report_state = report_state
    # New run: drop any streamed-cost entries a prior run left unconsumed.
    streamed_openrouter_costs.clear()


class ReportState:
    """Per-scan product artifact state plus artifact writer.

    The Agents SDK owns model/tool execution, tracing, and conversation
    persistence. This store keeps only AiRaider-owned scan artifacts and
    report metadata. Live UI projections belong to the interface layer.

    It does not consume SDK tracing processors.
    """

    def __init__(self, run_name: str | None = None):
        self.run_name = run_name
        self.run_id = run_name or f"run-{uuid4().hex[:8]}"
        self.start_time = datetime.now(UTC).isoformat()
        self.process_start_time = self.start_time
        self.end_time: str | None = None

        self.vulnerability_reports: list[dict[str, Any]] = []
        self.final_scan_result: str | None = None

        self.scan_results: dict[str, Any] | None = None
        self.scan_config: dict[str, Any] | None = None
        # Imported here so importing this module never enters the agents SDK
        # package (which the warm-up thread may be initializing concurrently).
        from airaider.report.usage import LLMUsageLedger

        self._llm_usage = LLMUsageLedger()
        self._telemetry_llm_usage_baseline: dict[str, Any] = {}
        auth_mode = codex.auth_mode(load_settings().llm.model)
        self._llm_usage.zero_cost = auth_mode == "subscription"
        self.run_record: dict[str, Any] = {
            "run_id": self.run_id,
            "run_name": self.run_name,
            "start_time": self.start_time,
            "end_time": None,
            "status": "running",
            "auth_mode": auth_mode,
            "targets_info": [],
            "llm_usage": self._build_llm_usage_record(),
        }
        self._run_dir: Path | None = None
        self._saved_vuln_ids: set[str] = set()
        self._llm_usage_record_stale = False
        self._last_save_at: float | None = None
        self._last_save_seconds = 0.0
        self._pending_usage_save: asyncio.TimerHandle | None = None
        # Triage view last written to each finding's markdown card.
        self._written_triage: dict[str, Any] = {}

        self.caido_url: str | None = None
        self.vulnerability_found_callback: Callable[[dict[str, Any]], None] | None = None
        self.vulnerability_updated_callback: Callable[[dict[str, Any]], None] | None = None
        self.vulnerability_deleted_callback: Callable[[dict[str, Any]], None] | None = None

        self._sarif_repo_ctx: dict[str, Any] | None = None
        self._sarif_repo_ctx_ready: bool = False

        self.posthog_scan_ended_sent: bool = False
        self.scarf_scan_ended_sent: bool = False
        self.scan_ended_exit_reason: str | None = None

    def get_run_dir(self) -> Path:
        if self._run_dir is None:
            run_dir_name = self.run_name if self.run_name else self.run_id
            self._run_dir = run_dir_for(run_dir_name)
            make_dir(self._run_dir)

        return self._run_dir

    def hydrate_from_run_dir(self) -> None:
        """Reload prior-scan state from ``{run_dir}/`` for resume.

        Restores:

        - ``vulnerability_reports`` from ``vulnerabilities.json`` so
          :meth:`add_vulnerability_report` doesn't allocate a colliding
          ``vuln-0001`` and overwrite the prior on-disk MD.
        - ``run_record`` from ``run.json`` so timestamps, run inputs,
          status, and final report state have one public source of truth.

        Idempotent on missing files (fresh runs land here too via the
        same code path). **Raises on corruption** — silently swallowing
        a corrupt ``vulnerabilities.json`` would let the next vuln
        allocate ``vuln-0001`` and overwrite the prior MD on disk
        (data loss). Caller is expected to fail the run loud and let
        the user inspect ``{run_dir}`` or start a new scan.
        """
        run_dir = self.get_run_dir()

        data = read_run_record(run_dir)
        if data:
            self.run_record.update(data)
            if isinstance(data.get("start_time"), str):
                self.start_time = data["start_time"]
            if isinstance(data.get("end_time"), str):
                self.end_time = data["end_time"]
            scan_results = data.get("scan_results")
            if isinstance(scan_results, dict):
                self.scan_results = scan_results
                self.final_scan_result = self._format_final_scan_result(scan_results)
            self._hydrate_llm_usage(data.get("llm_usage"))
            self._telemetry_llm_usage_baseline = self._build_llm_usage_record()
            logger.info("report state hydrated run.json from %s", run_dir)

        json_path = run_dir / "vulnerabilities.json"
        if json_path.exists():
            try:
                data = json.loads(read_text(json_path))
            except (OSError, json.JSONDecodeError) as exc:
                raise RuntimeError(
                    f"vulnerabilities.json at {json_path} is corrupt ({exc}); "
                    f"refusing to start fresh — that would overwrite prior "
                    f"vulnerability MDs on disk. Inspect or delete the run dir.",
                ) from exc
            if not isinstance(data, list):
                raise RuntimeError(
                    f"vulnerabilities.json at {json_path} is not a list",
                )
            self.vulnerability_reports = [r for r in data if isinstance(r, dict)]
            for r in self.vulnerability_reports:
                if r.get("id") is not None and not is_safe_id(r["id"]):
                    raise RuntimeError(
                        f"vulnerabilities.json at {json_path} has an unsafe finding id",
                    )
                # Derived on every save, so a stale or edited copy is never carried on.
                self._written_triage[str(r.get("id"))] = r.get("triage")
                for key in DERIVED_KEYS:
                    r.pop(key, None)
                # A finding written before the class was persisted still carries the
                # metadata of its class, so name the class it always had.
                if not r.get("finding_class"):
                    r["finding_class"] = (
                        "dependency_cve" if r.get("dependency_metadata") else "dynamic"
                    )
                title = r.get("title")
                stale_md = False
                if isinstance(title, str):
                    r["title"] = _clean_title(title)
                    stale_md = r["title"] != title
                rid = r.get("id")
                # A finding already on disk keeps its markdown, unless cleaning
                # changed the title: the heading on disk then needs a rewrite.
                if isinstance(rid, str) and not stale_md:
                    self._saved_vuln_ids.add(rid)
            logger.info(
                "report state hydrated %d vulnerability report(s)",
                len(self.vulnerability_reports),
            )

    def add_vulnerability_report(
        self,
        title: str,
        severity: str,
        description: str | None = None,
        impact: str | None = None,
        target: str | None = None,
        technical_analysis: str | None = None,
        poc_description: str | None = None,
        poc_script_code: str | None = None,
        remediation_steps: str | None = None,
        evidence: str | None = None,
        assumptions: str | None = None,
        counterevidence: str | None = None,
        confidence: str | None = None,
        confidence_rationale: str | None = None,
        severity_change_conditions: str | None = None,
        fix_effort: str | None = None,
        cvss: float | None = None,
        cvss_breakdown: dict[str, str] | None = None,
        endpoint: str | None = None,
        method: str | None = None,
        cve: str | None = None,
        cwe: str | None = None,
        code_locations: list[dict[str, Any]] | None = None,
        http_exchange_ids: list[str] | None = None,
        fix_verification: str | None = None,
        fix_pr_body: str | None = None,
        finding_class: str | None = None,
        dependency_metadata: dict[str, str] | None = None,
        agent_id: str | None = None,
        agent_name: str | None = None,
    ) -> str:
        report_id = self._next_report_id()

        report: dict[str, Any] = {
            "id": report_id,
            "title": _clean_title(title),
            "severity": severity.lower().strip(),
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        }

        if description:
            report["description"] = description.strip()
        if impact:
            report["impact"] = impact.strip()
        if target:
            report["target"] = target.strip()
        if technical_analysis:
            report["technical_analysis"] = technical_analysis.strip()
        if poc_description:
            report["poc_description"] = poc_description.strip()
        if poc_script_code:
            report["poc_script_code"] = poc_script_code.strip()
        if remediation_steps:
            report["remediation_steps"] = remediation_steps.strip()
        if evidence:
            report["evidence"] = evidence.strip()
        if assumptions:
            report["assumptions"] = assumptions.strip()
        if counterevidence:
            report["counterevidence"] = counterevidence.strip()
        if confidence:
            report["confidence"] = confidence.strip().lower()
        if confidence_rationale:
            report["confidence_rationale"] = confidence_rationale.strip()
        if severity_change_conditions:
            report["severity_change_conditions"] = severity_change_conditions.strip()
        if fix_effort:
            report["fix_effort"] = fix_effort.strip().lower()
        if cvss is not None:
            report["cvss"] = cvss
        if cvss_breakdown:
            report["cvss_breakdown"] = cvss_breakdown
        if endpoint:
            report["endpoint"] = endpoint.strip()
        if method:
            report["method"] = method.strip()
        if cve:
            report["cve"] = cve.strip()
        if cwe:
            report["cwe"] = cwe.strip()
        if code_locations:
            report["code_locations"] = code_locations
        if http_exchange_ids:
            report["http_exchange_ids"] = http_exchange_ids
        if fix_verification:
            report["fix_verification"] = fix_verification.strip()
        if fix_pr_body:
            report["fix_pr_body"] = fix_pr_body.strip()
        report["finding_class"] = (finding_class or "dynamic").strip().lower()
        if dependency_metadata:
            report["dependency_metadata"] = dependency_metadata
        if agent_id:
            report["agent_id"] = agent_id
        if agent_name:
            report["agent_name"] = agent_name
        report = redact_data(writable(report))

        if self.vulnerability_found_callback:
            self.vulnerability_found_callback(report)

        self.vulnerability_reports.append(report)
        logger.info(f"Added vulnerability report: {report_id} - {title}")
        posthog.finding(severity, cwe=cwe, is_cve=bool(cve))
        scarf.finding(severity, cwe=cwe, is_cve=bool(cve))

        self.save_run_data()
        return report_id

    def _deleted_vulnerability_reports(self) -> list[dict[str, Any]]:
        raw = self.run_record.get("deleted_vulnerability_reports")
        return [e for e in raw if isinstance(e, dict)] if isinstance(raw, list) else []

    def _next_report_id(self) -> str:
        """Allocate the id after every id this run has ever handed out.

        A deleted report leaves the list, so counting entries would hand its id
        to the next finding and let that finding overwrite the deleted MD on disk
        and inherit its history in every consumer that keys on the id.
        """
        used = 0
        for entry in [*self.vulnerability_reports, *self._deleted_vulnerability_reports()]:
            match = re.fullmatch(r"vuln-(\d+)", str(entry.get("id", "")))
            if match:
                used = max(used, int(match.group(1)))
        return f"vuln-{used + 1:04d}"

    def update_vulnerability_report(
        self,
        report_id: str,
        fields: dict[str, Any],
        *,
        update_reason: str | None = None,
        updated_by_agent_id: str | None = None,
        updated_by_agent_name: str | None = None,
        may_reduce: bool = True,
    ) -> dict[str, Any] | None:
        """Apply a revision to an existing report, keeping its id.

        A field that only describes a field this update replaces is dropped when
        the update carries no replacement for it, so the revised report cannot
        state a new rating beside the superseded reasoning for the old one.

        Returns the revised report, or ``None`` when the id is unknown or when
        nothing in ``fields`` changes it. A revision after which a report that was
        ever high or critical no longer counts as such is listed in the run record.
        Without *may_reduce* it raises :class:`ReductionRefusedError` instead.
        """
        report = next((r for r in self.vulnerability_reports if r.get("id") == report_id), None)
        if report is None:
            logger.warning("cannot update unknown vulnerability report %s", report_id)
            return None

        changed: dict[str, Any] = {}
        for key, raw_value in redact_data(fields).items():
            if key not in UPDATABLE_REPORT_FIELDS or raw_value is None:
                continue
            value = raw_value
            if isinstance(value, str):
                value = _clean_title(value) if key == "title" else value.strip()
                if key in _LOWERCASE_REPORT_FIELDS:
                    value = value.lower()
                if not value:
                    continue
            if report.get(key) == value:
                continue
            changed[key] = writable(value)

        superseded = {
            dependent
            for primary, dependents in _DEPENDENT_REPORT_FIELDS.items()
            if primary in changed
            for dependent in dependents
            if dependent not in changed and report.get(dependent) not in (None, "", [], {})
        }

        if not changed and not superseded:
            logger.info("update for %s carried no new content; keeping it as is", report_id)
            return None

        entry: dict[str, Any] = {
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "fields": sorted(changed),
        }
        if superseded:
            entry["dropped_fields"] = sorted(superseded)
        if update_reason and update_reason.strip():
            entry["reason"] = update_reason.strip()[:500]
        if updated_by_agent_id:
            entry["agent_id"] = updated_by_agent_id
        if updated_by_agent_name:
            entry["agent_name"] = updated_by_agent_name
        for key in ("severity", "cvss", "confidence"):
            if key in changed and report.get(key) is not None:
                entry[f"previous_{key}"] = report[key]

        raw_history = report.get("update_history")
        history: list[dict[str, Any]] = (
            [e for e in raw_history if isinstance(e, dict)] if isinstance(raw_history, list) else []
        )
        history.append(entry)

        revised = {**report, **changed}
        history = writable(history)
        for dependent in superseded:
            revised.pop(dependent, None)
        revised["update_history"] = history
        revised["updated_at"] = entry["timestamp"]
        revised = redact_data(revised)

        change = reduction(report, revised, triaged=self._newly_triaged(report, revised))
        if change and not may_reduce:
            raise ReductionRefusedError(report_id)

        # Persistence must accept the revision before local state changes. A
        # failed callback leaves the old evidence intact and the update retryable.
        if self.vulnerability_updated_callback:
            self.vulnerability_updated_callback(revised)
        if change:
            self.run_record["reduced_vulnerability_reports"] = [
                *serious_reductions(self.run_record),
                writable(
                    {
                        "id": report_id,
                        "title": report.get("title"),
                        "change": change,
                        "previous_severity": report.get("severity"),
                        "severity": revised.get("severity"),
                        "peak_severity": peak_severity(report),
                        "reduced_at": entry["timestamp"],
                        "reason": entry.get("reason"),
                        "filed_by_agent_id": report.get("agent_id"),
                        "agent_id": updated_by_agent_id,
                        "agent_name": updated_by_agent_name,
                    }
                ),
            ]
        report.clear()
        report.update(revised)

        # The markdown on disk still shows the superseded evidence, so let the
        # writer re-render it.
        self._saved_vuln_ids.discard(report_id)

        logger.info(
            "Updated vulnerability report %s (%s)",
            report_id,
            ", ".join(entry["fields"]) or "no field replaced",
        )

        self.save_run_data()
        return report

    def _newly_triaged(self, report: dict[str, Any], revised: dict[str, Any]) -> bool:
        """Whether a triage decision hides *revised* but not *report*."""
        store = active_triage()
        if store is None:
            return False
        index = self.vulnerability_reports.index(report)
        after = list(self.vulnerability_reports)
        after[index] = revised
        return is_suppressed(annotate(after, store)[index]) and not is_suppressed(
            annotate(self.vulnerability_reports, store)[index]
        )

    def delete_vulnerability_report(
        self,
        report_id: str,
        *,
        delete_reason: str,
        deleted_by_agent_id: str | None = None,
        deleted_by_agent_name: str | None = None,
    ) -> dict[str, Any] | None:
        """Withdraw a report from the run, keeping a record of the withdrawal.

        Returns the removed report, or ``None`` when the id is unknown. The
        tool that agents call decides who may withdraw a report; the run record
        keeps who filed it, who withdrew it, its highest severity and why. The report leaves
        ``vulnerability_reports`` and its rendered artifacts, and its id is
        never reissued.

        The rewritten artifacts and the ``vulnerability_deleted_callback`` must
        both accept the deletion first: if either fails the report is put back
        and the error propagates, so the deletion can be retried
        (:class:`ReportRollbackError` when the indexes could not be put back).
        """
        report = next((r for r in self.vulnerability_reports if r.get("id") == report_id), None)
        if report is None:
            logger.warning("cannot delete unknown vulnerability report %s", report_id)
            return None

        entry: dict[str, Any] = {
            "id": report_id,
            "title": report.get("title"),
            "severity": report.get("severity"),
            "peak_severity": peak_severity(report),
            "filed_at": report.get("timestamp"),
            "deleted_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "reason": delete_reason.strip()[:500],
        }
        if report.get("agent_id"):
            entry["filed_by_agent_id"] = report["agent_id"]
        if deleted_by_agent_id:
            entry["agent_id"] = deleted_by_agent_id
        if deleted_by_agent_name:
            entry["agent_name"] = deleted_by_agent_name
        entry = redact_data(entry)

        entry = writable(entry)
        position = self.vulnerability_reports.index(report)
        was_saved = report_id in self._saved_vuln_ids
        history = self._deleted_vulnerability_reports()

        self.vulnerability_reports.remove(report)
        self._saved_vuln_ids.discard(report_id)
        self.run_record["deleted_vulnerability_reports"] = [*history, entry]
        try:
            # Local artifacts first: they can be put back if persistence then
            # refuses, whereas a row deleted elsewhere cannot.
            self._sync_llm_usage_record()
            self._write_artifacts()
            if self.vulnerability_deleted_callback:
                self.vulnerability_deleted_callback({**report, "deletion": entry})
        except Exception as exc:
            self.vulnerability_reports.insert(position, report)
            if was_saved:
                self._saved_vuln_ids.add(report_id)
            if history:
                self.run_record["deleted_vulnerability_reports"] = history
            else:
                self.run_record.pop("deleted_vulnerability_reports", None)
            try:
                self._write_artifacts()
            except Exception as rollback_exc:
                logger.exception(
                    "could not restore artifacts after failed deletion of %s", report_id
                )
                raise ReportRollbackError(report_id, cause=exc) from rollback_exc
            raise

        # The write-up leaves the deliverables but stays with the run's internal
        # state, so a reviewer can check a withdrawal the agent got wrong.
        run_dir = self.get_run_dir()
        md_path = run_dir / "vulnerabilities" / f"{report_id}.md"
        withdrawn_dir = runtime_state_dir(run_dir) / "withdrawn"
        try:
            if md_path.exists():
                move(md_path, withdrawn_dir / md_path.name)
        except OSError:
            logger.exception("could not move %s out of the findings", md_path)

        logger.info("Deleted vulnerability report %s - %s", report_id, report.get("title"))
        return report

    def get_existing_vulnerabilities(self) -> list[dict[str, Any]]:
        return list(self.vulnerability_reports)

    def record_sdk_usage(
        self,
        *,
        agent_id: str,
        usage: "Usage | None",
        agent_name: str | None = None,
        model: str | None = None,
    ) -> None:
        """Record SDK-native token usage for one completed model run/cycle."""
        if self._llm_usage.record(
            agent_id=agent_id,
            agent_name=agent_name,
            model=model,
            usage=usage,
        ):
            self._llm_usage_record_stale = True
            self._save_usage_soon()

    def record_unfinished_llm_stream(self, *, model: str, usage: "Usage", estimated: bool) -> None:
        """Count a streamed call that ended before its final usage arrived."""
        self._llm_usage.record_unfinished(model=model, usage=usage, estimated=estimated)
        self._llm_usage_record_stale = True
        self._save_usage_soon()

    def _save_usage_soon(self) -> None:
        """Persist new usage now, or once the save interval has passed.

        With many agents a save per model reply keeps the event loop busy
        writing files instead of reading model streams.
        """
        if self._pending_usage_save is not None:
            return
        wait = 0.0
        if self._last_save_at is not None:
            interval = max(
                _USAGE_SAVE_MIN_INTERVAL, self._last_save_seconds * _USAGE_SAVE_COST_MULTIPLE
            )
            wait = self._last_save_at + interval - time.monotonic()
        if wait <= 0:
            self.save_run_data()
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            # No loop to defer on: the next save of any kind carries the usage.
            return
        self._pending_usage_save = loop.call_later(wait, self._save_pending_usage)

    def _save_pending_usage(self) -> None:
        self._pending_usage_save = None
        self.save_run_data()

    def record_observed_llm_cost(self, cost: float, *, reference: bool = False) -> None:
        """Add the cost of a call; ``reference`` if it comes from our own price table."""
        self._llm_usage.record_observed_cost(cost, reference=reference)
        self._llm_usage_record_stale = True

    def record_unpriced_llm_request(self) -> None:
        """Count a finished call whose cost nothing could tell."""
        self._llm_usage.record_unpriced_request()
        self._llm_usage_record_stale = True

    def unpriced_llm_requests(self) -> int:
        """Calls without a cost since the operator last accepted them (or the start)."""
        return self._llm_usage.new_unpriced_requests

    def acknowledge_unpriced_llm_requests(self) -> None:
        """The operator chose to go on: only further calls without a cost count."""
        self._llm_usage.acknowledge_unpriced()

    def get_total_llm_usage(self) -> dict[str, Any]:
        if self._llm_usage_record_stale:
            self._sync_llm_usage_record()
        return dict(self.run_record.get("llm_usage") or self._build_llm_usage_record())

    def get_process_llm_usage(self) -> dict[str, int | float]:
        """Return LLM usage accumulated since this process started."""
        usage = self._llm_usage.to_record()
        return {
            key: max(
                0, _number(usage.get(key)) - _number(self._telemetry_llm_usage_baseline.get(key))
            )
            for key in ("requests", "input_tokens", "output_tokens", "total_tokens", "cost")
        }

    def get_process_duration_seconds(self) -> float:
        """Return this process's elapsed wall time for telemetry."""
        try:
            start = datetime.fromisoformat(self.process_start_time.replace("Z", "+00:00"))
            duration = (datetime.now(start.tzinfo) - start).total_seconds()
            return max(0.0, duration)
        except (ValueError, TypeError, AttributeError):
            return 0.0

    def get_total_llm_cost(self) -> float:
        """Live accumulated LLM cost, independent of the persisted run-record snapshot."""
        return self._llm_usage.total_cost

    def update_scan_final_fields(
        self,
        executive_summary: str,
        methodology: str,
        technical_analysis: str,
        recommendations: str,
    ) -> None:
        self.scan_results = {
            "scan_completed": True,
            "executive_summary": executive_summary.strip(),
            "methodology": methodology.strip(),
            "technical_analysis": technical_analysis.strip(),
            "recommendations": recommendations.strip(),
            "success": True,
        }
        self.scan_results = writable(self.scan_results)

        self.final_scan_result = self._format_final_scan_result(self.scan_results)
        self.run_record["scan_results"] = self.scan_results

        logger.info("Updated scan final fields")
        self.save_run_data(mark_complete=True)
        posthog.end(self, exit_reason="finished_by_tool")
        scarf.end(self, exit_reason="finished_by_tool")

    def record_mcp_connections(self, names: list[str]) -> None:
        """Note the MCP servers this run connected, and persist it.

        Saved as soon as the run connects rather than at the end, so an interface
        reading the record mid-run can already attribute a tool call to the
        server it went out to.
        """
        if self.run_record.get("mcp_connections") == names:
            return
        self.run_record["mcp_connections"] = names
        self.save_run_data()

    def record_mcp_connection_status(self, status: list[dict[str, Any]]) -> None:
        """Persist the run's non-secret MCP connection status roster.

        ``status`` is one entry per connection carrying only ``name``,
        ``provider``, ``tool_count``, and ``dead`` (no config, url, token, or
        auth). Saved as soon as the run connects and rewritten each time a
        connection dies, so the viewer, which rebuilds its display by re-reading
        the run's files from disk, can show a live connections panel and health
        without any in-memory event sink. Kept separate from the
        ``mcp_connections`` name list so neither field repurposes the other.
        """
        if self.run_record.get("mcp_connection_status") == status:
            return
        self.run_record["mcp_connection_status"] = status
        self.save_run_data()

    def set_scan_config(self, config: dict[str, Any]) -> None:
        self.scan_config = config
        self.run_record["status"] = "running"
        self.run_record["end_time"] = None
        self.run_record.pop("scan_results", None)
        self.run_record.pop("pause", None)
        self.run_record.pop("stop", None)
        self.end_time = None
        self.scan_results = None
        self.final_scan_result = None
        self.run_record.update(
            {
                "targets_info": config.get("targets", []),
                "instruction": config.get("user_instructions", ""),
                "scan_mode": config.get("scan_mode", "deep"),
                "diff_scope": config.get("diff_scope", {"active": False}),
                "non_interactive": bool(config.get("non_interactive", False)),
                "local_sources": config.get("local_sources", []),
                "scope_mode": config.get("scope_mode", "auto"),
                "diff_base": config.get("diff_base"),
                # Persist the report language so the viewer PDF matches this run.
                "report_lang": get_report_lang(),
                # Which decisions applied, and which were ignored as untrusted.
                "triage_source": active_triage_source(),
                "skills": list(config.get("skills") or []),
            }
        )
        add_not_tested(self.run_record, config.get("local_sources") or [])

    def save_run_data(self, mark_complete: bool = False, status: str | None = None) -> None:
        if mark_complete:
            self.end_time = datetime.now(UTC).isoformat()
            self.run_record["end_time"] = self.end_time
            lost = enforcement_was_lost(self.run_record)
            self.run_record["status"] = "failed" if lost else "completed"
        elif status and self.run_record.get("status") != "completed":
            current_status = self.run_record.get("status")
            if status == "stopped" and current_status in {"failed", "interrupted", "paused"}:
                status = str(current_status)
            if self.end_time is None:
                self.end_time = datetime.now(UTC).isoformat()
            self.run_record["end_time"] = self.end_time
            self.run_record["status"] = status

        self._sync_llm_usage_record()
        self._record_tool_version()
        self._save_artifacts()

    def mark_untrustworthy(self, reason: str, message: str) -> None:
        """Fail the run even if the agent finished it, and say so in the report.

        For a scan whose results cannot be read as "nothing found", because it lost its
        network enforcement and with it every route to the targets.
        """
        self.scan_ended_exit_reason = reason
        notice = f"**{t('results_incomplete')}**"
        if self.scan_results:
            summary = f"{notice}\n\n{self.scan_results.get('executive_summary', '')}"
            self.scan_results = {**self.scan_results, "executive_summary": summary}
            self.run_record["scan_results"] = self.scan_results
            self.final_scan_result = self._format_final_scan_result(self.scan_results)
        else:
            self.final_scan_result = f"{notice}\n"
        self.run_record["status"] = "failed"
        self.run_record["stop"] = {"reason": reason, "detail": message}
        self.run_record[ENFORCEMENT_LOST_KEY] = True
        self.save_run_data(status="failed")

    def mark_unrecorded(self, message: str) -> None:
        """Fail the run, finished or not: its audit log could not be kept to the end."""
        self.scan_ended_exit_reason = "audit_log_failed"
        self.run_record["status"] = "failed"
        self.run_record["stop"] = {"reason": "audit_log_failed", "detail": message}
        self.save_run_data(status="failed")

    def mark_paused(self, reason: str, detail: str) -> None:
        """Record that the run stopped with work left and can be resumed."""
        self.run_record["pause"] = {"reason": reason, "detail": detail}
        self.save_run_data(status="paused")

    def mark_stopped(self, reason: str, detail: str) -> None:
        """Record why the run was ended early, for a cause its status does not tell."""
        if is_finished(self.run_record):
            return  # The final report was already delivered; nothing was cut short.
        # The first cause is the real one; what follows it is the shutdown.
        self.run_record.setdefault("stop", {"reason": reason, "detail": detail})
        self.save_run_data()

    def cleanup(self, status: str = "stopped") -> None:
        ended = self.run_record.get("status")
        if ended not in {"completed", "paused"} and "stop" not in self.run_record:
            # A status the run already ended with outranks the plain "stopped" of the exit.
            final = ended if ended in {"failed", "interrupted"} else status
            if reason := STATUS_REASONS.get(str(final)):
                self.run_record["stop"] = {"reason": reason, "detail": ""}
        self.save_run_data(status=status)

    def _format_final_scan_result(self, scan_results: dict[str, Any]) -> str:
        return f"""# Executive Summary

{str(scan_results.get("executive_summary", "")).strip()}

# Methodology

{str(scan_results.get("methodology", "")).strip()}

# Technical Analysis

{str(scan_results.get("technical_analysis", "")).strip()}

# Recommendations

{str(scan_results.get("recommendations", "")).strip()}
"""

    def _coverage_document(self) -> dict[str, Any] | None:
        """Assemble the coverage record, or None when it can't be built.

        Coverage is a secondary artifact: a failure here must not cost the
        caller its findings, so this swallows and logs rather than raising
        into :meth:`_save_artifacts`.
        """
        try:
            from airaider.report.coverage import build_coverage_document, read_agent_graph
            from airaider.tools.coverage.tools import get_coverage_entries

            return build_coverage_document(
                run_record=self.run_record,
                entries=get_coverage_entries(),
                agent_graph=read_agent_graph(runtime_state_dir(self.get_run_dir())),
                vulnerability_reports=self.vulnerability_reports,
                exit_reason=self.scan_ended_exit_reason,
                policy=get_active_policy(),
            )
        except Exception:
            logger.exception("coverage document build failed (non-fatal)")
            return None

    def _annotated_reports(self) -> list[dict[str, Any]]:
        """Findings with fingerprint and triage state; cards whose state changed are redrawn."""
        try:
            reports = annotate(self.vulnerability_reports, active_triage())
        except Exception:
            # Unmarked findings are active findings, so this fails towards showing more.
            logger.exception("finding lifecycle annotation failed (non-fatal)")
            return self.vulnerability_reports
        for report in reports:
            report_id = str(report.get("id"))
            if self._written_triage.get(report_id) != report.get("triage"):
                self._saved_vuln_ids.discard(report_id)
            self._written_triage[report_id] = report.get("triage")
        return reports

    def _retest_document(self, run_dir: Path) -> dict[str, Any] | None:
        session = active_retest(self.run_name)
        if session is None:
            return None
        session.login_incomplete = identity_failed(self.run_record)
        session.gaps = session_gaps(self.run_record)
        session.held_back = HeldBack(self.run_record.get(HELD_BACK_KEY))
        document = session.document(completed=proves_absence(self.run_record))
        write_retest(run_dir, document)
        return document

    def _record_tool_version(self) -> None:
        """Note every version that worked on the run; a resume may use a newer one."""
        recorded = self.run_record.get("tool_versions")
        versions = list(recorded) if isinstance(recorded, list) else []
        current = _airaider_version()
        if current and current not in versions:
            self.run_record["tool_versions"] = [*versions, current]

    def _audit_context(
        self,
        run_dir: Path,
        run_record: dict[str, Any],
        reports: list[dict[str, Any]],
        coverage: dict[str, Any] | None,
    ) -> AuditContext:
        try:
            context = load_context(run_dir, run_record, reports, coverage)
        except Exception:
            logger.exception("audit context failed; the report counts as not reviewed")
            return AuditContext(run_record, reports, coverage)
        if context.signoff_state == SIGNED:
            # The run is being written again, so what the tester reviewed is not final.
            context.signoff_state = CHANGED
        return context

    def _save_artifacts(self) -> None:
        """Write scan artifacts under ``run_dir``; a write failure is logged."""
        try:
            self._write_artifacts()
        except (OSError, RuntimeError, ValueError):
            logger.exception("Failed to save scan data")

    def _write_artifacts(self) -> None:
        """Write scan artifacts under ``run_dir``, raising when the index or
        run record cannot be written."""
        if self._pending_usage_save is not None:
            self._pending_usage_save.cancel()
            self._pending_usage_save = None
        started = time.monotonic()
        try:
            self._write_artifacts_now()
        finally:
            self._last_save_at = time.monotonic()
            self._last_save_seconds = self._last_save_at - started

    def _write_artifacts_now(self) -> None:
        run_dir = self.get_run_dir()
        make_dir(run_dir)
        audit_log = get_active_audit_log()
        if audit_log is not None and audit_log.run_dir == run_dir and audit_log.held_back.count:
            self.run_record[HELD_BACK_KEY] = audit_log.held_back.record()
        if (auth := active_auth()) is not None:
            from airaider.tools.coverage.tools import get_coverage_entries

            block = auth.record()
            settle_gaps(block, get_coverage_entries())
            self.run_record["authentication"] = block
        # Masked before rendering, so no renderer has to know about secrets.
        run_record = redact_data(self.run_record)
        note_masked_policy(self.run_record, run_record)
        reports = redact_data(self._annotated_reports())
        retest = redact_data(self._retest_document(run_dir))
        final_text = redact_data(self.final_scan_result)

        coverage = redact_data(self._coverage_document())
        if coverage is not None:
            try:
                write_coverage(run_dir, coverage)
            except OSError:
                logger.exception("coverage.json write failed (non-fatal)")

        audit = self._audit_context(run_dir, run_record, reports, coverage)
        ended_early = self.end_time is not None and not is_finished(self.run_record)
        if self.final_scan_result or retest is not None or ended_early:
            try:
                write_markdown_report(run_dir, audit, final_text or "", retest)
            except Exception:
                logger.exception("audit sections failed; writing the plain report")
                notice = authentication_notice(run_record)
                plain = "\n\n".join(part for part in (notice, final_text) if part)
                write_executive_report(run_dir, plain, retest)

        # An index is written for an empty list too once a report was
        # deleted, or the CSV/JSON on disk would still list it.
        if reports or self._deleted_vulnerability_reports():
            write_vulnerabilities(run_dir, reports, self._saved_vuln_ids)

        # SARIF 2.1.0 emitter for CI / ASPM integration. Always emit (even
        # empty) so a clean run overwrites a prior findings.sarif rather than
        # leaving a stale one — codeql-action's "absent from new submission →
        # fixed" needs the fresh empty doc to auto-resolve alerts. Isolated
        # in its own try: a SARIF-build error must NEVER break the CSV/MD/
        # run-record path (the emitter's own contract).
        try:
            write_sarif(
                run_dir,
                reports,
                tool_version=_airaider_version(),
                repository_context=redact_data(self._sarif_repository_context()),
                coverage=coverage,
            )
        except Exception:
            logger.exception("SARIF emit failed (non-fatal; CSV/MD unaffected)")

        if audit_log is not None and audit_log.run_dir == run_dir:
            self.run_record[AUDIT_RUN_RECORD_KEY] = run_record[AUDIT_RUN_RECORD_KEY] = (
                audit_log.head()
            )
        write_run_record(run_dir, run_record)

        # Self-contained, shareable HTML mirror of the report. Isolated in its
        # own try: a render error must never break the MD/CSV/SARIF/run-record
        # path above.
        try:
            write_html_report(
                run_dir,
                run_record,
                reports,
                final_text,
                retest,
                audit,
            )
        except Exception:
            logger.exception("HTML report write failed (non-fatal)")

        logger.info("Essential scan data saved to: %s", run_dir)

    def _sarif_repository_context(self) -> dict[str, Any] | None:
        """Repo/commit/branch context for SARIF provenance (repo scans only).

        Cached after first derivation — ``_save_artifacts`` runs on every
        state save, and the git lookup only needs to happen once per run.
        Returns None for URL / IP (DAST) targets that have no repository.
        """
        if not self._sarif_repo_ctx_ready:
            self._sarif_repo_ctx = self._derive_repository_context()
            self._sarif_repo_ctx_ready = True
        return self._sarif_repo_ctx

    def _derive_repository_context(self) -> dict[str, Any] | None:
        targets = self.run_record.get("targets_info") or []
        if not isinstance(targets, list):
            return None
        repo_targets = [
            target
            for target in targets
            if isinstance(target, dict) and target.get("type") == "repository"
        ]
        # Provenance binds the whole run to one repo; with multiple repo targets
        # that's ambiguous, so omit it rather than mis-attributing later repos'
        # findings to the first repo's URI/commit.
        if len(repo_targets) != 1:
            return None
        target = repo_targets[0]
        details = target.get("details") or {}
        if not isinstance(details, dict):
            return None
        uri = details.get("target_repo")
        if not isinstance(uri, str) or not uri.strip():
            return None

        context: dict[str, Any] = {"repositoryUri": uri.strip()}
        full_name = _parse_repo_full_name(uri)
        if full_name:
            context["repositoryFullName"] = full_name
        cloned = details.get("cloned_repo_path")
        if isinstance(cloned, str) and cloned.strip():
            commit, branch = _git_head(cloned.strip())
            if commit:
                context["commitSha"] = commit
            if branch:
                context["branch"] = branch
                context["ref"] = f"refs/heads/{branch}"
        return context

    def _sync_llm_usage_record(self) -> None:
        self.run_record["llm_usage"] = self._build_llm_usage_record()
        self._llm_usage_record_stale = False

    def _build_llm_usage_record(self) -> dict[str, Any]:
        return self._llm_usage.to_record()

    def _hydrate_llm_usage(self, raw_usage: Any) -> None:
        self._llm_usage.hydrate(raw_usage)
        self._sync_llm_usage_record()


def openrouter_stream_cost(usage: Any) -> float | None:
    """Total OpenRouter-reported cost from a raw stream ``usage`` block, or None.

    Non-BYOK responses bill everything to ``usage.cost``. BYOK responses put the
    OpenRouter fee in ``usage.cost`` (often 0) and the provider charge in
    ``usage.cost_details.upstream_inference_cost``, so BYOK totals sum the two.
    """
    if not isinstance(usage, dict):
        return None
    total = 0.0
    cost = usage.get("cost")
    if isinstance(cost, int | float) and cost > 0:
        total += float(cost)
    if bool(usage.get("is_byok")):
        details = usage.get("cost_details")
        upstream = details.get("upstream_inference_cost") if isinstance(details, dict) else None
        if isinstance(upstream, int | float) and upstream > 0:
            total += float(upstream)
    return total if total > 0 else None


def _response_id(completion_response: Any) -> str | None:
    response_id = getattr(completion_response, "id", None)
    if response_id is None and isinstance(completion_response, dict):
        response_id = cast("dict[str, Any]", completion_response).get("id")
    return response_id if isinstance(response_id, str) and response_id else None


class StreamedOpenRouterCosts:
    """Correlates OpenRouter's per-stream cost from the parser to the cost callback.

    LiteLLM rebuilds streamed responses from token-only chunks and drops the
    ``usage.cost`` OpenRouter reports in its final stream chunk (its non-streamed
    path preserves it; streaming snapshots hidden params at stream start). Every
    scan streams, so the OpenRouter streaming handler (see airaider.config.models)
    records the cost here keyed by response id, and the callback takes it back out
    for the matching rebuilt response. Entries are removed on read; ``clear()``
    runs per scan so nothing accumulates across runs.
    """

    def __init__(self) -> None:
        self._costs: dict[str, float] = {}
        self._lock = threading.Lock()

    def remember(self, response_id: Any, usage: Any) -> None:
        cost = openrouter_stream_cost(usage)
        if cost is None or not (isinstance(response_id, str) and response_id):
            return
        with self._lock:
            self._costs[response_id] = cost

    def take(self, completion_response: Any) -> float | None:
        response_id = _response_id(completion_response)
        if response_id is None:
            return None
        with self._lock:
            return self._costs.pop(response_id, None)

    def clear(self) -> None:
        with self._lock:
            self._costs.clear()


streamed_openrouter_costs = StreamedOpenRouterCosts()


def litellm_cost_callback(
    kwargs: Any,
    completion_response: Any,
    _start_time: Any = None,
    _end_time: Any = None,
) -> None:
    """LiteLLM ``success_callback`` adapter; forwards observed cost to the active scan."""
    from airaider.report.model_prices import run_prices

    names = _response_model_names(kwargs, completion_response)
    # What the provider says it charged beats every price list.
    cost = _provider_reported_cost(completion_response)
    if cost is not None:
        run_prices.note_reported(names)
    else:
        cost = _fixed_response_cost(names, completion_response)
    if cost is None:
        cost = _litellm_response_cost(kwargs, completion_response)
    if cost is None:
        cost = _estimate_response_cost(kwargs, completion_response)
    reference = False
    if cost is None:
        cost = _reference_response_cost(names, completion_response)
        reference = cost is not None

    report_state = get_global_report_state()
    if report_state is None:
        return
    try:
        if cost is None:
            report_state.record_unpriced_llm_request()
        elif reference:
            report_state.record_observed_llm_cost(cost, reference=True)
        else:
            report_state.record_observed_llm_cost(cost)
    except Exception:
        logger.exception("Failed to record observed LiteLLM cost")


def _provider_reported_cost(completion_response: Any) -> float | None:
    cost = _usage_reported_cost(completion_response)
    # Recover the exact OpenRouter cost the streaming handler stashed for this
    # response: LiteLLM drops it from streamed usage, so nothing above sees it.
    streamed = streamed_openrouter_costs.take(completion_response)
    if cost is None:
        cost = streamed
    if cost is not None:
        return cost
    hidden = getattr(completion_response, "_hidden_params", None) or {}
    headers = hidden.get("additional_headers") or {} if isinstance(hidden, dict) else {}
    raw = headers.get("llm_provider-x-litellm-response-cost") if isinstance(headers, dict) else None
    try:
        value = float(raw) if raw is not None else None
    except (TypeError, ValueError):
        return None
    return value if value is not None and math.isfinite(value) and value > 0 else None


def _litellm_response_cost(kwargs: Any, completion_response: Any) -> float | None:
    """The cost LiteLLM computed itself, from its price map."""
    hidden = getattr(completion_response, "_hidden_params", None) or {}
    for source in (kwargs, hidden):
        value = source.get("response_cost") if isinstance(source, dict) else None
        if isinstance(value, int | float) and value > 0:
            return float(value)
    return None


def _fixed_response_cost(names: list[str], completion_response: Any) -> float | None:
    """Cost at the operator's own price, or zero for a model nobody bills per token."""
    from airaider.report.model_prices import fixed_price

    price = fixed_price(names[0]) if names else None
    if price is None:
        return None
    if price.is_free:
        return 0.0
    usage = _usage_payload(completion_response)
    if usage is None:
        return None
    return price.cost(
        int(usage.get("prompt_tokens") or 0), int(usage.get("completion_tokens") or 0)
    )


def _reference_response_cost(names: list[str], completion_response: Any) -> float | None:
    """Cost at the price in our own table, when no other source has one."""
    from airaider.report.model_prices import reference_price

    price = next((found for name in names if (found := reference_price(name))), None)
    usage = _usage_payload(completion_response)
    if price is None or usage is None:
        return None
    details = usage.get("prompt_tokens_details")
    cached: dict[str, Any] = details if isinstance(details, dict) else {}
    return price.cost(
        int(usage.get("prompt_tokens") or 0),
        int(usage.get("completion_tokens") or 0),
        cache_read=int(cached.get("cached_tokens") or 0),
        cache_write=int(cached.get("cache_creation_tokens") or 0),
    )


def _usage_reported_cost(completion_response: Any) -> float | None:
    """Provider-reported cost from the ``usage`` block (e.g. OpenRouter).

    Non-BYOK responses charge everything to ``usage.cost``. BYOK responses
    charge only the OpenRouter fee to ``usage.cost`` (often 0) and report the
    provider charge in ``usage.cost_details.upstream_inference_cost``, so the
    true BYOK total is the sum of the two.
    """
    usage: Any = getattr(completion_response, "usage", None)
    if usage is None and isinstance(completion_response, dict):
        usage = cast("dict[str, Any]", completion_response).get("usage")
    if usage is None:
        return None

    def _field(container: Any, name: str) -> Any:
        if isinstance(container, dict):
            return cast("dict[str, Any]", container).get(name)
        return getattr(container, name, None)

    total = 0.0
    usage_cost = _field(usage, "cost")
    if isinstance(usage_cost, int | float) and usage_cost > 0:
        total += float(usage_cost)

    if bool(_field(usage, "is_byok")):
        upstream = _field(_field(usage, "cost_details"), "upstream_inference_cost")
        if isinstance(upstream, int | float) and upstream > 0:
            total += float(upstream)

    return total if total > 0 else None


def _response_model_names(kwargs: Any, completion_response: Any) -> list[str]:
    """The called model with its provider prefix, then as LiteLLM named it."""
    model = kwargs.get("model") if isinstance(kwargs, dict) else None
    if not isinstance(model, str) or not model:
        if isinstance(completion_response, dict):
            model = cast("dict[str, Any]", completion_response).get("model")
        else:
            model = getattr(completion_response, "model", None)
    if not isinstance(model, str) or not model:
        return []

    litellm_params = kwargs.get("litellm_params") if isinstance(kwargs, dict) else None
    provider = (
        litellm_params.get("custom_llm_provider") if isinstance(litellm_params, dict) else None
    )
    if isinstance(provider, str) and provider and not model.startswith(f"{provider}/"):
        return [f"{provider}/{model}", model]
    return [model]


def _estimate_response_cost(kwargs: Any, completion_response: Any) -> float | None:
    """Best-effort LiteLLM cost-map estimate when no provider-reported cost exists.

    LiteLLM strips provider cost fields when rebuilding streamed responses and
    returns no ``response_cost`` for models missing from its cost map, so try
    the provider-prefixed name, the raw name, and the bare model name.
    """
    from litellm import completion_cost

    names = _response_model_names(kwargs, completion_response)
    usage_payload = _usage_payload(completion_response)
    if not names or usage_payload is None:
        return None

    candidates = list(names)
    if "/" in names[-1]:
        candidates.append(names[-1].rsplit("/", 1)[-1])

    for candidate in candidates:
        resolved = resolve_litellm_model(candidate)
        if not resolved:
            continue
        try:
            value = completion_cost(
                completion_response={"model": resolved, "usage": usage_payload},
                model=resolved,
            )
        except Exception:  # nosec B112  # noqa: BLE001, S112
            continue
        if isinstance(value, int | float) and value > 0:
            return float(value)
    return None


def _usage_payload(completion_response: Any) -> dict[str, Any] | None:
    """Token counts as a plain dict, detached from the response's provider metadata."""
    usage: Any = getattr(completion_response, "usage", None)
    if usage is None and isinstance(completion_response, dict):
        usage = cast("dict[str, Any]", completion_response).get("usage")
    if usage is None:
        return None
    if hasattr(usage, "model_dump"):
        usage = usage.model_dump()
    if not isinstance(usage, dict):
        return None
    payload = cast("dict[str, Any]", usage)
    if not payload.get("total_tokens") and not (
        payload.get("prompt_tokens") or payload.get("completion_tokens")
    ):
        return None
    return payload
