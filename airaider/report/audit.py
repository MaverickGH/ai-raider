"""The audit sections of a report, built once and rendered by Markdown, HTML and PDF.

Each section is a list of :class:`Block` objects with plain text. Renderers escape that
text for their own format, so quoted target data stays inert everywhere. Template text
comes from :mod:`airaider.report.i18n`; everything else comes from the files of the run.

The report helps a professional tester document their work. It never states that a
standard is met, that a category passed, or that a person confirmed something they did
not record in the sign-off.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cached_property
from typing import TYPE_CHECKING, Any

from airaider.config import load_settings
from airaider.core.run_files import read_text
from airaider.engagement.restrictions import HELD_BACK_KEY, HeldBack, unjudged_actions
from airaider.engagement.run import enforcement_was_lost
from airaider.report.authentication import (
    gap_lines,
    identity_failed,
    is_incomplete,
    problem_lines,
    rotating_identities,
    warning_texts,
)
from airaider.report.branding import Branding, load_branding
from airaider.report.coverage_matrix import STATUSES, CoverageMatrix, build_matrix
from airaider.report.engagement import EngagementView, read_engagement
from airaider.report.i18n import LABELS, t
from airaider.report.lifecycle import proves_absence, without_withdrawn
from airaider.report.not_tested import describe_not_tested, not_tested_in
from airaider.report.severity import (
    SEVERITIES,
    count_severities,
    reduced_severity,
    serious_reductions,
    serious_withdrawals,
    severity_of,
    severity_rank,
)
from airaider.report.signoff import (
    NOT_REVIEWED,
    REVIEW_STATES,
    SIGNED,
    UNSIGNED,
    review_of,
    signoff_view,
)
from airaider.report.standards import WSTG, catalog, editions, map_finding
from airaider.report.unfinished import is_finished, unfinished_line
from airaider.report.url_masking import mask_data, mask_urls


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

_KEY_FINDINGS = 10
_CELL = 300


@dataclass(frozen=True)
class Block:
    """One piece of a section.

    ``kind`` is ``heading``, ``text``, ``note``, ``warning``, ``good``, ``fields`` (rows of
    label and value), ``list`` (rows of one item) or ``table`` (``head`` and ``rows``, with
    ``widths`` as shares of the page width).
    """

    kind: str
    text: str = ""
    rows: tuple[tuple[str, ...], ...] = ()
    head: tuple[str, ...] = ()
    widths: tuple[int, ...] = ()


def _show_cost_setting() -> bool:
    try:
        return load_settings().report.show_cost
    except ValueError:
        # Rendering needs no other setting, and the message could quote a key.
        logger.warning("The settings are invalid, so the report does not show the LLM cost")
        return False


@dataclass
class AuditContext:
    record: dict[str, Any]
    findings: list[dict[str, Any]]
    coverage: dict[str, Any] | None = None
    signoff_state: str = UNSIGNED
    signoff: dict[str, Any] | None = None
    branding: Branding = field(default_factory=Branding)
    #: Whether the report states the LLM cost and the model names.
    show_cost: bool = field(default_factory=_show_cost_setting)

    def __post_init__(self) -> None:
        """Every report is made from this object, so credentials in URLs end here."""
        self.record = mask_data(self.record)
        self.findings = mask_data(self.findings)
        self.coverage = mask_data(self.coverage)

    @cached_property
    def matrix(self) -> CoverageMatrix:
        return build_matrix(
            self.coverage,
            self.findings,
            run_completed=self.completed,
            forbidden=self.policy.forbidden if self.policy else (),
            login_incomplete=identity_failed(self.record),
            missing_part=bool(not_tested_in(self.record)),
        )

    @property
    def completed(self) -> bool:
        """Not for a run that lost its network enforcement, even if it was resumed to the end."""
        return proves_absence(self.record)

    @cached_property
    def policy(self) -> EngagementView | None:
        return read_engagement(self.record)

    @property
    def client(self) -> str:
        return self.branding.client.name or (self.policy.client if self.policy else "")

    def review(self, finding: dict[str, Any]) -> str:
        """The tester's decision, ignored as soon as the reviewed files changed."""
        if self.signoff_state != SIGNED:
            return NOT_REVIEWED
        return review_of(self.signoff, finding.get("id"))


def load_context(
    run_dir: Path,
    record: dict[str, Any],
    findings: list[dict[str, Any]],
    coverage: dict[str, Any] | None = None,
    *,
    show_cost: bool | None = None,
) -> AuditContext:
    """Collect what the audit sections need from a run directory.

    ``show_cost`` overrides the setting ``AIRAIDER_REPORT_SHOW_COST``.
    """
    if coverage is None:
        coverage = read_coverage(run_dir)
    findings = without_withdrawn(record, findings)
    state, document = signoff_view(run_dir)
    context = AuditContext(record, findings, coverage, state, document, load_branding(run_dir))
    if show_cost is not None:
        context.show_cost = show_cost
    return context


def read_coverage(run_dir: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(read_text(run_dir / "coverage.json"))
    except (OSError, ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def value_text(kind: str, value: Any) -> str:
    """A status or scan mode in the report language; an unknown value stays as it is."""
    key = f"{kind}_{value}"
    return t(key) if key in LABELS else str(value or t("not_recorded"))


# --- helpers ------------------------------------------------------------------------


def _clip(value: Any) -> str:
    text = " ".join(str(value or "").split())
    return text if len(text) <= _CELL else f"{text[: _CELL - 1]}…"


def _time(raw: Any) -> str:
    try:
        moment = datetime.fromisoformat(str(raw).replace(" UTC", "+00:00"))
    except ValueError:
        return t("not_recorded")
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    try:
        return moment.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    except (OverflowError, ValueError):
        return t("not_recorded")


def _filled(rows: list[tuple[str, str]]) -> tuple[tuple[str, str], ...]:
    return tuple(row for row in rows if row[1])


def _suppressed(finding: dict[str, Any]) -> bool:
    triage = finding.get("triage")
    return isinstance(triage, dict) and triage.get("active") is False


def _dicts(value: Any) -> list[dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def target_names(record: dict[str, Any]) -> list[str]:
    """Targets as the user gave them, without credentials in URLs."""
    names: list[str] = []
    raw = record.get("targets_info")
    for target in raw if isinstance(raw, list) else []:
        value = target
        if isinstance(target, dict):
            value = target.get("original") or target.get("target") or target.get("value")
        if name := str(value or "").strip():
            names.append(mask_urls(name))
    return names


def models_used(record: dict[str, Any]) -> list[str]:
    usage = record.get("llm_usage")
    agents = _dicts(usage.get("agents")) if isinstance(usage, dict) else []
    return sorted({str(agent["model"]) for agent in agents if agent.get("model")})


def cost_field(context: AuditContext) -> tuple[str, str] | None:
    """Label and amount of the LLM cost; the label tells when a part of it is an estimate.

    ``None`` when no cost is recorded, or the operator did not ask for it in reports.
    """
    if not context.show_cost:
        return None
    usage = context.record.get("llm_usage")
    cost = usage.get("cost") if isinstance(usage, dict) else None
    if not isinstance(usage, dict) or not isinstance(cost, int | float) or isinstance(cost, bool):
        return None
    label = "llm_cost_estimate" if usage.get("cost_is_estimate") is True else "llm_cost"
    return t(label), f"${cost:.2f}"


def _tester(document: dict[str, Any]) -> str:
    tester = document["tester"]
    parts = (tester.get(key) for key in ("name", "credentials", "organization"))
    return ", ".join(str(part) for part in parts if part)


def prose(record: dict[str, Any]) -> tuple[str, list[tuple[str, str]]]:
    """The agent's own text: its executive summary, then ``(label, text)`` of the rest."""
    results = record.get("scan_results")
    if not isinstance(results, dict):
        return "", []

    def text(key: str) -> str:
        value = results.get(key)
        return value.strip() if isinstance(value, str) else ""

    keys = ("methodology", "technical_analysis", "recommendations")
    return text("executive_summary"), [(t(key), text(key)) for key in keys if text(key)]


# --- sections -----------------------------------------------------------------------


def review_notice(context: AuditContext) -> Block:
    """The line every report carries at the top: who reviewed it, or that nobody did."""
    if context.signoff_state == UNSIGNED:
        return Block("warning", f"{t('review_none')}. {t('review_none_detail')}")
    if context.signoff_state != SIGNED or context.signoff is None:
        return Block("warning", f"{t('review_none')}. {t('review_changed')}")
    counts = dict.fromkeys(REVIEW_STATES, 0)
    for item in context.signoff["findings"]:
        counts[item["review"]] += 1
    text = t("review_by_fmt").format(
        tester=_tester(context.signoff), date=_time(context.signoff["signed_at"])
    )
    summary = ", ".join(f"{t(f'count_{state}')}: {n}" for state, n in counts.items())
    text = f"{text} {t('review_findings_fmt').format(summary=summary)}"
    return Block("warning" if counts[NOT_REVIEWED] else "good", text)


def branding_fields(context: AuditContext) -> tuple[tuple[str, str], ...]:
    rows = [(t("client"), context.client), (t("tester_company"), context.branding.tester.name)]
    return _filled(rows)


def authentication_blocks(context: AuditContext) -> list[Block]:
    """Test identities that did not work or were not used. Nothing for a run without any."""
    blocks: list[Block] = []
    if is_incomplete(context.record):
        blocks.append(Block("warning", f"{t('auth_incomplete')}. {t('auth_incomplete_text')}"))
        if lines := problem_lines(context.record):
            blocks.append(_list(lines))
    if unused := problem_lines(context.record, unused=True):
        blocks += [Block("text", f"{t('auth_unused_title')}:"), _list(unused)]
    if gaps := gap_lines(context.record):
        blocks += [Block("text", f"{t('auth_gaps_title')}:"), _list(gaps)]
    if rotating := rotating_identities(context.record):
        blocks += [Block("text", f"{t('auth_rotation_title')}:"), _list(rotating)]
    if same := warning_texts(context.record):
        blocks += [Block("warning", f"{t('auth_same_title')}:"), _list(same)]
    return blocks


def management_blocks(context: AuditContext) -> list[Block]:
    """Facts for a reader who will not open the technical part."""
    active = [finding for finding in context.findings if not _suppressed(finding)]
    counts = count_severities(active)
    matrix = context.matrix
    coverage = ", ".join(f"{t(f'cov_{s}').lower()}: {matrix.count(s)}" for s in STATUSES)
    fields = (
        (t("mgmt_active"), str(len(active))),
        (t("mgmt_by_severity"), ", ".join(f"{t(f'sev_{k}')}: {v}" for k, v in counts.items())),
        (t("mgmt_triaged"), str(len(context.findings) - len(active))),
        (t("mgmt_coverage"), t("mgmt_coverage_fmt").format(n=len(matrix.rows), summary=coverage)),
    )
    blocks = [*authentication_blocks(context), Block("fields", rows=fields)]
    if line := unfinished_line(context.record):
        blocks.insert(0, Block("warning", line))
    ordered = sorted(active, key=severity_rank)[:_KEY_FINDINGS]
    if ordered:
        rows = tuple(
            (
                _clip(finding.get("id")),
                t(f"sev_{severity_of(finding)}"),
                _clip(finding.get("title") or t("untitled_finding")),
                t(f"review_{context.review(finding)}"),
            )
            for finding in ordered
        )
        head = ("ID", t("severity"), t("finding"), t("tester_review"))
        blocks += [
            Block("heading", t("mgmt_key_findings")),
            Block("table", head=head, rows=rows, widths=(14, 17, 47, 22)),
        ]
        if len(active) > len(ordered):
            blocks.append(Block("note", t("mgmt_more_fmt").format(n=len(active) - len(ordered))))
    for kind, entries in (
        ("withdrawn", serious_withdrawals(context.record)),
        ("reduced", serious_reductions(context.record)),
    ):
        if not entries:
            continue
        columns = ("ID", t("severity"), t("finding"), t(f"{kind}_by"), t("withdrawn_reason"))
        gone = tuple(
            (
                _clip(entry.get("id")),
                reduced_severity(entry),
                _clip(entry.get("title") or t("untitled_finding")),
                _clip(entry.get("agent_name") or entry.get("agent_id") or t("agent")),
                _clip(entry.get("reason")),
            )
            for entry in entries
        )
        blocks += [
            Block("heading", t(f"{kind}_serious")),
            Block("text", t(f"{kind}_note")),
            Block("table", head=columns, rows=gone, widths=(13, 13, 27, 15, 32)),
        ]
    return blocks


def _scope_fields(context: AuditContext) -> tuple[tuple[str, str], ...]:
    missing = t("not_recorded")
    policy = context.policy or EngagementView()
    rows = [
        (t("client"), context.client),
        (t("engagement_name"), policy.name),
        (t("engagement_ref"), policy.reference),
        (t("authorization"), policy.authorization or missing),
        (t("targets"), "; ".join(target_names(context.record)) or missing),
        (t("policy_scope"), "; ".join(policy.in_scope)),
        (t("exclusions"), "; ".join(policy.excluded) or t("exclusions_none")),
        (t("forbidden_actions"), ", ".join(policy.forbidden)),
        (t("rate_limit"), policy.rate_limit),
        (t("testing_window"), policy.window),
        (t("policy_hash"), policy.sha256),
    ]
    return _filled(rows)


def _triage_text(record: dict[str, Any]) -> str:
    source = record.get("triage_source")
    if not isinstance(source, dict):
        return ""
    count = source.get("decisions", 0)
    if source.get("kind") == "base_revision":
        text = t("triage_from_base_fmt").format(
            n=count, ref=source.get("ref"), commit=source.get("commit")
        )
    elif source.get("kind") == "file":
        text = t("triage_from_file_fmt").format(n=count, path=source.get("path"))
    else:
        text = t("triage_not_applied")
    ignored = source.get("ignored")
    if isinstance(ignored, list) and ignored:
        text += " " + t("triage_ignored_fmt").format(n=len(ignored))
    return text


def _run_fields(context: AuditContext) -> tuple[tuple[str, str], ...]:
    record = context.record
    missing = t("not_recorded")
    versions = record.get("tool_versions")
    names = ", ".join(str(v) for v in versions) if isinstance(versions, list) else ""
    rows = [
        (t("started"), _time(record.get("start_time"))),
        (t("completed"), _time(record.get("end_time"))),
        (t("scan_status"), value_text("status", record.get("status"))),
        (t("scan_mode"), value_text("mode", record.get("scan_mode"))),
        (t("tool_version"), f"{t('brand')}, {t('version')}: {names or missing}"),
        (t("models"), (", ".join(models_used(record)) or missing) if context.show_cost else ""),
        cost_field(context) or ("", ""),
        (t("triage_decisions"), _triage_text(record)),
    ]
    return _filled(rows)


def _limitations(context: AuditContext) -> list[str]:
    record, coverage = context.record, context.coverage or {}
    items = [t("lim_point_in_time"), t("lim_ai"), t("lim_absence")]
    if not is_finished(record):
        status = value_text("status", record.get("status"))
        items.append(t("lim_incomplete_fmt").format(status=status))
    if enforcement_was_lost(record):
        items.append(t("results_incomplete"))
    stopped = {
        "lim_held_back_fmt": HeldBack(record.get(HELD_BACK_KEY)).count,
        "lim_unjudged_fmt": unjudged_actions(record),
    }
    items += [t(label).format(n=count) for label, count in stopped.items() if count]
    if context.policy and context.policy.forbidden:
        actions = ", ".join(context.policy.forbidden)
        items.append(t("lim_forbidden_fmt").format(actions=actions))
    if context.matrix.out_of_scope:
        items.append(t("lim_out_of_scope_fmt").format(n=context.matrix.out_of_scope))
    items += describe_not_tested(not_tested_in(record))
    diff_scope = record.get("diff_scope")
    if isinstance(diff_scope, dict) and diff_scope.get("active"):
        items.append(t("lim_diff_scope"))
    if record.get("scan_mode") == "quick":
        items.append(t("lim_quick"))
    if is_incomplete(record):
        items.append(t("auth_incomplete_text"))
    if not context.matrix.has_data:
        items.append(t("lim_no_coverage"))
    elif not context.matrix.complete:
        items.append(t("lim_coverage_incomplete"))
    if withdrawn := _dicts(record.get("deleted_vulnerability_reports")):
        items.append(t("lim_withdrawn_fmt").format(n=len(withdrawn)))
    if gaps := len(_dicts(coverage.get("gaps"))):
        items.append(t("lim_gaps_fmt").format(n=gaps))
    return [*items, t("lim_pci"), t("lim_no_certification")]


def _list(items: list[str]) -> Block:
    return Block("list", rows=tuple((item,) for item in items))


def engagement_blocks(context: AuditContext) -> list[Block]:
    return [
        Block("heading", t("scope_heading")),
        Block("fields", rows=_scope_fields(context)),
        Block("heading", t("execution_heading")),
        Block("fields", rows=_run_fields(context)),
        Block("heading", t("approach")),
        Block("text", t("ai_statement")),
        Block("text", t("method_text").format(wstg=catalog(WSTG)["version"])),
        _list([t(f"method_ref_{key}") for key in ("nist", "ptes", "wstg")]),
        Block("heading", t("limitations")),
        _list(_limitations(context)),
    ]


def coverage_blocks(context: AuditContext) -> list[Block]:
    matrix = context.matrix
    rows = tuple(
        (
            f"{row.id} {row.name}",
            t(f"cov_{row.status}"),
            t("cov_tests_fmt").format(done=len(row.tests), total=row.total),
            str(row.records),
            str(row.findings),
        )
        for row in matrix.rows
    )
    keys = ("cov_category", "cov_status", "cov_tests", "cov_records", "findings_section")
    head = tuple(t(key) for key in keys)
    blocks = [Block("text", t("cov_intro").format(wstg=catalog(WSTG)["version"]))]
    if not matrix.has_data:
        blocks.append(Block("warning", t("cov_no_data")))
    if matrix.missing_part:
        blocks.append(Block("warning", t("cov_missing_part")))
    blocks.append(Block("table", head=head, rows=rows, widths=(38, 19, 16, 13, 14)))
    blocks.append(_list([f"{t(f'cov_{s}')}: {t(f'cov_{s}_means')}" for s in STATUSES]))
    named = [f"{test} {title}" for row in matrix.rows for test, title in row.tests.items()]
    if named:
        blocks += [Block("heading", t("cov_named_tests")), _list(named)]
    if matrix.without_evidence:
        blocks += [
            Block("heading", t("cov_no_evidence")),
            Block("note", t("cov_no_evidence_note")),
            _list([_clip(record) for record in matrix.without_evidence]),
        ]
    if matrix.unmatched:
        blocks += [
            Block("heading", t("cov_unmatched")),
            Block("note", t("cov_unmatched_note")),
            _list([_clip(area) for area in matrix.unmatched]),
        ]
    return blocks


def standards_blocks(context: AuditContext) -> list[Block]:
    blocks = [Block("text", t("std_intro"))]
    if context.findings:
        rows = tuple(
            (
                f"{_clip(finding.get('id'))} {_clip(finding.get('cwe'))}".strip(),
                *(
                    ", ".join(ref.id for ref in mapping.references) or t("not_mapped")
                    for mapping in map_finding(finding)
                ),
            )
            for finding in context.findings
        )
        head = (t("finding"), "Top 10", "API Top 10", "WSTG", "ASVS", "PCI DSS")
        blocks.append(Block("table", head=head, rows=rows, widths=(15, 15, 15, 21, 19, 15)))
    blocks.append(Block("heading", t("std_editions")))
    blocks.append(_list([f"{name} {version}: {url}" for name, version, url in editions()]))
    return blocks


def signoff_blocks(context: AuditContext) -> list[Block]:
    document = context.signoff
    if document is None or context.signoff_state != SIGNED:
        return [review_notice(context), Block("text", t("signoff_how"))]
    tester = document["tester"]
    fields = [
        (t("reviewer"), str(tester.get("name") or "")),
        (t("credentials"), str(tester.get("credentials") or "")),
        (t("organization"), str(tester.get("organization") or "")),
        (t("signed_at"), _time(document["signed_at"])),
        (t("statement"), str(document.get("statement") or "")),
    ]
    blocks = [Block("fields", rows=_filled(fields))]
    if document["findings"]:
        rows = tuple(
            (_clip(item["id"]), _clip(item.get("title")), t(f"review_{item['review']}"))
            for item in document["findings"]
        )
        head = ("ID", t("finding"), t("tester_review"))
        blocks.append(Block("table", head=head, rows=rows, widths=(18, 57, 25)))
    hashes = tuple((str(item["path"]), str(item["sha256"])) for item in document["evidence"])
    if sealed := document.get("audit_log"):
        hashes += ((f"audit.jsonl ({t('final_hash')})", str(sealed["final_hash"])),)
    blocks += [
        Block("heading", t("signoff_hashes")),
        Block("table", head=(t("file"), "SHA-256"), rows=hashes, widths=(36, 64)),
        Block("note", t("signoff_integrity_note")),
    ]
    return blocks


__all__ = [
    "SEVERITIES",
    "AuditContext",
    "Block",
    "branding_fields",
    "cost_field",
    "coverage_blocks",
    "engagement_blocks",
    "load_context",
    "management_blocks",
    "models_used",
    "prose",
    "read_coverage",
    "review_notice",
    "severity_of",
    "signoff_blocks",
    "standards_blocks",
    "target_names",
    "value_text",
]
