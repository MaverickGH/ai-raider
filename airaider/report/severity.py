"""One reading of severities, shared by the reports, the console and the build gate.

A value outside the scale fails the build, so it must not be shown as something harmless.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping


SEVERITIES = ("critical", "high", "medium", "low", "info")
UNKNOWN = "unknown"
_SAME_AS_INFO = ("informational", "none")
#: Findings whose severity is unknown come after the ones known to be serious.
_RANKS = ("critical", "high", UNKNOWN, "medium", "low", "info")
_SERIOUS = ("critical", "high", UNKNOWN)


def severity_of(finding: Mapping[str, Any]) -> str:
    """One of :data:`SEVERITIES`, or :data:`UNKNOWN` for a missing or strange value."""
    severity = str(finding.get("severity") or "").strip().lower()
    if severity in _SAME_AS_INFO:
        return "info"
    return severity if severity in SEVERITIES else UNKNOWN


def severity_rank(finding: Mapping[str, Any]) -> int:
    """Sort key: the most severe first."""
    return _RANKS.index(severity_of(finding))


def count_severities(findings: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """Findings by severity. ``unknown`` is there only when it occurs."""
    counts = dict.fromkeys(SEVERITIES, 0)
    for finding in findings:
        severity = severity_of(finding)
        counts[severity] = counts.get(severity, 0) + 1
    return counts


def peak_severity(report: Mapping[str, Any]) -> str:
    """The highest severity a report ever had, so that lowering it first changes nothing."""
    history = report.get("update_history")
    earlier = [
        {"severity": entry["previous_severity"]}
        for entry in (history if isinstance(history, list) else [])
        if isinstance(entry, dict) and entry.get("previous_severity") is not None
    ]
    return severity_of(min([report, *earlier], key=severity_rank))


def is_serious(severity: str) -> bool:
    """High, critical, or not known to be less."""
    return severity in _SERIOUS


def serious_withdrawals(run_record: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Withdrawn reports that were high or critical at some point, as the run recorded them."""
    entries = run_record.get("deleted_vulnerability_reports")
    serious = []
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, dict):
            # Runs of earlier versions have only the severity at the time of the withdrawal.
            peak = severity_of({"severity": entry.get("peak_severity") or entry.get("severity")})
            if is_serious(peak):
                serious.append({**entry, "peak_severity": peak})
    return serious


__all__ = [
    "SEVERITIES",
    "UNKNOWN",
    "count_severities",
    "is_serious",
    "peak_severity",
    "serious_withdrawals",
    "severity_of",
    "severity_rank",
]
