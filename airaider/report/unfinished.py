"""Why a run did not finish, in one line that the console and the report share."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from airaider.engagement.run import enforcement_was_lost
from airaider.report.i18n import LABELS, t


if TYPE_CHECKING:
    from collections.abc import Mapping


#: What the exit path can say when nothing recorded a more exact cause.
STATUS_REASONS = {"failed": "error", "interrupted": "interrupted", "stopped": "no_final_report"}


def is_finished(run_record: Mapping[str, Any]) -> bool:
    """Whether the root agent delivered its final report. Every other status is unfinished."""
    return run_record.get("status") == "completed"


def unfinished_line(run_record: Mapping[str, Any]) -> str | None:
    """One line saying that the scan is incomplete and why, or None for a finished scan."""
    status = str(run_record.get("status") or "")
    if enforcement_was_lost(run_record):
        # Stays true if the run is resumed and then finishes: part of it saw dead targets.
        return f"{t('unfinished')}: {t('unfinished_network_enforcement_lost')}"
    if is_finished(run_record):
        return None
    cause = run_record.get("pause" if status == "paused" else "stop")
    reason = str(cause.get("reason") or "") if isinstance(cause, dict) else ""
    for key in (reason, STATUS_REASONS.get(status, status)):
        if f"unfinished_{key}" in LABELS:
            return f"{t('unfinished')}: {t(f'unfinished_{key}')}"
    return f"{t('unfinished')}: {t('unfinished_unknown')}"
