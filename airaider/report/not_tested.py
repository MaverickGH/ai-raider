"""Parts of a target that the agents never got to see.

The disposable copy lacks what the user left out, may not read, or what could not be copied
safely. Whoever reads the report has to know that, so the lists are kept in ``run.json``
under ``not_tested``, one entry for each target.
"""

from __future__ import annotations

import json
from typing import Any

from airaider.report.i18n import t


_MAX_KEPT = 1000
_MAX_SHOWN = 20


def not_tested_part(
    target: str,
    *,
    unreadable: list[str],
    excluded: dict[str, int],
    git_configurations: list[str],
) -> dict[str, Any] | None:
    """The entry for one target, or ``None`` if nothing is missing."""
    if not (unreadable or excluded or git_configurations):
        return None
    return {
        "target": target,
        "unreadable": unreadable[:_MAX_KEPT],
        "unreadable_count": len(unreadable),
        "excluded": excluded,
        "git_configurations": git_configurations[:_MAX_KEPT],
    }


def not_tested_in(record: dict[str, Any]) -> list[dict[str, Any]]:
    """The entries of a run record."""
    parts = record.get("not_tested")
    return [part for part in parts if isinstance(part, dict)] if isinstance(parts, list) else []


def add_not_tested(record: dict[str, Any], sources: list[dict[str, Any]]) -> None:
    """Note what the copies of *sources* lack.

    The entries of earlier parts of a resumed run stay: its coverage records are from then.
    """
    parts = not_tested_in(record)
    for source in sources:
        part = source.get("not_tested")
        if isinstance(part, dict) and part not in parts:
            parts.append(part)
    if parts:
        record["not_tested"] = parts


def describe_not_tested(parts: list[dict[str, Any]]) -> list[str]:
    """One sentence for each kind of missing files, in the language of the report."""
    lines = []
    for part in parts:
        target = str(part.get("target") or "")
        names, count = _names(part.get("unreadable")), part.get("unreadable_count")
        if names:
            total = count if isinstance(count, int) else len(names)
            shown = _shown(names, total)
            lines.append(t("lim_unreadable_fmt").format(target=target, n=total, names=shown))
        if patterns := _names(list(part.get("excluded") or {})):
            shown = _shown(patterns, len(patterns))
            lines.append(t("lim_excluded_fmt").format(target=target, names=shown))
        if names := _names(part.get("git_configurations")):
            shown = _shown(names, len(names))
            lines.append(t("lim_git_configuration_fmt").format(target=target, names=shown))
    return lines


def _names(value: Any) -> list[str]:
    return [str(name) for name in value] if isinstance(value, list) else []


def _shown(names: list[str], total: int) -> str:
    # The files belong to the project under test, so their names may hold line breaks.
    shown = ", ".join(json.dumps(name, ensure_ascii=False) for name in names[:_MAX_SHOWN])
    more = total - min(len(names), _MAX_SHOWN)
    return shown + (t("names_more_fmt").format(n=more) if more > 0 else "")


__all__ = ["add_not_tested", "describe_not_tested", "not_tested_in", "not_tested_part"]
