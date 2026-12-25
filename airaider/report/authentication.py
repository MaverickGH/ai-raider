"""What the state of the test identities means for coverage and for the report.

Input is the ``authentication`` block of run.json, so this also works on finished runs.
"""

from __future__ import annotations

from typing import Any

from airaider.report.i18n import t


_PROBLEM_TEXT = {
    "failed": "could not log in",
    "locked": "was stopped after repeated failed logins",
    "lost": "lost its session during the scan",
    "outage": "had no working session for a part of the scan",
    "unverified": "has a session that could not be verified",
    "not_checked": "never logged in",
}


def _problems(run_record: dict[str, Any], *keys: str) -> list[dict[str, Any]]:
    block = run_record.get("authentication")
    if not isinstance(block, dict):
        return []
    return [
        item
        for key in keys
        for item in (block.get(key) if isinstance(block.get(key), list) else None) or []
        if isinstance(item, dict)
    ]


def authentication_caveats(run_record: dict[str, Any]) -> list[str]:
    """Reasons why the scan cannot be read as complete, one per affected identity."""
    caveats: list[str] = []
    for item in _problems(run_record, "problems", "earlier_problems"):
        if text := _PROBLEM_TEXT.get(str(item.get("problem"))):
            reason = f" ({item['reason']})" if item.get("reason") else ""
            caveat = (
                f"Authenticated coverage is incomplete: identity '{item.get('identity')}' "
                f"{text}{reason}. Surfaces that need it are not proven clean."
            )
            if caveat not in caveats:
                caveats.append(caveat)
    return caveats


def authentication_gaps(
    run_record: dict[str, Any], entries: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Identities that were provided but never used, or used without any coverage row."""
    block = run_record.get("authentication")
    if not isinstance(block, dict):
        return []
    recorded = {name for entry in entries for name in entry.get("identities") or []}
    gaps: list[dict[str, Any]] = []
    for identity in block.get("identities") or []:
        name = identity.get("name")
        if identity.get("method") == "none" or name in recorded:
            continue
        used = bool(identity.get("sessions_issued"))
        gaps.append(
            {
                "kind": "identity_not_recorded" if used else "identity_unused",
                "identity": name,
                "detail": (
                    f"Identity '{name}' was used, but no coverage entry names it."
                    if used
                    else f"Identity '{name}' was provided, but no agent asked for its session. "
                    "Nothing was tested with its access rights."
                ),
            }
        )
    return gaps


def authentication_notice(run_record: dict[str, Any]) -> str:
    """Report section about identities that did not work or were not used; empty if fine."""
    lines: dict[bool, list[str]] = {True: [], False: []}
    for item in _problems(run_record, "problems", "earlier_problems"):
        problem = str(item.get("problem"))
        if problem != "unused" and problem not in _PROBLEM_TEXT:
            continue
        line = f"- **{item.get('identity')}**: {t(f'auth_problem_{problem}')}"
        if line not in lines[problem == "unused"]:
            lines[problem == "unused"].append(line)
    sections: list[str] = []
    if lines[False]:
        sections += [
            f"# {t('auth_incomplete')}",
            t("auth_incomplete_text"),
            "\n".join(lines[False]),
        ]
    if lines[True]:
        sections += [f"# {t('auth_unused_title')}", "\n".join(lines[True])]
    return "\n\n".join(sections)
