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


def is_incomplete(run_record: dict[str, Any]) -> bool:
    """Whether a test identity did not work for all or a part of the scan."""
    block = run_record.get("authentication")
    return isinstance(block, dict) and block.get("complete") is not True


def problem_lines(run_record: dict[str, Any], *, unused: bool = False) -> list[str]:
    """One line per identity that did not work, or per identity that no agent used."""
    lines: list[str] = []
    for item in _problems(run_record, "problems", "earlier_problems"):
        problem = str(item.get("problem"))
        if (problem == "unused") is not unused or not (unused or problem in _PROBLEM_TEXT):
            continue
        line = f"{item.get('identity')}: {t(f'auth_problem_{problem}')}"
        if line not in lines:
            lines.append(line)
    return lines


def authentication_notice(run_record: dict[str, Any]) -> str:
    """Markdown for the plain report, which has no audit sections; empty if nothing failed."""
    if not is_incomplete(run_record):
        return ""
    lines = "\n".join(f"- {line}" for line in problem_lines(run_record))
    return f"# {t('auth_incomplete')}\n\n{t('auth_incomplete_text')}\n\n{lines}".rstrip()
