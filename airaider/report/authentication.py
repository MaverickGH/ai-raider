"""What the state of the test identities means for coverage and for the report.

Input is the ``authentication`` block of run.json, so this also works on finished runs.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from airaider.report.i18n import t


if TYPE_CHECKING:
    from collections.abc import Iterable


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


def timestamp_of(value: Any) -> float | None:
    """Seconds since the epoch of an ISO time in a run record."""
    try:
        moment = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return moment.replace(tzinfo=moment.tzinfo or UTC).timestamp()


def _recorded_at(entry: dict[str, Any]) -> float | None:
    if isinstance(at := entry.get("at"), int | float):
        return float(at)
    for key in ("updated_at", "created_at", "date"):
        if text := entry.get(key):
            return timestamp_of(str(text).removesuffix(" UTC").strip())
    return None


def session_gaps(run_record: dict[str, Any]) -> list[dict[str, Any]]:
    """Periods in which the session of an identity was not confirmed to work."""
    return _problems(run_record, "gaps")


def in_gap(entry: dict[str, Any], gaps: Iterable[dict[str, Any]]) -> dict[str, Any] | None:
    """The gap a recorded result falls into, if any.

    A result that names no identity counts for all of them, and one without a readable
    time counts for every gap: being repeated is what has to be shown.
    """
    used = entry.get("identities") or []
    at = _recorded_at(entry)
    for gap in gaps:
        if used and gap.get("identity") not in used:
            continue
        start, end = timestamp_of(gap.get("from")), timestamp_of(gap.get("to"))
        if at is None or ((start is None or at > start) and (end is None or at <= end)):
            return gap
    return None


def settle_gaps(block: dict[str, Any], entries: list[dict[str, Any]]) -> None:
    """Note in every gap how many results still rest on it; any makes the run incomplete."""
    for gap in block.get("gaps") or []:
        gap["unrepeated"] = sum(
            entry.get("outcome") != "needs_follow_up" and in_gap(entry, [gap]) is not None
            for entry in entries
        )
        if gap["unrepeated"]:
            block["complete"] = False


def without_gap_results(
    run_record: dict[str, Any], entries: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Coverage as it may be published: a result from a gap is open until it is repeated."""
    gaps = session_gaps(run_record)
    published = []
    for entry in entries:
        outcome = entry.get("outcome")
        gap = in_gap(entry, gaps) if outcome != "needs_follow_up" else None
        if gap is not None:
            evidence = (
                f"Recorded as '{outcome}' while the session of '{gap.get('identity')}' was not "
                f"confirmed ({_period(gap)}), so it must be repeated. {entry.get('evidence', '')}"
            ).strip()
            entry = {  # noqa: PLW2901 - the ledger itself stays as it was recorded
                **entry,
                "outcome": "needs_follow_up",
                "recorded_outcome": outcome,
                "evidence": evidence,
            }
        published.append(entry)
    return published


def _time(value: Any) -> str:
    at = timestamp_of(value)
    return datetime.fromtimestamp(at, UTC).strftime("%Y-%m-%d %H:%M:%S UTC") if at else ""


def _period(gap: dict[str, Any]) -> str:
    return f"{_time(gap.get('from'))} - {_time(gap.get('to')) or '...'}"


def gap_caveats(run_record: dict[str, Any]) -> list[str]:
    caveats = []
    for gap in session_gaps(run_record):
        what = "could not be verified" if gap.get("kind") == "unverified" else "did not work"
        count = gap.get("unrepeated")
        rest = (
            f"{count} result(s) recorded in this period were not repeated and count as open."
            if count
            else "No recorded result rests on this period."
        )
        caveats.append(
            f"The session of identity '{gap.get('identity')}' {what} for a part of the scan "
            f"({_period(gap)}). {rest}"
        )
    return caveats


def gap_lines(run_record: dict[str, Any]) -> list[str]:
    """One line per gap for the reports."""
    lines = []
    for gap in session_gaps(run_record):
        kind = "unverified" if gap.get("kind") == "unverified" else "expired"
        count = gap.get("unrepeated")
        rest = t("auth_gap_open_fmt").format(n=count) if count else t("auth_gap_settled")
        lines.append(f"{gap.get('identity')}: {_period(gap)}, {t(f'auth_gap_{kind}')}; {rest}")
    return lines


def rotating_identities(run_record: dict[str, Any]) -> list[str]:
    """Identities whose site changes the session cookie of a session that is alive."""
    return [
        str(row.get("name"))
        for row in _problems(run_record, "identities")
        if row.get("rotates_session_cookie") is True
    ]


def rotation_caveats(run_record: dict[str, Any]) -> list[str]:
    names = rotating_identities(run_record)
    if not names:
        return []
    return [
        f"The site changes the session cookie of {', '.join(names)} during a session. If it "
        "logged one of them in again without a word, for example with a 'remember me' cookie, "
        "the scan could not detect that its session had not worked before."
    ]


def warning_texts(run_record: dict[str, Any]) -> list[str]:
    """Pairs of identities that may be the same account."""
    return [
        f"{', '.join(str(name) for name in item.get('identities') or [])}: "
        f"{t('auth_same_user' if item.get('kind') == 'same_user' else 'auth_same_session')}"
        for item in _problems(run_record, "warnings")
        if item.get("kind") in ("same_user", "same_session")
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


def identity_failed(run_record: dict[str, Any]) -> bool:
    """Whether an identity did not work, as opposed to a gap that can be repeated."""
    if not is_incomplete(run_record):
        return False
    failed = any(
        item.get("problem") != "unused"
        for item in _problems(run_record, "problems", "earlier_problems")
    )
    return failed or not any(gap.get("unrepeated") for gap in session_gaps(run_record))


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
    parts = []
    if is_incomplete(run_record):
        lines = "\n".join(f"- {line}" for line in problem_lines(run_record))
        text = f"# {t('auth_incomplete')}\n\n{t('auth_incomplete_text')}\n\n{lines}"
        parts.append(text.rstrip())
    for title, items in (
        ("auth_gaps_title", gap_lines(run_record)),
        ("auth_rotation_title", rotating_identities(run_record)),
        ("auth_same_title", warning_texts(run_record)),
    ):
        if items:
            parts.append(f"{t(title)}:\n\n" + "\n".join(f"- {item}" for item in items))
    return "\n\n".join(parts)
