"""Which recorded work the rules of an engagement kept from happening.

Agents write the coverage ledger themselves. A row about an address outside of the policy,
or about one where an action was stopped, must not count as a completed test, whatever
outcome the agent gave it.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlsplit


if TYPE_CHECKING:
    from collections.abc import Iterable

    from airaider.engagement.policy import EngagementPolicy


#: Key of a ledger row in coverage.json, with one of the two values below.
RESTRICTED_KEY = "restricted_by"
OUT_OF_SCOPE = "out_of_scope"
HELD_BACK = "held_back"

#: Key in run.json: how many actions did not run, and what they were aimed at.
HELD_BACK_KEY = "held_back_actions"
_MAX_TARGETS = 500

_URL_RE = re.compile(r"\b(?:https?|wss?)://[^\s\"'`<>|;,)\]}]+", re.IGNORECASE)
_PATH_RE = re.compile(r"(?<![\w.:/-])/[\w\-./%~{}:@]+")
_HOST_RE = re.compile(
    r"(?<![\w.@/-])(?:[a-z0-9_-]+\.)+[a-z0-9-]+(?::\d+)?(?![\w.-])", re.IGNORECASE
)


class HeldBack:
    """What was stopped during a run, kept over a resume."""

    def __init__(self, recorded: Any = None) -> None:
        recorded = recorded if isinstance(recorded, dict) else {}
        count, targets = recorded.get("count"), recorded.get("targets")
        self.count = count if isinstance(count, int) else 0
        self.targets = dict.fromkeys(map(str, targets if isinstance(targets, list) else []))

    def add(self, targets: Iterable[str]) -> None:
        self.count += 1
        for target in targets:
            if len(self.targets) < _MAX_TARGETS:
                self.targets[target] = None

    def record(self) -> dict[str, Any]:
        return {"count": self.count, "targets": list(self.targets)}


def _place(target: str) -> tuple[str, str] | None:
    """Host and path of a URL or a bare host, in one spelling."""
    try:
        parts = urlsplit(target if "://" in target else f"//{target}")
        host = parts.hostname
    except ValueError:
        return None
    return (host.rstrip("."), unquote(parts.path).rstrip("/") or "/") if host else None


def _held_back_here(surface: str, held: set[tuple[str, str]]) -> bool:
    without_urls = _URL_RE.sub(" ", surface)
    named = [*_URL_RE.findall(surface), *_HOST_RE.findall(without_urls)]
    if any(_place(name) in held for name in named):
        return True
    paths = {unquote(path).rstrip("/.:") for path in _PATH_RE.findall(without_urls)}
    return any(path != "/" and path in paths for _, path in held)


def restriction(
    surface: str, policy: EngagementPolicy | None, held_targets: Iterable[str]
) -> str | None:
    """Why the work a ledger row describes was not done, or not done completely."""
    if policy is not None:
        urls = _URL_RE.findall(surface)
        hosts = _HOST_RE.findall(_URL_RE.sub(" ", surface))
        excluded = [url for url in urls if policy.is_url_excluded(url)]
        # Anything with a dot looks like a host, so a bare name only counts when it is excluded.
        excluded += [host for host in hosts if policy.is_url_excluded(f"http://{host}")]
        if urls and not any(policy.is_url_allowed(url) for url in urls):
            return OUT_OF_SCOPE
        if excluded:
            return HELD_BACK if urls else OUT_OF_SCOPE
    held = {place for target in held_targets if (place := _place(target))}
    return HELD_BACK if _held_back_here(surface, held) else None


__all__ = [
    "HELD_BACK",
    "HELD_BACK_KEY",
    "OUT_OF_SCOPE",
    "RESTRICTED_KEY",
    "HeldBack",
    "restriction",
]
