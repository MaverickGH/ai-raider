"""Which recorded work the rules of an engagement kept from happening.

Agents write the coverage ledger themselves. A row about an address outside of the policy,
or about one where an action was stopped, must not count as a completed test, whatever
outcome the agent gave it. A retest asks the same before it calls a finding fixed.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlsplit


if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from airaider.engagement.policy import EngagementPolicy


#: How the answer to a stopped action starts. The agents quote it, so the reports look for it.
APPROVALS_REFUSAL = "Blocked by action approvals"
POLICY_REFUSAL = "Refused by the engagement policy"
REFUSALS = (APPROVALS_REFUSAL, POLICY_REFUSAL)

#: Key of a ledger row in coverage.json, with one of the two values below.
RESTRICTED_KEY = "restricted_by"
OUT_OF_SCOPE = "out_of_scope"
HELD_BACK = "held_back"

#: Key in run.json: how many actions did not run, and what they were aimed at.
HELD_BACK_KEY = "held_back_actions"
_MAX_TARGETS = 500

#: Under "action_approvals" in run.json: actions blocked because the judge gave no answer.
UNJUDGED_KEY = "unjudged"

_URL_RE = re.compile(r"\b(?:https?|wss?)://[^\s\"'`<>|;,)\]}]+", re.IGNORECASE)
_PATH_RE = re.compile(r"(?<![\w.:/-])/[\w\-./%~{}:@]+")
_HOST_RE = re.compile(
    r"(?<![\w.@/-])(?:[a-z0-9_-]+\.)+[a-z0-9-]+(?::\d+)?(?![\w.-])", re.IGNORECASE
)
# A part of a path that names one object of many: a number or a long id.
_VARIABLE_RE = re.compile(r"^(?:\d+|[0-9a-f-]{16,})$", re.IGNORECASE)
# A part that stands for any value: {id}, :id, <id>, * or a variable of the shell. A path taken
# out of a text can end inside of the braces.
_PLACEHOLDER_RE = re.compile(r"[{<*$]|^:\w")
# One that can stand for several parts: **, {rest:path}, {proxy+}, :rest*.
_REST_RE = re.compile(r"\*\*|\{[^}]*(?::path|[*+])|^:\w+[*+]")
# The sandbox reaches the tester's own machine under another name.
_OWN_MACHINE = frozenset(
    {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}  # nosec B104
)


class HeldBack:
    """What was stopped during a run, kept over a resume."""

    def __init__(self, recorded: Any = None) -> None:
        recorded = recorded if isinstance(recorded, dict) else {}
        count, targets = recorded.get("count"), recorded.get("targets")
        self.count = count if isinstance(count, int) else 0
        self.targets = dict.fromkeys(map(str, targets if isinstance(targets, list) else []))
        #: Some action did not say what it was aimed at, or there was no room to note it.
        self.unclear = recorded.get("unclear") is True or (self.count > 0 and not self.targets)

    def add(self, targets: Iterable[str]) -> None:
        self.count += 1
        named = False
        for target in targets:
            if target in self.targets or len(self.targets) < _MAX_TARGETS:
                self.targets[target] = None
                named = named or _place(target) is not None
            else:
                self.unclear = True
        self.unclear = self.unclear or not named

    def record(self) -> dict[str, Any]:
        return {
            "count": self.count,
            "targets": list(self.targets),
            **({"unclear": True} if self.unclear else {}),
        }

    def may_concern(self, target: str, endpoint: str = "") -> bool:
        """Whether a stopped action may have been part of the test of this place.

        Only an action that clearly went elsewhere is left out: to another host, or to
        another path of the same one. A ledger row asks :func:`restriction`, which wants a
        match; here a doubt is enough, because a fix would be claimed without a test.
        """
        if not self.count:
            return False
        surface = f"{target} {endpoint}"
        places = _finding_places(target, endpoint)
        held = {place for name in self.targets if (place := _place(name))}
        return (
            self.unclear
            or not places
            or restriction(surface, None, self.targets) is not None
            or any(_may_be_same(*mine, *other) for mine in places for other in held)
        )


def unjudged_actions(run_record: Mapping[str, Any]) -> int:
    """How many actions were blocked by a fault, not by a rule or a verdict.

    Kept over a resume, because nobody knows whether it repeated them.
    """
    approvals = run_record.get("action_approvals")
    count = approvals.get(UNJUDGED_KEY) if isinstance(approvals, dict) else None
    return count if isinstance(count, int) else 0


def _place(target: str) -> tuple[str, str] | None:
    """Host and path of a URL or a bare host, in one spelling."""
    if target.startswith("mcp:"):
        return None
    try:
        parts = urlsplit(target if "://" in target else f"//{target}")
        host = parts.hostname
    except ValueError:
        return None
    return (host.rstrip("."), unquote(parts.path).rstrip("/") or "/") if host else None


def _finding_places(target: str, endpoint: str) -> set[tuple[str, str]]:
    """Where a finding is. Its endpoint may be a URL, a path or a few words.

    A finding in source code names no host, which is given as an empty one.
    """
    bases = {place for url in _URL_RE.findall(target) if (place := _place(url))}
    if not bases:
        bases = {place for name in _HOST_RE.findall(target) if (place := _place(name))}
    urls = {place for url in _URL_RE.findall(endpoint) if (place := _place(url))}
    paths = _PATH_RE.findall(_URL_RE.sub(" ", endpoint))
    under = {
        (host, unquote(path).rstrip("/") or "/")
        for host, base in bases or {("", "/")}
        for name in paths
        for path in (name, f"{base.rstrip('/')}{name}")
    }
    return urls | under or bases


def _is_address(host: str) -> bool:
    return ":" in host or re.fullmatch(r"[\d.]+", host) is not None


def _may_be_same(host: str, path: str, held_host: str, held_path: str) -> bool:
    if not host or held_host in _OWN_MACHINE:
        # The code of a finding may well be running on the tester's machine.
        host = held_host
    if host != held_host:
        # A name and an address can be the same server. Without a path nothing speaks
        # against it; an equal path was found before.
        return held_path == "/" and _is_address(host) != _is_address(held_host)
    mine, other = path.strip("/").split("/"), held_path.strip("/").split("/")
    if path == "/" or held_path == "/":
        return True
    # The shorter path decides, so a placeholder at its end covers everything below.
    for a, b in zip(mine, other, strict=False):
        if _REST_RE.search(a) or _REST_RE.search(b):
            return True
        if not (
            a.lower() == b.lower()
            or _PLACEHOLDER_RE.search(a)
            or _PLACEHOLDER_RE.search(b)
            or (_VARIABLE_RE.match(a) and _VARIABLE_RE.match(b))
        ):
            return False
    return True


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
    "APPROVALS_REFUSAL",
    "HELD_BACK",
    "HELD_BACK_KEY",
    "OUT_OF_SCOPE",
    "POLICY_REFUSAL",
    "REFUSALS",
    "RESTRICTED_KEY",
    "UNJUDGED_KEY",
    "HeldBack",
    "restriction",
    "unjudged_actions",
]
