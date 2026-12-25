"""Engagement policy (rules of engagement): what a run may touch, when, and how.

A policy is a YAML file given with ``--engagement``. It is optional: without one there is
no active policy and nothing here restricts anything. The file format is documented in
``docs/usage/engagement.mdx``.

Stable API for other modules (action approvals, audit log and so on)::

    from airaider import engagement

    policy = engagement.load_policy("engagement.yaml")   # validated EngagementPolicy
    engagement.set_active_policy(policy)                 # done once by the CLI
    engagement.get_active_policy()                       # EngagementPolicy | None

    # Questions about the active policy
    engagement.is_host_allowed("app.example.com", 443)
    engagement.is_url_allowed("https://app.example.com/login")
    engagement.is_url_excluded("https://app.example.com/admin")
    engagement.is_action_forbidden("destructive")

``load_policy(path)``
    Raises :class:`EngagementError` with a readable message on any problem.
``is_host_allowed(host, port=None)``
    Matches a name as a name and an address as an address; it never does a DNS lookup.
    Without ``port`` it answers whether *some* port is in scope.
``is_url_allowed(url)``
    Host, port and path must all be in scope. A URL that parsers could read in more than
    one way is not allowed.
``is_url_excluded(url)``
    True only when an exclusion names the URL. Use it for text that may mention foreign
    URLs legitimately, such as a payload.
``is_action_forbidden(action_class)``
    Takes an :class:`ActionClass` or its value. An unknown class raises ``ValueError``.

The four questions are also methods of :class:`EngagementPolicy`. The module-level
versions use the active policy, and **with no active policy they allow everything**:
that is the behaviour of a run without ``--engagement``. Code that must tell "allowed"
from "no policy" checks ``get_active_policy()`` first. These answers inform and refuse at
the tool layer; the network boundary is enforced separately by ``airaider.runtime.egress``.

``EngagementPolicy`` also has ``sha256`` (of the exact file text), ``document`` (all fields
as written: client, contacts, limits, ...), ``max_requests_per_second``,
``window_closes_at()`` and ``run_record()``.
"""

from __future__ import annotations

from airaider.engagement.policy import (
    ActionClass,
    EnforcementLostError,
    EngagementError,
    EngagementPolicy,
    TestingWindowClosedError,
    load_policy,
    parse_policy,
)


__all__ = [
    "ActionClass",
    "EnforcementLostError",
    "EngagementError",
    "EngagementPolicy",
    "TestingWindowClosedError",
    "get_active_policy",
    "is_action_forbidden",
    "is_host_allowed",
    "is_url_allowed",
    "is_url_excluded",
    "load_policy",
    "parse_policy",
    "set_active_policy",
]


_active: list[EngagementPolicy] = []


def set_active_policy(policy: EngagementPolicy | None) -> None:
    """Make ``policy`` the one this process runs under, or clear it with ``None``."""
    _active[:] = [policy] if policy is not None else []


def get_active_policy() -> EngagementPolicy | None:
    return _active[0] if _active else None


def is_host_allowed(host: str, port: int | None = None) -> bool:
    policy = get_active_policy()
    return policy is None or policy.is_host_allowed(host, port)


def is_url_allowed(url: str) -> bool:
    policy = get_active_policy()
    return policy is None or policy.is_url_allowed(url)


def is_url_excluded(url: str) -> bool:
    policy = get_active_policy()
    return policy is not None and policy.is_url_excluded(url)


def is_action_forbidden(action_class: ActionClass | str) -> bool:
    action = ActionClass(action_class)
    policy = get_active_policy()
    return policy is not None and policy.is_action_forbidden(action)
