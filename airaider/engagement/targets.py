"""Check scan targets against the engagement policy."""

from __future__ import annotations

import contextlib
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from airaider.engagement.matching import (
    HOST_GATEWAY_NAME,
    MatchError,
    normalize_host,
    parse_ip,
)
from airaider.engagement.policy import EngagementError


if TYPE_CHECKING:
    from collections.abc import Iterable

    from airaider.engagement.policy import EngagementPolicy


_SCP_LIKE_RE = re.compile(r"^(?:[^@/\s]+@)?([^:/\s]+):(?!//)(.+)$")

UNENFORCED_SCOPE_WARNING = (
    "Warning: scope is not network-enforced for remote targets; the sandbox can reach any host. "
    "Use --engagement <file.yaml> to confine it."
)


def normalize_repository(url: str) -> str | None:
    """Reduce any spelling of a Git remote to ``host/path``, or ``None``."""
    text = url.strip()
    try:
        if "://" in text:
            parsed = urlsplit(text)
            host, path = parsed.hostname or "", parsed.path
        elif match := _SCP_LIKE_RE.match(text):
            host, path = match[1], match[2]
        else:
            host, _, path = text.partition("/")
        name = str(normalize_host(host))
    except ValueError:
        return None
    segments = [part for part in path.removesuffix("/").removesuffix(".git").split("/") if part]
    if not segments or ".." in segments:
        return None
    return "/".join([name, *segments])


def is_repository_in_scope(policy: EngagementPolicy, url: str) -> bool:
    """Whether ``scope.repositories`` lists ``url``; an entry ending in ``/*`` covers a folder."""
    target = normalize_repository(url)
    if target is None:
        return False
    for entry in policy.document.scope.repositories:
        folder = entry.endswith("/*")
        allowed = normalize_repository(entry.removesuffix("/*"))
        if allowed and (target.startswith(f"{allowed}/") if folder else target == allowed):
            return True
    return False


def is_path_in_scope(policy: EngagementPolicy, path: str) -> bool:
    """Whether ``path`` lies in a ``scope.local_paths`` folder.

    Relative entries are relative to the policy file.
    """
    base = Path(policy.source).parent if policy.source else Path.cwd()
    resolved = Path(path).expanduser().resolve()
    return any(
        resolved.is_relative_to((base / Path(entry).expanduser()).resolve())
        for entry in policy.document.scope.local_paths
    )


def _url_host(value: str) -> str:
    """Return the host of a URL, or ``value`` itself when it is a bare host."""
    if "://" not in value:
        return value
    try:
        return urlsplit(value).hostname or ""
    except ValueError:
        return ""


def _host_problems(policy: EngagementPolicy, value: str, *, allowed: bool) -> Iterable[str]:
    if not allowed:
        yield f"{value} is outside the engagement scope: {policy.source or 'policy'}"
    address = parse_ip(_url_host(value))
    if address is not None and address.version == 6 and not address.is_loopback:
        yield f"{value} is IPv6; the egress gateway passes IPv4 only"


def _target_problems(policy: EngagementPolicy, target: dict[str, Any]) -> Iterable[str]:
    kind = target.get("type")
    details = target.get("details") or {}
    if kind == "web_application":
        url = str(details.get("target_url", ""))
        yield from _host_problems(policy, url, allowed=policy.is_url_allowed(url))
    elif kind == "ip_address":
        address = str(details.get("target_ip", ""))
        yield from _host_problems(policy, address, allowed=policy.is_host_allowed(address))
    elif kind == "repository":
        repository = str(details.get("target_repo", ""))
        if not is_repository_in_scope(policy, repository):
            yield "repository is not listed in scope.repositories: " + (
                normalize_repository(repository) or "unreadable address"
            )
    elif kind == "local_code":
        path = str(details.get("target_path", ""))
        if not is_path_in_scope(policy, path):
            yield f"directory is not under any scope.local_paths entry: {path}"
    elif kind == "api_spec":
        # The file is only read. What it authorizes is the servers it names.
        for base_url in details.get("base_urls") or []:
            url = str(base_url)
            yield from _host_problems(policy, url, allowed=policy.is_url_allowed(url))
    else:
        yield f"target type {kind!r} cannot be checked against the policy"


def check_targets(policy: EngagementPolicy, targets_info: list[dict[str, Any]]) -> None:
    """Raise :class:`EngagementError` naming every target the policy does not cover."""
    problems = [problem for target in targets_info for problem in _target_problems(policy, target)]
    if problems:
        listed = "\n".join(f"  - {problem}" for problem in dict.fromkeys(problems))
        raise EngagementError(f"the engagement policy does not cover every target:\n{listed}")


def _named_values(target: dict[str, Any]) -> list[str]:
    details = target.get("details") or {}
    values = [details.get("target_url"), details.get("target_ip")]
    return [str(value) for value in [*values, *(details.get("base_urls") or [])] if value]


def target_hosts(targets_info: list[dict[str, Any]]) -> tuple[str, ...]:
    """The hosts and addresses a run tests."""
    hosts: dict[str, None] = {}
    for target in targets_info:
        for value in _named_values(target):
            with contextlib.suppress(MatchError):
                hosts[str(normalize_host(_url_host(value)))] = None
    return tuple(hosts)


def has_remote_target(targets_info: list[dict[str, Any]]) -> bool:
    """Whether the run tests something over the network other than this machine."""
    for target in targets_info:
        for value in _named_values(target):
            try:
                if normalize_host(_url_host(value)) != HOST_GATEWAY_NAME:
                    return True
            except MatchError:
                return True
    return False
