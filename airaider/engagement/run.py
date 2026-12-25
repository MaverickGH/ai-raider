"""Tie the engagement policy to one run: load, record, resume, stop on time."""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
import time
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlsplit

from airaider.audit.calls import POLICY, note_decision
from airaider.core.untrusted import own_words
from airaider.engagement import get_active_policy, set_active_policy
from airaider.engagement.matching import normalize_host
from airaider.engagement.policy import (
    EngagementError,
    TestingWindowClosedError,
    load_policy,
    parse_policy,
)
from airaider.engagement.targets import check_targets, is_repository_in_scope


if TYPE_CHECKING:
    from collections.abc import Callable, Coroutine, Iterable, Mapping

    from airaider.engagement.policy import EngagementPolicy


RUN_RECORD_KEY = "engagement"
# Set in run.json for good once a run has lost its enforcement, also if it is resumed.
ENFORCEMENT_LOST_KEY = "enforcement_lost"
# How often the wall clock and the gateway are checked during a run.
_GUARD_POLL_S = 2.0
_URL_RE = re.compile(r"\b(?:https?|wss?)://[^\s\"'`<>|;)\]}]+", re.IGNORECASE)


def activate_policy(path: str | None, pinned: tuple[str, str] | None = None) -> None:
    """Load ``--engagement`` and make it the active policy, or clear any earlier one.

    ``pinned`` is the text to use instead of the file's, and where it was read.
    """
    set_active_policy(_load(path, pinned) if path else None)


def _load(path: str, pinned: tuple[str, str] | None) -> EngagementPolicy:
    if pinned is None:
        return load_policy(path)
    text, origin = pinned
    source = str(Path(os.path.abspath(Path(path).expanduser())))  # noqa: PTH100 - keep links
    return replace(parse_policy(text, source=source), origin=origin)


def resume_policy(record: Any, path: str | None, pinned: tuple[str, str] | None = None) -> None:
    """Activate the policy a run was started with.

    The recorded text is what counts. A different ``--engagement`` file, or a recorded
    file that has since been edited, stops the resume: neither the old rules nor the new
    ones can be assumed to be what the tester means.
    """
    if not record:
        if path:
            raise EngagementError(
                "this run was started without an engagement policy, so part of it was not "
                "confined; start a new run to use --engagement"
            )
        set_active_policy(None)
        return
    if not isinstance(record, dict) or not isinstance(record.get("document"), str):
        raise EngagementError("the engagement policy recorded in run.json is unreadable")
    source = record.get("source")
    text = _unmasked_text(record, path, pinned) if record.get("masked") else record["document"]
    policy = parse_policy(text, source=str(source) if source else None)
    if policy.sha256 != record.get("sha256"):
        raise EngagementError(
            "the engagement policy recorded in run.json does not match its SHA-256; "
            "the run record was modified"
        )
    if origin := record.get("origin"):
        policy = replace(policy, origin=str(origin))
    if path:
        if _load(path, pinned).sha256 != policy.sha256:
            raise EngagementError(
                f"{path} differs from the engagement policy this run was started with; "
                "start a new run to use it"
            )
    # A policy read from a base revision was never what the working tree holds.
    elif source and not origin and _file_changed(Path(str(source)), policy.sha256):
        raise EngagementError(
            f"{source} has changed since this run was started. Start a new run to use "
            "the new policy, or restore the file to resume under the original one"
        )
    set_active_policy(policy)


def _unmasked_text(
    record: Mapping[str, Any], path: str | None, pinned: tuple[str, str] | None
) -> str:
    """The original text of a policy that contained a secret, so run.json has it masked."""
    source = record.get("source")
    try:
        if path:
            text = _load(path, pinned).text
        else:
            text = Path(str(source or "")).read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        text = ""
    if hashlib.sha256(text.encode("utf-8")).hexdigest() != record.get("sha256"):
        raise EngagementError(
            "run.json holds the engagement policy with a secret masked, and "
            f"{path or source or 'no file'} is not the original; pass the original file with "
            "--engagement"
        )
    return text


def note_masked_policy(record: Mapping[str, Any], masked: dict[str, Any]) -> None:
    """Say in the ``masked`` copy of a run record that its policy text is not the original."""
    kept, copy = record.get(RUN_RECORD_KEY), masked.get(RUN_RECORD_KEY)
    if isinstance(kept, dict) and isinstance(copy, dict):
        # A hash holds no secret, but a short one can occur in it.
        copy["sha256"] = kept.get("sha256")
        if copy.get("document") != kept.get("document"):
            copy["masked"] = True


def _file_changed(path: Path, sha256: str) -> bool:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest() != sha256
    except FileNotFoundError:
        return False  # moved or on another machine: the recorded copy still holds
    except OSError as exc:
        raise EngagementError(f"cannot check whether {path} has changed: {exc}") from None


def require_in_policy(targets_info: list[dict[str, Any]]) -> None:
    """Refuse to go on when testing is not allowed now, or a target is out of scope."""
    policy = get_active_policy()
    if policy is not None:
        policy.window_closes_at()
        check_targets(policy, targets_info)


def repository_probe() -> Callable[[str], bool] | None:
    """Return how to tell a Git URL from a web page under the active policy.

    Normally that takes a request to the URL. Under a policy the listed repositories
    decide instead, so nothing is contacted before it is known to be in scope.
    """
    policy = get_active_policy()
    return None if policy is None else lambda url: is_repository_in_scope(policy, url)


def add_run_record(run_record: dict[str, Any]) -> None:
    policy = get_active_policy()
    if policy is not None:
        run_record[RUN_RECORD_KEY] = policy.run_record()


def enforcement_was_lost(run_record: Mapping[str, Any]) -> bool:
    """Whether targets were unreachable for part of the run, so that silence proves nothing."""
    return bool(run_record.get(ENFORCEMENT_LOST_KEY))


def refuse_url(url: str) -> str | None:
    """Return why a request to ``url`` must not be sent, or ``None``."""
    policy = get_active_policy()
    if policy is None or policy.is_url_allowed(url):
        return None
    note_decision("refused", POLICY, f"{url} is out of scope or excluded")
    return own_words(f"Refused by the engagement policy: {url} is out of scope or excluded.")


def refuse_text(text: str) -> str | None:
    """Return why a command must not run, or ``None``.

    Only URLs that an exclusion names count. A command may well mention other foreign
    URLs, as payloads do, and the network already stops those. This catches mistakes; it
    does not stop a command that builds the URL some other way.
    """
    policy = get_active_policy()
    if policy is None:
        return None
    for url in _URL_RE.findall(text):
        if policy.is_url_excluded(url):
            note_decision("refused", POLICY, f"{url} is excluded from testing")
            return own_words(
                f"Refused by the engagement policy: {url} is excluded from testing. "
                "Do not request it by any other means."
            )
    return None


def refuse_page_fetch(urls: Iterable[str]) -> str | None:
    """Return why a third party must not fetch these pages, or ``None``.

    The request comes from the search provider, not from the sandbox, so the gateway does not
    see it. Hosts of the engagement are refused too: nobody but the tester may contact them
    for this test, and a query string could carry an attack or data.
    """
    policy = get_active_policy()
    if policy is None:
        return None
    if not policy.document.network.allow_page_fetch:
        note_decision("refused", POLICY, "network.allow_page_fetch is not set")
        return own_words(
            "Refused by the engagement policy: fetching pages through the search provider is off "
            "(network.allow_page_fetch). Work with the web_search summaries."
        )
    for url in urls:
        if problem := _page_fetch_problem(policy, url):
            note_decision("refused", POLICY, f"{url} {problem}")
            return own_words(f"Refused by the engagement policy: {url} {problem}.")
    return None


def _page_fetch_problem(policy: EngagementPolicy, url: str) -> str:
    # The provider may accept an address without a scheme, so it is read as one with it.
    text = url.strip()
    if not re.match(r"[a-z][a-z0-9+.-]*://", text, re.IGNORECASE):
        text = f"https://{text.lstrip('/')}"
    unclear = "is not a complete, plain web address"
    try:
        parts = urlsplit(text)
        hosts = [parts.hostname or ""]
        normalize_host(hosts[0])
    except ValueError:
        return unclear
    if not re.search(r"[.:]", hosts[0]) or "@" in parts.netloc or re.search(r"[\s\\]", text):
        return unclear
    # Archives, translators and readers take the page to fetch as part of their own address.
    hosts += re.findall(r"https?:/{0,3}([^\s/?#&:@]+)", unquote(text)[8:], re.IGNORECASE)
    for host in hosts:
        if policy.is_host_excluded(host):
            return f"leads to {host}, which is excluded from testing"
        if policy.is_host_allowed(host):
            return f"leads to {host}, which only the sandbox may contact for this test"
    return ""


async def run_under_policy[T](
    policy: EngagementPolicy | None,
    work: Coroutine[Any, Any, T],
    *,
    check: Callable[[], bool] | None = None,
) -> T:
    """Await ``work``, cancelling it when the window closes or enforcement is lost.

    ``check`` returns whether enforcement was confirmed and raises when it is gone. It runs
    in a thread. It also has the last word once the work is done: without the gateway every
    target looks dead, which must not pass for a clean result.
    """
    if policy is None:
        return await work
    try:
        closes = policy.window_closes_at()
    except TestingWindowClosedError:
        work.close()
        raise
    task = asyncio.ensure_future(work)
    guards: list[asyncio.Task[None]] = []
    if closes is not None:
        guards.append(asyncio.create_task(_until_window_closes(closes)))
    if check is not None:
        guards.append(asyncio.create_task(_until_enforcement_is_lost(check)))
    try:
        await asyncio.wait({task, *guards}, return_when=asyncio.FIRST_COMPLETED)
        for guard in guards:
            if guard.done():
                guard.result()
        while check is not None and not await asyncio.to_thread(check):
            await asyncio.sleep(1)
        return task.result()
    finally:
        for pending in (task, *guards):
            if not pending.done():
                pending.cancel()
        await asyncio.gather(task, *guards, return_exceptions=True)


async def _until_window_closes(closes: datetime) -> None:
    """Raise at ``closes`` by the wall clock, or once that much time has passed.

    Timers pause while a laptop sleeps, hence the polling. The second condition keeps a
    clock that is set back from extending the window.
    """
    started = time.monotonic()
    allowed = (closes - datetime.now(UTC)).total_seconds()
    while (
        remaining := min(
            (closes - datetime.now(UTC)).total_seconds(), started + allowed - time.monotonic()
        )
    ) > 0:
        await asyncio.sleep(min(remaining, _GUARD_POLL_S))
    raise TestingWindowClosedError("the testing window has closed")


async def _until_enforcement_is_lost(check: Callable[[], bool]) -> None:
    while True:
        await asyncio.to_thread(check)
        await asyncio.sleep(_GUARD_POLL_S)
