"""Sessions of all identities of a run: login, health, refresh and lockout safety."""

from __future__ import annotations

import html
import itertools
import logging
import math
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

from airaider.audit.calls import record_login
from airaider.authn import scope
from airaider.authn.client import (
    LeftOriginError,
    OriginClient,
    RequestFailedError,
    Session,
    cookies_for,
    merge_cookies,
)
from airaider.authn.login import (
    LoginError,
    credentials_in,
    log_in,
    parse_storage_state,
    register_session,
)
from airaider.report.authentication import timestamp_of


if TYPE_CHECKING:
    from collections.abc import Collection

    from airaider.authn.profile import AuthProfile, Identity


logger = logging.getLogger(__name__)

Status = Literal["not_checked", "ok", "unverified", "failed", "lost", "locked"]
Health = Literal["ok", "expired", "error"]

#: A session verified this recently is handed out without another request.
_FRESH_SECONDS = 30.0
#: Renew a token this long before it expires.
_EXPIRY_MARGIN = 45.0

#: Problems of an identity, worst first, as they appear in run.json.
PROBLEMS = ("locked", "failed", "lost", "unverified", "not_checked", "unused")


class IdentityUnavailableError(RuntimeError):
    """The identity has no working session. The message is safe to show to an agent."""


@dataclass
class Account:
    """What the server counts per account, shared by the identities that log in to it."""

    failed_attempts: int = 0
    #: No login and no check before this time, because the server answered 429.
    wait_until: float = 0.0
    lock: threading.RLock = field(default_factory=threading.RLock)


def _account_key(identity: Identity) -> tuple[str, ...]:
    user = identity.username or getattr(identity.auth, "client_id", None)
    # Without a user name there is nothing to compare, so the identity stands for itself.
    return (identity.login_origin, user.casefold()) if user else ("identity", identity.name)


@dataclass
class IdentityState:
    identity: Identity
    account: Account = field(default_factory=Account)
    status: Status = "not_checked"
    reason: str = ""
    session: Session | None = None
    #: Changes whenever the session does, so copies of it can be kept current.
    version: int = 0
    logins: int = 0
    interruptions: int = 0
    issued: int = 0
    verified_at: float = 0.0
    #: Finished periods without a confirmed session, as they appear in run.json.
    gaps: list[dict[str, Any]] = field(default_factory=list)
    #: Start and kind of the period that has not ended yet.
    gap_since: float = 0.0
    gap_kind: str = ""
    #: Every session value seen so far, to notice identities that share one.
    credentials: set[str] = field(default_factory=set)

    @property
    def failed_attempts(self) -> int:
        return self.account.failed_attempts

    @property
    def lock(self) -> threading.RLock:
        return self.account.lock

    @property
    def exhausted(self) -> bool:
        return self.failed_attempts >= self.identity.max_login_attempts

    @property
    def problem(self) -> str | None:
        if self.identity.is_anonymous:
            return None
        if self.status != "ok":
            return self.status
        return None if self.issued else "unused"

    def open_gap(self, kind: str) -> None:
        """The session is not confirmed any more, and it was not since the last good check."""
        if not self.issued or not self.verified_at:
            return  # No agent holds the session, so nothing was tested with it.
        self.gap_since = self.gap_since or self.verified_at
        if self.gap_kind != "expired":
            self.gap_kind = kind

    def confirmed(self) -> None:
        """A check just passed; this also ends a gap."""
        now = time.time()
        if self.gap_since:
            self.gaps.append(self._gap(now))
            self.gap_since, self.gap_kind = 0.0, ""
        self.status, self.reason, self.verified_at = "ok", "", now

    def _gap(self, end: float) -> dict[str, Any]:
        return {
            "identity": self.identity.name,
            "kind": self.gap_kind,
            "from": _iso(self.gap_since),
            "to": _iso(end),
        }

    @property
    def all_gaps(self) -> list[dict[str, Any]]:
        return [*self.gaps, self._gap(0.0)] if self.gap_since else list(self.gaps)


def _iso(timestamp: float) -> str | None:
    return datetime.fromtimestamp(timestamp, UTC).isoformat() if timestamp else None


def _rows(record: dict[str, Any], key: str) -> list[dict[str, Any]]:
    value = record.get(key)
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def _count(value: Any) -> int:
    return value if isinstance(value, int) and value > 0 else 0


def _names_user(page: str, user: str) -> bool:
    """Whether the page shows ``user`` as a word of its own: ``al`` is not in ``alice``."""
    word = rf"(?<![\w@+-])(?<!\w\.){re.escape(user)}(?![\w@+-]|\.\w)"
    return re.search(word, html.unescape(page), re.IGNORECASE) is not None


class AuthManager:
    """Thread-safe owner of every session. Secrets stay inside this process."""

    def __init__(self, profile: AuthProfile) -> None:
        self.profile = profile
        accounts: dict[tuple[str, ...], Account] = {}
        self.states = {
            name: IdentityState(identity, accounts.setdefault(_account_key(identity), Account()))
            for name, identity in profile.identities.items()
        }
        #: Problems recorded before this run was resumed.
        self.earlier_problems: list[dict[str, str]] = []
        #: Gaps of earlier parts of the run whose identity is no longer in the profile.
        self._earlier_gaps: list[dict[str, Any]] = []
        self._indicator_ok: set[tuple[str, ...]] = set()
        self._first_use: dict[tuple[str, str], float] = {}
        self._told: set[tuple[str, ...]] = set()

    def __repr__(self) -> str:
        return f"AuthManager({list(self.states)})"

    def state(self, name: str) -> IdentityState:
        state = self.states.get(name)
        if state is None:
            raise IdentityUnavailableError(
                f"unknown identity; the profile has: {', '.join(self.states)}"
            )
        return state

    def _probe(self, state: IdentityState, session: Session) -> tuple[Health, str]:
        """Ask the logged-in indicator. Redirects are not followed: they mean 'log in'."""
        identity = state.identity
        check = identity.check
        client = OriginClient({identity.origin}, verify_tls=self.profile.verify_tls)
        client.cookies = list(session.cookies)
        try:
            page = client.request("GET", identity.check_url, headers=session.headers)
        except (RequestFailedError, LeftOriginError) as exc:
            return "error", f"the check request failed: {exc}"
        finally:
            client.close()
            self._respect_wait(state, client)
        logged_in = (
            page.status == check.status
            and (check.text is None or check.text in page.text)
            and (check.absent_text is None or check.absent_text not in page.text)
        )
        if logged_in and identity.check_user and not _names_user(page.text, identity.check_user):
            return "expired", "the check page does not show the expected user"
        if logged_in:
            # Servers with sliding sessions renew the cookie on any request.
            if session.cookies and client.cookies != session.cookies:
                session.cookies = merge_cookies(session.cookies, client.cookies)
            return "ok", ""
        if page.status == 429 or page.status >= 500:
            return "error", f"the check answered HTTP {page.status}"
        if page.status != check.status:
            return "expired", f"the check answered HTTP {page.status}, expected {check.status}"
        return "expired", "the check page does not show the expected text"

    def _respect_wait(self, state: IdentityState, client: OriginClient) -> None:
        if client.wait:
            state.account.wait_until = max(state.account.wait_until, time.time() + client.wait)

    def _require_meaningful_check(self, state: IdentityState) -> None:
        """An indicator that also passes without a login would hide every failure."""
        identity = state.identity
        key = (identity.check_url, repr(identity.check), identity.check_user)
        if key in self._indicator_ok:
            return
        health, reason = self._probe(state, Session())
        if health == "ok":
            raise LoginError(
                "the check also passes without a login, so it proves nothing; "
                "point it to a page only logged-in users can see"
            )
        if health == "error":
            raise LoginError(reason)
        self._indicator_ok.add(key)

    def _log_in(self, state: IdentityState) -> None:
        """One attempt, with the result recorded in ``state``."""
        identity = state.identity
        client = OriginClient(
            {identity.origin, identity.login_origin},
            verify_tls=self.profile.verify_tls,
            on_credentials=lambda: self._count_attempt(state),
        )
        try:
            self._require_attempt_left(state)
            self._require_meaningful_check(state)
            session = log_in(identity, client, self.profile.path.parent)
            # Basic, bearer and imported sessions send their credentials here for the first
            # time. A wrong Basic password locks an account out like any other.
            client.credentials_leave()
            self._accept(state, session)
        except LoginError as exc:
            state.session = None
            state.open_gap("expired")
            self._attempt_failed(state, str(exc))
        finally:
            client.close()
            self._respect_wait(state, client)

    def _count_attempt(self, state: IdentityState) -> None:
        with state.lock:
            state.account.failed_attempts += 1
            # Under an engagement policy this raises when the log cannot be written.
            self._record(state, "credentials_sent", required=True)

    def _record(
        self, state: IdentityState, event: str, reason: str = "", *, required: bool = False
    ) -> None:
        identity = state.identity
        record_login(event, identity.name, identity.login_origin, reason, required=required)

    def record_states(self) -> None:
        """Note in a new audit log what happened to the identities before it was opened."""
        for state in self.states.values():
            if not state.identity.is_anonymous:
                record_login(
                    "state_at_start",
                    state.identity.name,
                    state.identity.login_origin,
                    state.reason,
                    required=True,
                    method=state.identity.method,
                    status=state.status,
                    logins=state.logins,
                    failed_attempts=state.failed_attempts,
                )

    def _require_attempt_left(self, state: IdentityState) -> None:
        if state.exhausted:
            raise LoginError("no login attempt is left for this account")
        wait = state.account.wait_until - time.time()
        if wait > 0:
            raise LoginError(
                f"the server asked to slow down (HTTP 429); try again in {math.ceil(wait)} s"
            )

    def _attempt_failed(self, state: IdentityState, reason: str) -> None:
        state.reason = reason
        state.status = "lost" if state.logins else "failed"
        if state.exhausted:
            state.status = "locked"
            state.reason += (
                f"; stopped after {state.failed_attempts} failed attempt(s) "
                "to protect the account from a lockout"
            )
        logger.warning("Login of identity %s: %s (%s)", state.identity.name, state.status, reason)
        self._record(state, state.status, state.reason)

    def _accept(self, state: IdentityState, session: Session) -> None:
        """Store a new session if the indicator confirms it, else raise ``LoginError``."""
        health, reason = self._probe(state, session)
        if health != "ok":
            raise LoginError(f"logged in, but {reason}")
        self._store(state, session)
        state.logins += 1
        state.account.failed_attempts = 0
        logger.info("Identity %s is logged in", state.identity.name)
        self._record(state, "logged_in")

    def _store(self, state: IdentityState, session: Session) -> None:
        register_session(state.identity, session)
        state.credentials |= credentials_in(session)
        state.session = session
        state.version += 1
        state.confirmed()

    def _verify(self, state: IdentityState) -> Health:
        """Check the current session and record what we learned."""
        session = state.session
        if session is None:
            return "expired"
        if state.account.wait_until > time.time():
            # The server asked for a pause, so nothing new can be learned now.
            state.status, state.reason = "unverified", "the server asked to slow down (HTTP 429)"
            state.open_gap("unverified")
            return "error"
        cookies = session.cookies
        health, reason = self._probe(state, session)
        if health == "expired" and state.identity.method == "basic":
            # Every request carries the password, so this was a failed login as well.
            self._count_attempt(state)
        if health == "ok":
            state.confirmed()
            if session.cookies is not cookies:
                self._store(state, session)
        elif health == "error":
            state.status, state.reason = "unverified", reason
            state.open_gap("unverified")
        else:
            state.open_gap("expired")
        return health

    def refresh(self, name: str) -> IdentityState:
        """Make sure the identity is logged in, spending one login attempt at most.

        Only the first login with a TOTP may take a second one.
        """
        state = self.state(name)
        with state.lock:
            if state.identity.is_anonymous:
                state.status = "ok"
                state.session = state.session or Session()
                return state
            if state.status == "locked" and state.session is None:
                return state
            session = state.session
            if session is not None:
                expires = session.expires_at
                expiring = expires is not None and expires - time.time() < _EXPIRY_MARGIN
                # A token that lives shorter than the margin is used until it is refused.
                if expiring and time.time() - state.verified_at < _FRESH_SECONDS:
                    expiring = False
                # Also before a planned renewal: it must not hide a session that is gone.
                health = self._verify(state)
                if health == "error" or (health == "ok" and not expiring):
                    return state
                state.interruptions += health == "expired"
            if state.identity.method == "browser":
                if session is not None:
                    state.status, state.session = "lost", None
                    state.reason = "the browser session expired"
                return state
            self._log_in(state)
            first_failure = state.logins == 0 and state.failed_attempts == 1
            waiting = state.account.wait_until > time.time()
            if first_failure and state.identity.totp and not state.exhausted and not waiting:
                # The first code may have been used moments ago, by auth-check or by a
                # person. Servers accept a code once, so try the next one before failing.
                self._log_in(state)
            return state

    def session(self, name: str) -> tuple[Session, int]:
        """A working session and its version, for delivery into the sandbox."""
        state = self.state(name)
        with state.lock:
            fresh = state.status == "ok" and time.time() - state.verified_at < _FRESH_SECONDS
            if not fresh or state.session is None:
                self.refresh(name)
            if state.session is None:
                if state.identity.method == "browser" and state.status != "locked":
                    raise IdentityUnavailableError(
                        f"call browser_login for this identity ({state.reason or 'no session yet'})"
                    )
                raise IdentityUnavailableError(state.reason or "no session")
            return state.session, state.version

    def accept_browser_state(self, name: str, storage_state: str) -> None:
        """Take over the session of a browser login made in the sandbox."""
        state = self.state(name)
        with state.lock:
            try:
                self._require_meaningful_check(state)
                self._accept(state, parse_storage_state(state.identity, storage_state))
            except LoginError as exc:
                self.browser_attempt_failed(name, str(exc))
                raise IdentityUnavailableError(state.reason) from None

    def begin_browser_attempt(self, name: str) -> IdentityState:
        state = self.state(name)
        if state.identity.method != "browser":
            raise IdentityUnavailableError(
                "this identity logs in on its own; use get_session instead"
            )
        with state.lock:
            if state.status == "locked":
                raise IdentityUnavailableError(state.reason)
            try:
                self._require_attempt_left(state)
            except LoginError as exc:
                self._attempt_failed(state, str(exc))
                raise IdentityUnavailableError(state.reason) from None
        return state

    def browser_credentials_leave(self, name: str) -> None:
        """Count a browser login right before its password is typed."""
        self._count_attempt(self.state(name))

    def browser_attempt_failed(self, name: str, reason: str) -> None:
        state = self.state(name)
        with state.lock:
            self._attempt_failed(state, reason)

    def check_all(self) -> list[IdentityState]:
        """Try every identity once. Browser logins need the sandbox and stay unchecked."""
        for name, state in self.states.items():
            if state.identity.method == "browser":
                state.reason = "needs a browser, so it can only be checked during a scan"
            else:
                self.refresh(name)
        return list(self.states.values())

    def refresh_issued(self, names: Collection[str] | None = None) -> list[str]:
        """Health check of the sessions the agents hold; names whose session changed."""
        changed = []
        for name, state in self.states.items():
            if names is not None and name not in names:
                continue
            if state.issued and not state.identity.is_anonymous:
                version = state.version
                self.refresh(name)
                if state.version != version:
                    changed.append(name)
        return changed

    def note_use(self, agent: str, name: str) -> None:
        """Remember when an agent first asked for a session."""
        self._first_use.setdefault((agent, name), time.time())

    def untold_gaps(self, agent: str, names: Collection[str]) -> list[dict[str, Any]]:
        """Gaps that can concern the work of ``agent`` and that it was not told about yet."""
        found = []
        for name, state in self.states.items():
            if names and name not in names:
                continue
            for gap in state.all_gaps:
                key = (agent, name, str(gap["from"]), str(gap["to"]))
                started_later = gap["to"] and (
                    self._first_use.get((agent, name), 0.0)
                    >= datetime.fromisoformat(gap["to"]).timestamp()
                )
                if key not in self._told and not started_later:
                    self._told.add(key)
                    found.append(gap)
        return found

    def warnings(self) -> list[dict[str, Any]]:
        """Pairs of identities that look like one account, which makes comparing them useless."""
        found = []
        states = [state for state in self.states.values() if not state.identity.is_anonymous]
        for first, second in itertools.combinations(states, 2):
            if first.account is second.account:
                kind = "same_user"
            elif first.credentials & second.credentials:
                kind = "same_session"
            else:
                continue
            found.append({"kind": kind, "identities": [first.identity.name, second.identity.name]})
        return found

    def restore(self, earlier: dict[str, Any]) -> None:
        """Take over what an earlier part of a resumed run recorded.

        An identity that had lost its session continues its gap, which a login ends now.
        Any other problem stays: a resume that works does not undo it.
        """
        for row in _rows(earlier, "identities"):
            if (state := self.states.get(str(row.get("name")))) is not None:
                state.issued += _count(row.get("sessions_issued"))
                state.interruptions += _count(row.get("interruptions"))
                state.account.failed_attempts = max(
                    state.failed_attempts, _count(row.get("failed_attempts"))
                )
        continued = set()
        for gap in _rows(earlier, "gaps"):
            name = str(gap.get("identity"))
            start = timestamp_of(gap.get("from"))
            state = self.states.get(name)
            if state is None or start is None or gap.get("to"):
                (self._earlier_gaps if state is None else state.gaps).append(gap)
                continue
            state.gap_since, state.gap_kind = start, str(gap.get("kind"))
            continued.add(name)
        problems: dict[tuple[str, str], dict[str, str]] = {}
        for item in [*_rows(earlier, "earlier_problems"), *_rows(earlier, "problems")]:
            entry = {key: str(item.get(key, "")) for key in ("identity", "problem", "reason")}
            if entry["problem"] in ("unused", "not_checked") or entry["identity"] in continued:
                continue
            problems[entry["identity"], entry["problem"]] = entry
        self.earlier_problems = list(problems.values())

    def matrix(self) -> list[dict[str, Any]]:
        """What the agents may know about the identities. No secrets, no user names."""
        rows = [
            {
                "name": state.identity.name,
                "role": state.identity.role,
                "origin": scope.sandbox_side(state.identity.origin),
                "owns": list(state.identity.owns),
                "method": state.identity.method,
            }
            for state in self.states.values()
        ]
        if not any(state.identity.is_anonymous for state in self.states.values()):
            rows.append(
                {
                    "name": "anonymous",
                    "role": "no login (always available)",
                    "origin": "",
                    "owns": [],
                    "method": "none",
                }
            )
        return rows

    def record(self) -> dict[str, Any]:
        """The ``authentication`` block of run.json."""
        problems = [
            {"identity": name, "problem": state.problem, "reason": state.reason}
            for name, state in self.states.items()
            if state.problem
        ]
        blocking = [item for item in problems if item["problem"] != "unused"]
        return {
            "profile_sha256": self.profile.sha256,
            "complete": not blocking and not self.earlier_problems,
            "problems": problems,
            "earlier_problems": self.earlier_problems,
            "gaps": [
                *self._earlier_gaps,
                *(gap for state in self.states.values() for gap in state.all_gaps),
            ],
            "warnings": self.warnings(),
            "identities": [
                {
                    "name": name,
                    "role": state.identity.role,
                    "origin": state.identity.origin,
                    "method": state.identity.method,
                    "required": state.identity.required,
                    "status": state.status,
                    "logins": state.logins,
                    "failed_attempts": state.failed_attempts,
                    "interruptions": state.interruptions,
                    "sessions_issued": state.issued,
                    "last_verified_at": _iso(state.verified_at),
                }
                for name, state in self.states.items()
            ],
        }


def session_files(identity: Identity, session: Session) -> dict[str, Any]:
    """A session rewritten for the sandbox, where this machine has another name."""
    origin = scope.sandbox_side(identity.origin)
    host = scope.host_of(origin)
    # Host-only, whatever the server said: with ".example.com" the browser of an agent
    # would send the session to every other subdomain as well.
    cookies = [
        {**cookie, "domain": host, "secure": bool(cookie["secure"]) and origin.startswith("https")}
        for cookie in session.cookies
    ]
    cookies = merge_cookies([], cookies)
    headers = dict(session.headers)
    path = urlsplit(identity.check_url).path
    if pairs := cookies_for(cookies, f"{origin}{path}"):
        headers["Cookie"] = "; ".join(f"{key}={value}" for key, value in pairs.items())
    return {
        "name": identity.name,
        "origin": origin,
        "headers": headers,
        "storage_state": {
            "cookies": cookies,
            "origins": [{**entry, "origin": origin} for entry in session.storage],
        },
    }
