"""Sessions of all identities of a run: login, health, refresh and lockout safety."""

from __future__ import annotations

import logging
import math
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

from airaider.authn import scope
from airaider.authn.client import (
    LeftOriginError,
    OriginClient,
    RequestFailedError,
    Session,
    cookies_for,
    merge_cookies,
)
from airaider.authn.login import LoginError, log_in, parse_storage_state, register_session


if TYPE_CHECKING:
    from airaider.authn.profile import AuthProfile, Identity


logger = logging.getLogger(__name__)

Status = Literal["not_checked", "ok", "unverified", "failed", "lost", "locked"]
Health = Literal["ok", "expired", "error"]

#: A session verified this recently is handed out without another request.
_FRESH_SECONDS = 30.0
#: Renew a token this long before it expires.
_EXPIRY_MARGIN = 45.0

#: Problems of an identity, worst first, as they appear in run.json.
PROBLEMS = ("locked", "failed", "lost", "unverified", "not_checked", "outage", "unused")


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
    outage: bool = False
    verified_at: float = 0.0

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
        if self.outage:
            return "outage"
        return None if self.issued else "unused"


def _iso(timestamp: float) -> str | None:
    return datetime.fromtimestamp(timestamp, UTC).isoformat() if timestamp else None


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
        self._indicator_ok: set[tuple[str, str]] = set()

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
        if (
            page.status == check.status
            and (check.text is None or check.text in page.text)
            and (check.absent_text is None or check.absent_text not in page.text)
        ):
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
        key = (identity.check_url, repr(identity.check))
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
            state.outage = state.outage or state.logins > 0
            self._attempt_failed(state, str(exc))
        finally:
            client.close()
            self._respect_wait(state, client)

    def _count_attempt(self, state: IdentityState) -> None:
        with state.lock:
            state.account.failed_attempts += 1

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

    def _accept(self, state: IdentityState, session: Session) -> None:
        """Store a new session if the indicator confirms it, else raise ``LoginError``."""
        health, reason = self._probe(state, session)
        if health != "ok":
            raise LoginError(f"logged in, but {reason}")
        self._store(state, session)
        state.logins += 1
        state.account.failed_attempts = 0
        logger.info("Identity %s is logged in", state.identity.name)

    def _store(self, state: IdentityState, session: Session) -> None:
        register_session(state.identity, session)
        state.session = session
        state.version += 1
        state.status = "ok"
        state.reason = ""
        state.verified_at = time.time()

    def _verify(self, state: IdentityState) -> Health:
        """Check the current session and record what we learned."""
        session = state.session
        if session is None:
            return "expired"
        cookies = session.cookies
        if state.account.wait_until > time.time():
            # The server asked for a pause, so nothing new can be learned now.
            state.status, state.reason = "unverified", "the server asked to slow down (HTTP 429)"
            return "error"
        health, reason = self._probe(state, session)
        if health == "expired" and state.identity.method == "basic":
            # Every request carries the password, so this was a failed login as well.
            self._count_attempt(state)
        if health == "ok":
            state.status, state.reason, state.verified_at = "ok", "", time.time()
            if session.cookies is not cookies:
                self._store(state, session)
        elif health == "error":
            state.status, state.reason = "unverified", reason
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
            if state.status == "locked":
                return state
            session = state.session
            if session is not None:
                expires = session.expires_at
                expiring = expires is not None and expires - time.time() < _EXPIRY_MARGIN
                # A token that lives shorter than the margin is used until it is refused.
                if expiring and time.time() - state.verified_at < _FRESH_SECONDS:
                    expiring = False
                if not expiring and self._verify(state) != "expired":
                    return state
                state.interruptions += not expiring
            if state.identity.method == "browser":
                if session is not None:
                    state.status, state.session, state.outage = "lost", None, True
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

    def refresh_issued(self) -> list[str]:
        """Health check of every session the agents hold; names whose session changed."""
        changed = []
        for name, state in self.states.items():
            if state.issued and not state.identity.is_anonymous:
                version = state.version
                self.refresh(name)
                if state.version != version:
                    changed.append(name)
        return changed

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
