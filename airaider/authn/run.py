"""Wiring of an auth profile into a scan. ``main`` and the runner call only this module."""

from __future__ import annotations

import logging
import sys
from typing import TYPE_CHECKING, Any

from airaider.authn import scope, set_active_auth, set_sandbox_auth
from airaider.authn.manager import AuthManager, IdentityState
from airaider.authn.profile import ProfileError, load_profile
from airaider.authn.redaction import redact
from airaider.core.paths import run_dir_for
from airaider.interface.terminal_text import sanitize_terminal_text
from airaider.report.retest import active_retest
from airaider.report.writer import read_run_record


if TYPE_CHECKING:
    import argparse

    from agents.sandbox.session import BaseSandboxSession

    from airaider.authn.profile import Identity
    from airaider.authn.sandbox import SandboxAuth


logger = logging.getLogger(__name__)

RUN_RECORD_KEY = "authentication"

_RETEST_NOTE = """

This run has test identities. A marker such as [REDACTED:user_a session] in a recorded proof of \
concept stands for a secret that was masked: call get_session for that identity instead. An \
identity that does not work makes the verdict inconclusive."""

_STATUS_TEXT = {
    "ok": "logged in",
    "failed": "FAILED",
    "locked": "FAILED",
    "lost": "FAILED",
    "unverified": "NOT VERIFIED",
    "not_checked": "NOT CHECKED",
}


def status_line(state: IdentityState) -> str:
    identity = state.identity
    text = "no login needed" if identity.is_anonymous else _STATUS_TEXT[state.status]
    optional = "" if identity.required else " (optional)"
    reason = f": {state.reason}" if state.reason else ""
    line = f"  {identity.name}{optional} [{identity.method}] {text}{reason}"
    return sanitize_terminal_text(redact(line))


def warning_lines(manager: AuthManager) -> list[str]:
    """Identities that look like one account, and checks that any session may pass."""
    what = {"same_user": "log in with the same user name", "same_session": "share a session value"}
    return [
        f"  WARNING: identities {' and '.join(item['identities'])} {what[item['kind']]}. "
        "Access-control tests between them compare an account with itself."
        for item in manager.same_accounts()
    ] + [
        f"  WARNING: the check of {', '.join(item['identities'])} has neither user nor text. If "
        "the page answers every visitor who has a session, a wrong password looks like a login. "
        "Set check.user or check.text."
        for item in manager.warnings()
        if item["kind"] == "check_without_user"
    ]


def web_targets(targets_info: list[dict[str, Any]]) -> list[str]:
    """URLs of the scan targets that name a host."""
    urls: list[str] = []
    for target in targets_info:
        details = target.get("details") or {}
        if url := details.get("target_url"):
            urls.append(str(url))
        if address := details.get("target_ip"):
            address = str(address)
            urls.append(f"http://[{address}]" if ":" in address else f"http://{address}")
        urls.extend(str(url) for url in details.get("base_urls") or [])
    return urls


def build_manager(path: str, targets: list[str]) -> AuthManager:
    """Load a profile and hold every identity to the targets and the engagement policy."""
    profile = load_profile(path, default_origin=targets[0] if targets else "")
    for identity in profile.identities.values():
        if targets and not scope.is_covered_by(identity.origin, targets):
            raise ProfileError(
                f"identity {identity.name}: {identity.origin} is not one of the targets; "
                "add it with --target if you are authorized to test it"
            )
        _require_policy(identity)
    return AuthManager(profile)


def _require_policy(identity: Identity) -> None:
    """Hold the hosts an identity names to the engagement policy, before anything is sent.

    Sessions are used for testing, so their origin must be in scope. A login elsewhere may
    also be in ``network.login_hosts``, but not one that runs in the sandbox: the gateway
    opens the scope only.
    """
    if problem := scope.refusal(f"{identity.origin}/"):
        raise ProfileError(f"identity {identity.name}: {problem}")
    in_sandbox = identity.method == "browser"
    if problem := scope.refusal(f"{identity.login_origin}/", login=not in_sandbox):
        hint = (
            "the browser login runs in the sandbox, so its host must be in scope"
            if in_sandbox
            else "list the login host in scope.hosts or network.login_hosts"
        )
        raise ProfileError(f"identity {identity.name}: {problem}; {hint}")
    for field in ("otp_command", "magic_link_command"):
        hook = getattr(identity.auth, field, None)
        if hook is None or not scope.has_policy():
            continue
        if hook.hosts is None:
            raise ProfileError(
                f"identity {identity.name}: under an engagement policy {field} must name the "
                "hosts it contacts, such as the mail server: hosts: [mail.example.com], or "
                "hosts: [] for none"
            )
        if outside := scope.undeclared_hosts(hook.hosts):
            raise ProfileError(
                f"identity {identity.name}: {field} contacts {', '.join(outside)}, which is "
                "neither in scope nor in network.login_hosts of the engagement policy"
            )


def _stop(message: str) -> None:
    sys.stderr.write(f"Authentication: {sanitize_terminal_text(redact(message))}\n")
    raise SystemExit(1)


def activate_auth(args: argparse.Namespace) -> None:
    """Check every identity before the scan; a failed required one stops it."""
    path = getattr(args, "auth_profile", None)
    earlier: dict[str, Any] = {}
    if args.resume:
        recorded = read_run_record(run_dir_for(args.resume)).get(RUN_RECORD_KEY)
        earlier = recorded if isinstance(recorded, dict) else {}
    if not path:
        if earlier:
            _stop(
                f"run {args.resume} used an auth profile. Pass --auth-profile again: its path is "
                "not stored, because the profile can run commands."
            )
        return
    try:
        manager = build_manager(path, web_targets(args.targets_info))
    except (ProfileError, scope.ScopeError) as exc:
        _stop(str(exc))
        return
    manager.restore(earlier)

    # An operator may also have pasted a password into the instruction.
    for name in ("instruction", "user_instruction", "user_explicit_instruction"):
        if text := getattr(args, name, None):
            setattr(args, name, redact(text))

    sys.stderr.write("Checking test identities:\n")
    states = manager.check_all()
    for state in states:
        sys.stderr.write(status_line(state) + "\n")
    sys.stderr.writelines(f"{line}\n" for line in warning_lines(manager))
    broken = [
        state.identity.name
        for state in states
        if state.identity.required and state.identity.method != "browser" and state.status != "ok"
    ]
    retest = active_retest()
    if broken and retest is not None:
        # The answer to "is it fixed?" is then "we could not check", not a failed command.
        sys.stderr.write(
            "Authentication: nothing was retested, because required identities do not work: "
            f"{', '.join(broken)}\n"
        )
        args.retest_login_failed = broken
        set_active_auth(manager)
        return
    if broken:
        _stop(
            f"the scan was not started, because required identities do not work: "
            f"{', '.join(broken)}. Fix them, or set required: false to scan without them."
        )
    set_active_auth(manager)
    if retest is not None and args.instruction:
        args.instruction += _RETEST_NOTE

    from airaider.agents.factory import register_agent_tools
    from airaider.tools.authn.tools import browser_login, get_session, list_identities

    register_agent_tools(list_identities, get_session)
    if any(state.identity.method == "browser" for state in states):
        register_agent_tools(browser_login)


def attach_sandbox(
    manager: AuthManager, session: BaseSandboxSession, scope_context: dict[str, Any]
) -> SandboxAuth:
    """Give the agents of a running scan their identities and start the health checks."""
    from airaider.authn.sandbox import SandboxAuth

    scope_context["auth_identities"] = manager.matrix()
    sandbox = SandboxAuth(manager, session)
    set_sandbox_auth(sandbox)
    sandbox.start()
    return sandbox


async def detach_sandbox(sandbox: SandboxAuth, *, final_check: bool) -> None:
    """Stop the health checks. The final one catches a session that died unnoticed."""
    from airaider.report.state import get_global_report_state

    await sandbox.stop()
    if final_check:
        await sandbox.check_health()
    try:
        # The container can stay behind, on purpose or because removing it failed.
        await sandbox.remove_files()
    except Exception:
        logger.exception("The session files could not be removed from the sandbox")
    sandbox.manager.sandbox_emptied(work_is_over=final_check)
    set_sandbox_auth(None)
    if (state := get_global_report_state()) is not None:
        state.save_run_data()
