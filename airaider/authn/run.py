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
        for origin in (identity.origin, identity.login_origin):
            if not scope.policy_allows(f"{origin}/"):
                raise ProfileError(
                    f"identity {identity.name}: the engagement policy does not allow {origin}"
                )
    return AuthManager(profile)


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
    manager.earlier_problems = _earlier_problems(earlier)

    # An operator may also have pasted a password into the instruction.
    for name in ("instruction", "user_instruction", "user_explicit_instruction"):
        if text := getattr(args, name, None):
            setattr(args, name, redact(text))

    sys.stderr.write("Checking test identities:\n")
    states = manager.check_all()
    for state in states:
        sys.stderr.write(status_line(state) + "\n")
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


def _earlier_problems(earlier: dict[str, Any]) -> list[dict[str, str]]:
    """Problems of the run so far: a resume that works now does not undo them."""
    found: dict[tuple[str, str], dict[str, str]] = {}
    for key in ("earlier_problems", "problems"):
        for item in earlier.get(key) or []:
            if isinstance(item, dict) and item.get("problem") not in ("unused", "not_checked"):
                entry = {
                    name: str(item.get(name, "")) for name in ("identity", "problem", "reason")
                }
                found[entry["identity"], entry["problem"]] = entry
    return list(found.values())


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
        try:
            await sandbox.check_health()
        except Exception:
            logger.exception("The final session check failed")
    try:
        # The container can stay behind, on purpose or because removing it failed.
        await sandbox.remove_files()
    except Exception:
        logger.exception("The session files could not be removed from the sandbox")
    set_sandbox_auth(None)
    if (state := get_global_report_state()) is not None:
        state.save_run_data()
