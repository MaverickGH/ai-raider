"""``list_identities``, ``get_session`` and ``browser_login``.

Registered only when the run has an auth profile. None of them returns a password, a
one-time code, a cookie value or a token: sessions go into files in the sandbox.
"""

from __future__ import annotations

import json
from typing import Any

from agents import RunContextWrapper, function_tool

from airaider.authn import active_auth, sandbox_auth
from airaider.authn.manager import IdentityUnavailableError
from airaider.authn.sandbox import HELPER_NAME, SANDBOX_DIR
from airaider.core.untrusted import add_notice


_UNAVAILABLE_ADVICE = (
    "Do not treat surfaces that need this identity as tested. Record them with "
    "record_coverage as needs_follow_up and name the identity."
)


def _dump(data: dict[str, Any]) -> str:
    return json.dumps(data, ensure_ascii=False)


def _answer(data: dict[str, Any], own: dict[str, Any]) -> str:
    """The result, with AI-Raider's ``own`` instructions outside of the untrusted block.

    The rest can quote the application: cookie names, error pages, reasons of a failure.
    """
    if add_notice(f"Note from AI-Raider: {_dump(own)}"):
        return _dump(data)
    return _dump({**data, **own})


def _failure(name: str, reason: str) -> str:
    return _answer(
        {"success": False, "identity": name, "error": reason}, {"advice": _UNAVAILABLE_ADVICE}
    )


def _description(name: str, data: dict[str, Any]) -> str:
    helper = f"python3 {SANDBOX_DIR}/{HELPER_NAME}"
    files = {
        "headers": f"{SANDBOX_DIR}/{name}.headers",
        "browser_state": f"{SANDBOX_DIR}/{name}.state.json",
    }
    in_header = data["headers"].get("Cookie", "").split("; ")
    other_paths = sorted(
        f"{c['name']} (path {c['path']})"
        for c in data["storage_state"]["cookies"]
        if f"{c['name']}={c['value']}" not in in_header
    )
    found = {
        "success": True,
        "identity": name,
        **({"cookies_not_in_headers_file": other_paths} if other_paths else {}),
        "origin": data["origin"],
        "carries": sorted(data["headers"]),
        "cookie_names": sorted({c["name"] for c in data["storage_state"]["cookies"]}),
        "files": files,
    }
    own: dict[str, Any] = {
        "usage": {
            "one request": f"{helper} request -i {name} -X GET {data['origin']}/path",
            "same request as several identities": (
                f"{helper} compare -i {name} -i anonymous {data['origin']}/path"
            ),
            "curl": f"curl -H @{files['headers']} {data['origin']}/path",
            "browser": (
                f"agent-browser --session {name} --state {files['browser_state']} "
                f"open {data['origin']}/"
            ),
        },
        "rules": (
            f"Send this session only to {data['origin']}. Use the files by path and do not "
            "print them. If requests start to answer as logged out, call get_session again."
        ),
    }
    if other_paths:
        own["note"] = (
            "The site limits the cookies in cookies_not_in_headers_file to a path. Use authn.py or "
            "the browser there; with the headers file such a request looks logged out."
        )
    return _answer(found, own)


@function_tool(timeout=30)
async def list_identities(ctx: RunContextWrapper) -> str:
    """List the test identities of this run: role, origin, owned objects and login state.

    Use it to build the subject side of an access matrix before you test IDOR or
    function-level authorization. ``anonymous`` means a request without any login.
    """
    manager = active_auth()
    if manager is None:
        return _dump({"success": False, "error": "This run has no auth profile"})
    rows = manager.matrix()
    for row in rows:
        state = manager.states.get(row["name"])
        row["status"] = state.status if state is not None else "ok"
        if state is not None and state.reason:
            row["reason"] = state.reason
    answer: dict[str, Any] = {"success": True, "identities": rows}
    if warnings := manager.same_accounts():
        answer["same_account_warnings"] = warnings
    return _dump(answer)


@function_tool(timeout=300)
async def get_session(ctx: RunContextWrapper, identity: str) -> str:
    """Get a working session of a test identity as files in the sandbox.

    The session is checked first and renewed when it has expired. You receive file paths
    and ready commands, never the password. Call it again whenever requests start to
    answer as logged out. Do not try to log in yourself: login attempts are limited to
    keep the test accounts from being locked.

    Args:
        identity: A name from ``list_identities``, for example ``user_a``.
    """
    sandbox = sandbox_auth()
    if sandbox is None:
        return _dump({"success": False, "error": "This run has no auth profile"})
    try:
        data = await sandbox.deliver(identity)
    except IdentityUnavailableError as exc:
        return _failure(identity, str(exc))
    return _description(identity, data)


@function_tool(timeout=600)
async def browser_login(
    ctx: RunContextWrapper,
    identity: str,
    username_selector: str = "",
    password_selector: str = "",
    submit_selector: str = "",
    otp_selector: str = "",
) -> str:
    """Log in through the page for an identity whose method is ``browser``.

    You find the fields, the tool types the credentials: you never see them. Open the
    login page yourself first, read it with ``agent-browser snapshot``, and pass stable
    CSS selectors. Snapshot refs such as ``@e3`` do not work here, because the tool
    opens the page again in its own browser session. Selectors from the profile win over
    yours. Failed attempts are limited, so check the selectors before you call.

    Args:
        identity: The identity to log in.
        username_selector: CSS selector of the user name field.
        password_selector: CSS selector of the password field.
        submit_selector: CSS selector of the button that sends the form.
        otp_selector: CSS selector of the one-time code field on the page that follows.
            Leave it empty when the site does not ask for a code.
    """
    sandbox = sandbox_auth()
    if sandbox is None:
        return _dump({"success": False, "error": "This run has no auth profile"})
    try:
        data = await sandbox.browser_login(
            identity,
            {
                "username": username_selector,
                "password": password_selector,
                "submit": submit_selector,
                "otp": otp_selector,
            },
        )
    except IdentityUnavailableError as exc:
        return _failure(identity, str(exc))
    return _description(identity, data)
