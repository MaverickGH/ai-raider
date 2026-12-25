"""``ai-raider auth-check``: try the identities of a profile without a scan or an LLM."""

from __future__ import annotations

import argparse
import json
import sys

from airaider.authn import scope
from airaider.authn.profile import ProfileError
from airaider.authn.redaction import redact
from airaider.authn.run import build_manager, status_line, warning_lines
from airaider.engagement.run import activate_policy
from airaider.interface.change_trust import OVERRIDE_FLAG, check_auth_profile, pin_engagement
from airaider.interface.terminal_text import sanitize_terminal_text


EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2
#: Nothing failed, but an identity could not be checked here.
EXIT_NOT_CHECKED = 3


def run_auth_check(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="ai-raider auth-check",
        description=(
            "Log in as every identity of an auth profile and report the result. No scan, no "
            "sandbox and no LLM. This is about the accounts of the application under test; "
            "model sign-in is `ai-raider auth`."
        ),
        epilog="Exit codes: 0 all work, 1 an identity failed or the profile is not usable, "
        "2 wrong arguments, 3 none failed but some need a browser and were not checked.",
    )
    parser.add_argument("--auth-profile", required=True, metavar="PATH")
    parser.add_argument(
        "-t", "--target", required=True, action="append", metavar="URL", help="Authorized target"
    )
    parser.add_argument("--engagement", metavar="PATH", help="Engagement policy to respect")
    parser.add_argument(
        OVERRIDE_FLAG,
        dest="trust_config_from_change",
        action="store_true",
        help="Use a profile, secret file or engagement policy from the pull request under test, "
        "and OTP commands",
    )
    parser.add_argument("--json", action="store_true", help="Machine-readable result")
    parser.set_defaults(change_trust_notes=None)
    args = parser.parse_args(argv)

    try:
        for message in check_auth_profile(args):
            sys.stderr.write(f"{sanitize_terminal_text(message)}\n")
        # The same rule as for a scan: a change must not bring its own policy.
        activate_policy(args.engagement, pin_engagement(args))
        for message in args.change_trust_notes or []:
            sys.stderr.write(f"{sanitize_terminal_text(message)}\n")
        targets = [url if "://" in url else f"https://{url}" for url in args.target]
        for target in targets:
            scope.parse_origin(target)
        manager = build_manager(args.auth_profile, targets)
    except (ProfileError, ValueError) as exc:
        sys.stderr.write(f"Error: {sanitize_terminal_text(redact(str(exc)))}\n")
        return EXIT_FAILED

    states = manager.check_all()
    if args.json:
        rows = [
            {
                "identity": state.identity.name,
                "method": state.identity.method,
                "origin": state.identity.origin,
                "required": state.identity.required,
                "status": state.status,
                "reason": state.reason,
            }
            for state in states
        ]
        sys.stdout.write(
            redact(json.dumps({"identities": rows, "warnings": manager.warnings()})) + "\n"
        )
    else:
        sys.stdout.writelines(f"{status_line(state)}\n" for state in states)
        sys.stdout.writelines(f"{line}\n" for line in warning_lines(manager))
    if any(state.status not in ("ok", "not_checked") for state in states):
        return EXIT_FAILED
    return EXIT_NOT_CHECKED if any(s.status == "not_checked" for s in states) else EXIT_OK
