"""``ai-raider report``: record a tester's review, check it, and render reports again.

The sign-off is an integrity record. It shows that files changed after the review; it does
not prove who the reviewer is.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import TYPE_CHECKING, Any

from airaider.core.run_files import in_run_directory, read_bytes, remove, write_bytes
from airaider.interface.retest_cli import resolve_run
from airaider.interface.terminal_text import has_terminal_control, sanitize_terminal_text
from airaider.report.branding import (
    Branding,
    BrandingError,
    load_branding,
    make_party,
    write_branding,
)
from airaider.report.html import write_html_report_from_dir
from airaider.report.lifecycle import RunFiles, RunFilesError, load_run
from airaider.report.markdown import write_markdown_report_from_dir
from airaider.report.signoff import (
    CONFIRMED,
    NOT_REVIEWED,
    REJECTED,
    SIGNED,
    SIGNOFF_FILENAME,
    SignoffError,
    create_signoff,
    load_signoff,
    seal_reports,
    signoff_view,
    verify_signoff,
)
from airaider.utils.secret_files import make_private


if TYPE_CHECKING:
    from collections.abc import Callable


#: ``verify``: the run is intact, cannot be checked, or differs from what was signed.
EXIT_INTACT, EXIT_ERROR, EXIT_CHANGED = 0, 1, 2

_MAX_FIELD = 200
_MAX_STATEMENT = 20_000
_ERRORS = (RunFilesError, SignoffError, BrandingError, OSError)


def _out(text: str) -> None:
    sys.stdout.write(sanitize_terminal_text(text) + "\n")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-raider report", description="Sign, verify and render the report of a run."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    sign = commands.add_parser("sign", help="Record that a human tester reviewed the run")
    sign.add_argument("run", help="Run name or directory")
    sign.add_argument("--tester", required=True, metavar="NAME", help="Who reviewed the run")
    sign.add_argument("--credentials", default="", help="For example a certification")
    sign.add_argument("--organization", default="", help="Who the tester works for")
    sign.add_argument("--statement-file", metavar="PATH", help="Text of the tester's statement")
    sign.add_argument(
        "--confirmed", nargs="+", action="extend", default=[], metavar="ID", help="Real findings"
    )
    sign.add_argument(
        "--rejected", nargs="+", action="extend", default=[], metavar="ID", help="False findings"
    )
    sign.add_argument("--replace", action="store_true", help="Replace an earlier sign-off")

    verify = commands.add_parser(
        "verify",
        help="Check that nothing changed since the sign-off",
        description="Exit codes: 0 unchanged, 1 not signed or unreadable, 2 changed.",
    )
    verify.add_argument("run", help="Run name or directory")
    verify.add_argument(
        "--digest", metavar="SHA256", help="Record digest that 'report sign' printed"
    )

    render = commands.add_parser("render", help="Write the reports again, or add a PDF")
    render.add_argument("run", help="Run name or directory")
    render.add_argument("--client-name", help="Client shown in the report")
    render.add_argument("--client-logo", type=Path, metavar="PATH", help="PNG or JPEG file")
    render.add_argument("--tester-name", help="Testing company shown in the report")
    render.add_argument("--tester-logo", type=Path, metavar="PATH", help="PNG or JPEG file")
    render.add_argument("--pdf", type=Path, metavar="PATH", help="Also write a PDF, not encrypted")
    render.add_argument(
        "--show-cost",
        action="store_true",
        default=None,
        help="State the LLM cost and the AI model names in the reports written now "
        "(always: AIRAIDER_REPORT_SHOW_COST=true)",
    )
    return parser


def run_report(argv: list[str]) -> int:
    """Entry point for ``ai-raider report``."""
    args = _parser().parse_args(argv)
    commands: dict[str, Callable[[argparse.Namespace], int]] = {
        "sign": _sign,
        "verify": _verify,
        "render": _render,
    }
    try:
        return commands[args.command](args)
    except _ERRORS as exc:
        sys.stderr.write(f"Error: {sanitize_terminal_text(exc)}\n")
        return EXIT_ERROR


def _finished_run(name: str) -> RunFiles:
    run = load_run(resolve_run(name))
    if run.record.get("status") == "running":
        raise RunFilesError(f"Run {run.name} has not finished")
    return run


def _write_reports(run_dir: Path, *, show_cost: bool | None = None) -> None:
    write_markdown_report_from_dir(run_dir, show_cost=show_cost)
    write_html_report_from_dir(run_dir, show_cost=show_cost)


# --- sign ---------------------------------------------------------------------------


def _field(value: str, option: str) -> str:
    text = " ".join(value.split())
    if len(text) > _MAX_FIELD or has_terminal_control(text):
        raise SignoffError(f"{option} must be one line of at most {_MAX_FIELD} characters")
    return text


def _statement(path: str | None) -> str:
    if path is None:
        return ""
    try:
        text = Path(path).expanduser().read_text(encoding="utf-8").strip()
    except UnicodeDecodeError as exc:
        raise SignoffError(f"{path} is not UTF-8 text") from exc
    if not text or len(text) > _MAX_STATEMENT:
        raise SignoffError(f"{path} must hold 1 to {_MAX_STATEMENT} characters")
    return text


def _reviews(args: argparse.Namespace) -> dict[str, str]:
    if both := sorted(set(args.confirmed) & set(args.rejected)):
        raise SignoffError(f"Both confirmed and rejected: {', '.join(both)}")
    return dict.fromkeys(args.confirmed, CONFIRMED) | dict.fromkeys(args.rejected, REJECTED)


def _tool_version() -> str | None:
    try:
        return version("ai-raider-agent")
    except PackageNotFoundError:
        return None


def _sign(args: argparse.Namespace) -> int:
    run = _finished_run(args.run)
    tester = {
        "name": _field(args.tester, "--tester"),
        "credentials": _field(args.credentials, "--credentials"),
        "organization": _field(args.organization, "--organization"),
    }
    if not tester["name"]:
        raise SignoffError("--tester cannot be empty")
    reviews, statement = _reviews(args), _statement(args.statement_file)

    path = run.path / SIGNOFF_FILENAME
    earlier: dict[str, Any] | None = None
    previous: bytes | None = None
    damaged: str | None = None
    if path.exists() or path.is_symlink():
        if not args.replace:
            raise SignoffError(f"Run {run.name} already has a sign-off; use --replace to sign anew")
        if path.is_symlink() or not path.is_file():
            raise SignoffError(f"{path} is not a plain file; remove it before signing")
        previous = read_bytes(path)
        try:
            earlier = load_signoff(run.path)
        except SignoffError as exc:
            damaged = hashlib.sha256(previous).hexdigest()
            problem = sanitize_terminal_text(exc)
            _out(f"WARNING: the earlier sign-off cannot be read and is replaced: {problem}")
    try:
        document = create_signoff(
            run,
            tester=tester,
            reviews=reviews,
            statement=statement,
            tool_version=_tool_version(),
            replaces=earlier,
            replaces_damaged=damaged,
        )
        _write_reports(run.path)
        document = seal_reports(run.path, document)
    except Exception:
        # A half-written sign-off must not look like a finished one.
        if previous is None:
            remove(path)
        else:
            write_bytes(path, previous)
        raise

    states = [item["review"] for item in document["findings"]]
    _out(
        f"Signed {run.name} as {tester['name']}: {states.count(CONFIRMED)} confirmed, "
        f"{states.count(REJECTED)} rejected, {states.count(NOT_REVIEWED)} not reviewed"
    )
    if sealed := document.get("audit_log"):
        _out(f"Audit log: {sealed['entries']} entries, final hash {sealed['final_hash']}")
        if sealed["status"] != "intact":
            _out(
                "WARNING: the audit log does not cover the whole run; see "
                f"'ai-raider audit verify {run.name}'"
            )
    _out(f"Record digest (SHA-256): {document['record_sha256']}")
    _out("Keep the digest outside of the run directory, and pass it to 'report verify --digest'.")
    _out("This is an integrity record. It does not prove the identity of the tester.")
    return EXIT_INTACT


# --- verify -------------------------------------------------------------------------


def _verify(args: argparse.Namespace) -> int:
    run_dir = resolve_run(args.run)
    document = load_signoff(run_dir)
    if document is None:
        raise SignoffError(f"{run_dir.name} has no sign-off: not reviewed by a human tester")
    problems = verify_signoff(run_dir, document)
    digest = document["record_sha256"]
    if args.digest and args.digest.strip().lower() != digest:
        problems.append(f"{SIGNOFF_FILENAME}: is not the record with the given digest")
    if problems:
        _out(f"CHANGED: {run_dir.name} differs from what {document['tester']['name']} signed")
        for problem in problems:
            _out(f"  {problem}")
        return EXIT_CHANGED
    count = len(document["evidence"]) + len(document["reports"])
    count += bool(document.get("audit_log"))
    _out(
        f"Unchanged: {count} files match the sign-off of {document['tester']['name']} "
        f"({document['signed_at']})"
    )
    _out(f"Record digest (SHA-256): {digest}")
    if not args.digest:
        _out("Compare it with the digest noted when signing: the record itself can be replaced.")
    return EXIT_INTACT


# --- render -------------------------------------------------------------------------


def _render(args: argparse.Namespace) -> int:
    run = _finished_run(args.run)
    options = (args.client_name, args.client_logo, args.tester_name, args.tester_logo)
    branded = any(option is not None for option in options)
    signed = signoff_view(run.path)[0] == SIGNED
    if signed and (branded or args.pdf is None):
        raise SignoffError(
            f"Run {run.name} is signed and rendering would change its files. Set names and "
            f"logos before signing. To change them now, remove {SIGNOFF_FILENAME}, render, "
            "and sign again. A PDF alone can always be written with --pdf."
        )
    if branded:
        current = load_branding(run.path)
        branding = Branding(
            client=make_party(args.client_name, args.client_logo, current.client),
            tester=make_party(args.tester_name, args.tester_logo, current.tester),
        )
        write_branding(run.path, branding)
    if not signed:
        _write_reports(run.path, show_cost=args.show_cost)
        _out(f"Wrote penetration_test_report.md and report.html in {run.path}")
    if args.pdf is not None:
        # Loads the whole viewer, which 'verify' in a pipeline should not wait for.
        from airaider.interface.viewer.report_pdf import (  # noqa: PLC0415
            generate_report_pdf,
        )

        path = args.pdf.expanduser()
        pdf = generate_report_pdf(run.path, show_cost=args.show_cost)
        if in_run_directory(path):
            write_bytes(path, pdf)
        else:
            make_private(path)
            path.write_bytes(pdf)
        _out(f"Wrote {path} (not encrypted)")
    return EXIT_INTACT


__all__ = ["run_report"]
