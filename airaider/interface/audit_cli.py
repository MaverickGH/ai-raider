"""``ai-raider audit``: check a run's audit log, and hand it over in a readable form."""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from airaider.audit.log import (
    AUDIT_LOG_NAME,
    RUN_RECORD_KEY,
    Verification,
    read_entries,
    verify_audit_log,
)
from airaider.interface.retest_cli import resolve_run
from airaider.interface.terminal_text import sanitize_terminal_text
from airaider.report.lifecycle import RunFilesError
from airaider.report.writer import csv_safe, read_run_record


if TYPE_CHECKING:
    from collections.abc import Callable


EXIT_BROKEN = 1
EXIT_INCOMPLETE = 3
_EXIT_CODES = {"intact": 0, "broken": EXIT_BROKEN, "incomplete": EXIT_INCOMPLETE}
_SHOWN_PROBLEMS = 20
_COLUMNS = (
    "time",
    "type",
    "agent",
    "tool",
    "targets",
    "summary",
    "decision",
    "decided_by",
    "reason",
    "result",
    "result_time",
    "policy",
    "seq",
    "hash",
)


def run_audit(argv: list[str]) -> int:
    """Entry point for ``ai-raider audit``."""
    parser = argparse.ArgumentParser(
        prog="ai-raider audit", description="Check or export the audit log of a run."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser(
        "verify",
        help="Check that nothing in the log was changed or removed",
        description=(
            "Exit code 0: intact. 1: changed. 3: nothing contradicts the log, but it does not "
            "cover the whole run or the run did not close it."
        ),
    )
    verify.add_argument("run", help="Run name, or path to a run directory")
    verify.add_argument(
        "--final-hash",
        metavar="SHA256",
        help="The final hash you received separately from the log; it must match",
    )
    export = commands.add_parser("export", help="Write the log as one table, ordered by time")
    export.add_argument("run", help="Run name, or path to a run directory")
    export.add_argument("--format", choices=("csv", "json"), default="csv")
    export.add_argument("-o", "--output", metavar="PATH", help="New file (default: print it)")
    args = parser.parse_args(argv)
    try:
        run_dir = resolve_run(args.run)
        if not run_dir.is_dir():
            raise RunFilesError(f"No run found at {run_dir}")  # noqa: TRY301
        record = read_run_record(run_dir)
        found = verify_audit_log(
            run_dir / AUDIT_LOG_NAME,
            record.get(RUN_RECORD_KEY),
            running=record.get("status") == "running",
        )
        return _verify(args, found) if args.command == "verify" else _export(args, run_dir, found)
    except (RunFilesError, RuntimeError, TypeError, OSError) as exc:
        sys.stderr.write(f"Error: {sanitize_terminal_text(exc)}\n")
        return 1


def _write_verdict(found: Verification, write: Callable[[str], Any]) -> None:
    text = {
        "intact": "intact",
        "broken": "CHANGED: do not rely on this log",
        "incomplete": "no change found, but the log is incomplete",
    }[found.status]
    write(f"Audit log: {text}\n")
    notes = [*found.problems, *found.gaps]
    for note in notes[:_SHOWN_PROBLEMS]:
        write(f"  - {sanitize_terminal_text(note)}\n")
    if len(notes) > _SHOWN_PROBLEMS:
        write(f"  - and {len(notes) - _SHOWN_PROBLEMS} more\n")


def _verify(args: argparse.Namespace, found: Verification) -> int:
    if args.final_hash and args.final_hash.strip().lower() != found.final_hash:
        found.problems.append("the final hash is not the one you gave")
    _write_verdict(found, sys.stdout.write)
    sys.stdout.write(
        f"Entries: {found.entries}\nFinal hash: {sanitize_terminal_text(found.final_hash)}\n"
    )
    return _EXIT_CODES[found.status]


def build_rows(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per action with its result, and one per other event, ordered by time."""
    rows: list[dict[str, Any]] = []
    actions: dict[Any, dict[str, Any]] = {}
    for entry in entries:
        if entry.get("type") == "result" and entry.get("action") in actions:
            action = actions[entry["action"]]
            action["result"], action["result_time"] = entry.get("status"), entry.get("time")
            if entry.get("reason"):
                action["reason"] = entry["reason"]
            continue
        row = dict(entry)
        if entry.get("type") == "action":
            row["result"], row["result_time"] = "no result recorded", ""
            actions[entry.get("seq")] = row
        elif entry.get("type") != "result":
            skipped = {*_COLUMNS, "prev", "agent_id"}
            row["summary"] = json.dumps(
                {k: v for k, v in entry.items() if k not in skipped}, ensure_ascii=False
            )
        rows.append(row)
    # The gateway's events are appended when it stops, under the time they happened.
    return sorted(rows, key=lambda row: str(row.get("time") or ""))


def _export(args: argparse.Namespace, run_dir: Path, found: Verification) -> int:
    rows = build_rows(read_entries(run_dir / AUDIT_LOG_NAME))
    if args.format == "json":
        document = {
            "run": run_dir.name,
            "verification": {
                "status": found.status,
                "entries": found.entries,
                "final_hash": found.final_hash,
                "problems": found.problems,
                "gaps": found.gaps,
            },
            "entries": rows,
        }
        # Escaped, so that control characters from a target cannot act on a terminal.
        text = json.dumps(document, ensure_ascii=not args.output, indent=2) + "\n"
    else:
        text = _csv(rows, for_terminal=not args.output)
    if args.output:
        try:
            with Path(args.output).open("x", encoding="utf-8", newline="") as handle:
                handle.write(text)
        except FileExistsError:
            raise RunFilesError(f"{args.output} already exists") from None
    else:
        sys.stdout.write(text)
    if found.status != "intact":
        _write_verdict(found, sys.stderr.write)
    return EXIT_BROKEN if found.status == "broken" else 0


def _csv(rows: list[dict[str, Any]], *, for_terminal: bool) -> str:
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(_COLUMNS)
    for row in rows:
        cells = []
        for column in _COLUMNS:
            value = row.get(column)
            text = " ".join(map(str, value)) if isinstance(value, list) else str(value or "")
            cells.append(csv_safe(sanitize_terminal_text(text) if for_terminal else text))
        writer.writerow(cells)
    return buffer.getvalue()
