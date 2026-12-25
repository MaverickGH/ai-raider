"""The audit log file: one JSON object per line, each carrying the hash of the one before.

``hash`` is the SHA-256 of the line without its ``hash`` field, and ``prev`` is the hash of
the previous line. Changing, removing or reordering a line therefore breaks every hash after
it. Cutting lines off the end leaves a valid chain, so ``run.json`` keeps the number of
entries and the last hash. None of this proves who wrote the log: whoever can rewrite the
log and ``run.json`` together can produce a new valid pair.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from airaider.audit.redaction import redact_fields
from airaider.engagement.restrictions import HeldBack


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


logger = logging.getLogger(__name__)

AUDIT_LOG_NAME = "audit.jsonl"
AUDIT_LOG_VERSION = 1
RUN_RECORD_KEY = "audit_log"
GENESIS_HASH = "0" * 64
_UNFINISHED = "has no end"


class AuditLogError(RuntimeError):
    """The audit log cannot be written or no longer is what this run wrote."""


def _dump(entry: dict[str, Any]) -> str:
    text = json.dumps(entry, ensure_ascii=False, separators=(",", ":"), default=str)
    # Agents can produce lone surrogates, which no UTF-8 file can hold.
    return text.encode("utf-8", errors="replace").decode("utf-8")


def _utc(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass
class Verification:
    entries: int = 0
    final_hash: str = GENESIS_HASH
    #: What contradicts the chain or ``run.json``. Any of these means the log was changed.
    problems: list[str] = field(default_factory=list)
    #: Why the end of the log, or part of the run, cannot be vouched for.
    gaps: list[str] = field(default_factory=list)
    #: Length of the part before a last line that was never finished, or ``None``.
    whole_size: int | None = None

    @property
    def status(self) -> str:
        return "broken" if self.problems else "incomplete" if self.gaps else "intact"


def _read_chain(path: Path) -> Iterator[tuple[int, dict[str, Any] | None, str, str]]:
    """Yield number, entry, its hash and what is wrong with the line, if anything."""
    previous = GENESIS_HASH
    number = 0
    with path.open("rb") as handle:
        for number, raw in enumerate(handle, start=1):
            entry, stated, problem = _check_line(raw, number, previous)
            yield number, entry, stated, problem
            previous = stated


def _check_line(raw: bytes, number: int, previous: str) -> tuple[dict[str, Any] | None, str, str]:
    if not raw.endswith(b"\n"):
        return None, "", _UNFINISHED
    try:
        text = raw.decode("utf-8")
        entry = json.loads(text)
    except (ValueError, RecursionError):
        return None, "", "is not valid JSON"
    if not isinstance(entry, dict) or not isinstance(entry.get("hash"), str):
        return None, "", "is not an audit entry"
    stated = entry["hash"]
    body = {key: value for key, value in entry.items() if key != "hash"}
    # Comparing the whole line also catches repeated keys, which a parser drops silently.
    if hashlib.sha256(_dump(body).encode()).hexdigest() != stated or text != (
        f"{_dump({**body, 'hash': stated})}\n"
    ):
        return entry, stated, "was changed"
    if entry.get("prev") != previous or entry.get("seq") != number:
        return entry, stated, "does not follow the line before it"
    return entry, stated, ""


def verify_audit_log(path: Path, recorded: Any, *, running: bool = False) -> Verification:
    """Check the chain, and its end against what ``run.json`` recorded.

    Every run writes that record right after it opens the log, so only a run that is still
    ``running``, or died in between, can have a log without one.
    """
    result = Verification()
    recorded = recorded if isinstance(recorded, dict) else {}
    count = recorded.get("entries")
    at_recorded_end: str | None = GENESIS_HASH if count == 0 else None
    try:
        torn = _torn_bytes(path)
        for number, _, stated, problem in _read_chain(path):
            if torn and problem == _UNFINISHED:
                # Only the last line can lack its end. What came before it still stands.
                result.whole_size = path.stat().st_size - torn
                break
            if problem:
                result.problems.append(f"line {number} {problem}")
            result.entries, result.final_hash = number, stated
            if number == count:
                at_recorded_end = stated
    except FileNotFoundError:
        if count is None:
            result.gaps.append("this run has no audit log")
        else:
            result.problems.append(f"{path.name} is missing")
        return result
    except OSError as exc:
        result.problems.append(f"{path.name} cannot be read: {exc}")
        return result
    _check_end(result, recorded, at_recorded_end, running=running)
    return result


def _torn_bytes(path: Path) -> int:
    """How many bytes follow the last line end: a write that a crash cut short."""
    size = path.stat().st_size
    with path.open("rb") as handle:
        position = size
        while position > 0:
            start = max(0, position - 65536)
            handle.seek(start)
            found = handle.read(position - start).rfind(b"\n")
            if found >= 0:
                return size - (start + found + 1)
            position = start
    return size


def _check_end(
    result: Verification, recorded: dict[str, Any], at_recorded_end: str | None, *, running: bool
) -> None:
    count, final = recorded.get("entries"), recorded.get("final_hash")
    if count is None or final is None:
        if running:
            result.gaps.append("run.json does not record where the log ends yet")
        else:
            result.problems.append(
                "run.json has no record of this log, although the run wrote one: the record was "
                "removed, and the log may have been rewritten"
            )
    elif at_recorded_end is None:
        result.problems.append(
            f"entries are missing at the end: run.json records {count}, the log has "
            f"{result.entries}"
        )
    elif at_recorded_end != final:
        result.problems.append("the final hash in run.json is a different one")
    elif recorded.get("ended") and result.entries != count:
        result.problems.append("entries were added after the run ended")
    elif not recorded.get("ended"):
        result.gaps.append(
            f"the run did not close its log; run.json vouches for the first {count} of "
            f"{result.entries} entries"
        )
    if result.whole_size is not None:
        if recorded.get("ended"):
            result.problems.append("something was added after the run ended")
        else:
            note = "the last line is incomplete, as after a crash during a write"
            result.gaps.insert(0, note)
    if recorded.get("failure"):
        result.gaps.append(f"recording stopped during the run: {recorded['failure']}")


def read_entries(path: Path) -> list[dict[str, Any]]:
    """Every readable entry in the order it was written."""
    return [entry for _, entry, _, _ in _read_chain(path) if entry is not None]


class AuditLog:
    """Appends to one run's log. Safe to use from several threads.

    With ``required`` a log that cannot be written raises :class:`AuditLogError`, before the
    action it should have recorded. Otherwise recording stops with a warning, and the reason
    is kept for ``run.json``.
    """

    def __init__(
        self,
        run_dir: Path,
        *,
        policy_sha256: str | None,
        required: bool,
        target_hosts: tuple[str, ...] = (),
    ) -> None:
        self.path = run_dir / AUDIT_LOG_NAME
        self.run_dir = run_dir
        self.policy_sha256 = policy_sha256
        self.required = required
        self.target_hosts = target_hosts
        #: What did not run. Counted here because every tool call passes, and kept in memory,
        #: so that it is known even when the file cannot be written.
        self.held_back = HeldBack()
        self.failure: str | None = None
        self._earlier_failure: Any = None
        self.entries = 0
        self.final_hash = GENESIS_HASH
        self.ended = False
        self._size = 0
        self._fd: int | None = None
        self._lock = threading.RLock()

    def open(self, recorded: Any = None) -> None:
        """Start the log, or continue the one of a resumed run after verifying it."""
        with self._lock:
            try:
                self._open(recorded)
            except (OSError, AuditLogError) as exc:
                self._fail(str(exc))

    def _open(self, recorded: Any) -> None:
        cut = None
        if self.path.exists() or recorded:
            found = verify_audit_log(self.path, recorded)
            if found.problems:
                raise AuditLogError(
                    f"the audit log of this run was changed: {'; '.join(found.problems[:3])}"
                )
            self.entries, self.final_hash = found.entries, found.final_hash
            cut = found.whole_size
            # A resumed run can record again, but the hole in the log stays.
            self._earlier_failure = recorded.get("failure") if recorded else None
        # Never through a link: the run directory may lie where an agent can write.
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        self._fd = os.open(self.path, flags, 0o600)
        self._size = os.fstat(self._fd).st_size
        if cut is not None:
            removed = self._size - cut
            self._size = cut
            os.ftruncate(self._fd, cut)
            self.append(
                "log_repaired",
                {"reason": f"removed an incomplete last line of {removed} bytes left by a crash"},
            )

    def _fail(self, reason: str) -> None:
        if self.failure is None:
            self.failure = reason
            logger.error("Audit log: %s", reason)
        if self.required:
            raise AuditLogError(self._stop_message())

    def _stop_message(self) -> str:
        return (
            f"The audit log can no longer be kept ({self.failure}). Under an engagement "
            "policy nothing runs without it, so the run stops."
        )

    def check(self) -> None:
        """Raise when the log failed, or is not the file this run wrote (only if required)."""
        with self._lock:
            if self.failure is None:
                try:
                    self._check_file()
                except OSError as exc:
                    self._fail(str(exc))
            elif self.required:
                raise AuditLogError(self._stop_message())

    def _check_file(self) -> None:
        if self._fd is None:
            raise OSError("the log is not open")
        mine = os.fstat(self._fd)
        there = self.path.lstat()
        if (mine.st_dev, mine.st_ino) != (there.st_dev, there.st_ino):
            raise OSError("the file was replaced")
        if mine.st_size != self._size:
            raise OSError("the file was changed from outside")

    def append(self, kind: str, fields: dict[str, Any], *, at: datetime | None = None) -> int:
        """Write one entry and return its number, or 0 when recording has stopped."""
        with self._lock:
            self.check()
            if self.failure is not None or self._fd is None:
                return 0
            entry = {
                "seq": self.entries + 1,
                "time": _utc(at or datetime.now(UTC)),
                "type": kind,
                **redact_fields(fields),
                "policy": self.policy_sha256,
                "prev": self.final_hash,
            }
            digest = hashlib.sha256(_dump(entry).encode()).hexdigest()
            line = f"{_dump({**entry, 'hash': digest})}\n".encode()
            try:
                self._write(line)
            except OSError as exc:
                self._fail(str(exc))
                return 0
            self.entries += 1
            self.final_hash = digest
            self._size += len(line)
            return self.entries

    def _write(self, line: bytes) -> None:
        if self._fd is None:
            raise OSError("the log is not open")
        try:
            whole = os.write(self._fd, line) == len(line)
            os.fsync(self._fd)
        except OSError:
            self._take_back()
            raise
        if not whole:
            self._take_back()
            raise OSError("the disk took only part of an entry")

    def _take_back(self) -> None:
        """Remove a partial line, so that what was recorded before stays verifiable."""
        if self._fd is not None:
            with contextlib.suppress(OSError):
                os.ftruncate(self._fd, self._size)

    def head(self) -> dict[str, Any]:
        """What ``run.json`` keeps, so that a shortened log can be told from a whole one."""
        with self._lock:
            return {
                "file": AUDIT_LOG_NAME,
                "entries": self.entries,
                "final_hash": self.final_hash,
                "ended": self.ended,
                "failure": self.failure or self._earlier_failure,
            }

    def end(self, outcome: str) -> None:
        """Write the last entry, re-read the whole file, and close it."""
        with self._lock:
            try:
                if self.failure is None:
                    self.append("run_ended", {"outcome": outcome})
                    found = verify_audit_log(self.path, self.head())
                    if found.problems:
                        self._fail(f"the log was changed: {'; '.join(found.problems[:3])}")
                    self.ended = self.failure is None
                elif self.required:
                    raise AuditLogError(self._stop_message())
            finally:
                self.close()

    def close(self) -> None:
        with self._lock:
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None


_active: dict[str, AuditLog] = {}


def set_active_audit_log(log: AuditLog | None) -> None:
    _active.clear()
    if log is not None:
        _active["log"] = log


def get_active_audit_log() -> AuditLog | None:
    return _active.get("log")
