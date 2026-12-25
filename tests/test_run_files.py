"""The host never writes or reads through something the sandbox planted in a run directory."""

from __future__ import annotations

import logging
import os
import re
import shutil
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import pytest

from airaider.audit import AuditLog, AuditLogError
from airaider.core import run_files
from airaider.core.paths import run_dir_for, runs_base_dir, runtime_state_dir
from airaider.core.run_files import UnsafePathError
from airaider.core.sessions import open_agent_session
from airaider.core.untrusted import run_marker
from airaider.interface.checkout_copy import CheckoutCopy, _save_changes
from airaider.interface.copy_place import Place
from airaider.interface.report_cli import run_report
from airaider.interface.tui.history import load_session_history
from airaider.interface.viewer.report_pdf import generate_report_pdf
from airaider.report.lifecycle import RunFilesError, load_run
from airaider.report.signoff import SignoffError, load_signoff
from airaider.report.state import ReportState
from airaider.report.triage import TriageError, find_triage, load_triage
from airaider.report.writer import read_run_record
from airaider.runtime.egress import EgressStack
from airaider.telemetry.logging import setup_scan_logging
from airaider.tools.coverage import tools as coverage
from airaider.tools.notes import tools as notes
from airaider.tools.test_objects import tools as test_objects
from airaider.tools.threat_model import tools as threat_model
from airaider.tools.todo import tools as todo


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="needs symbolic links")

SECRET = "the user's own file\n"  # noqa: S105


@pytest.fixture
def run_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    directory = run_dir_for("run")
    (directory / ".state").mkdir(parents=True)
    return directory


@pytest.fixture
def victim(tmp_path: Path) -> Path:
    path = tmp_path / "zshrc"
    path.write_text(SECRET, encoding="utf-8")
    return path


WRITERS: dict[str, Callable[[Path], object]] = {
    "write_text": lambda path: run_files.write_text(path, "x"),
    "append": lambda path: run_files.open_append(path).close(),
    "make_dir": lambda path: run_files.make_dir(path / "sub"),
    "read": run_files.read_text,
    "checked": run_files.checked,
}


@pytest.mark.parametrize("name", WRITERS)
def test_no_directory_on_the_way_may_be_a_link(run_dir: Path, tmp_path: Path, name: str) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "file").write_text(SECRET, encoding="utf-8")
    (run_dir / "vulnerabilities").symlink_to(elsewhere)
    with pytest.raises(UnsafePathError):
        WRITERS[name](run_dir / "vulnerabilities" / "file")
    shutil.rmtree(run_dir)
    run_dir.symlink_to(elsewhere)
    with pytest.raises(UnsafePathError):
        WRITERS[name](run_dir / "file")
    assert [p.name for p in elsewhere.iterdir()] == ["file"]
    assert (elsewhere / "file").read_text("utf-8") == SECRET


@pytest.mark.parametrize("dangling", [False, True])
def test_a_link_at_the_file_is_replaced_or_refused(
    run_dir: Path, victim: Path, dangling: bool
) -> None:
    if dangling:
        victim.unlink()
    path = run_dir / "file"
    path.symlink_to(victim)
    for refused in (run_files.open_append, run_files.read_bytes, run_files.checked):
        with pytest.raises(UnsafePathError):
            refused(path)
    run_files.write_text(path, "new")
    assert not path.is_symlink()
    assert run_files.read_text(path) == "new"
    assert victim.exists() is not dangling
    assert dangling or victim.read_text("utf-8") == SECRET


def test_special_files_are_refused_without_waiting(run_dir: Path) -> None:
    path = run_dir / "pipe"
    os.mkfifo(path)
    for refused in (run_files.open_append, run_files.read_bytes, run_files.checked):
        with pytest.raises(UnsafePathError):
            refused(path)


def test_ordinary_use(run_dir: Path) -> None:
    path = run_dir / "a" / "b" / "file"
    with pytest.raises(FileNotFoundError):
        run_files.read_text(path)
    run_files.remove(path)
    for _ in range(2):
        with run_files.open_append(path) as file:
            file.write(b"1")
    assert run_files.read_text(path) == "11"
    run_files.move(path, run_dir / "c" / "moved")
    assert run_files.read_bytes(run_dir / "c" / "moved") == b"11"
    run_files.remove(run_dir / "c" / "moved")
    assert not (run_dir / "c" / "moved").exists()
    run_files.write_text(path, "x")
    assert path.stat().st_mode & 0o777 == 0o600
    assert [p.name for p in path.parent.iterdir()] == ["file"]


def test_a_runs_directory_on_another_disk_still_works(run_dir: Path, tmp_path: Path) -> None:
    """The user may have linked the runs directory; only what lies below it is checked."""
    shutil.rmtree(runs_base_dir())
    (tmp_path / "disk").mkdir()
    runs_base_dir().symlink_to(tmp_path / "disk")
    run_files.write_text(run_dir / "file", "x")
    assert (tmp_path / "disk" / "run" / "file").read_text("utf-8") == "x"


@pytest.fixture
def pinned(run_dir: Path) -> Iterator[Path]:
    run_files.pin_runs_dir()
    yield run_dir
    run_files.unpin_runs_dir()


def test_a_replaced_parent_does_not_move_the_run(pinned: Path, tmp_path: Path) -> None:
    """The sandbox can rename directories above the runs directory in a mounted target."""
    work = Path.cwd()
    evil = tmp_path / "evil"
    (evil / "ai-raider_runs" / "run").mkdir(parents=True)
    work.rename(tmp_path / "moved")
    work.symlink_to(evil)

    assert run_dir_for("run") == pinned
    run_files.write_text(pinned / "file", "x")
    assert (tmp_path / "moved" / "ai-raider_runs" / "run" / "file").exists()
    assert list((evil / "ai-raider_runs" / "run").iterdir()) == []
    with pytest.raises(UnsafePathError):
        run_files.checked(pinned / "agents.db")


def test_a_run_named_by_a_path_is_protected_too(tmp_path: Path, victim: Path) -> None:
    root = run_files.add_root(tmp_path / "copy")
    (root / "vulnerabilities").mkdir(parents=True)
    (tmp_path / "elsewhere").mkdir()
    (root / "cards").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(UnsafePathError):
        run_files.write_text(root / "cards" / "x.md", "x")
    assert victim.read_text("utf-8") == SECRET


# --- every writer -------------------------------------------------------------------

FILES = [
    *("run.json", "report.html", "penetration_test_report.md", "findings.sarif"),
    *("vulnerabilities.json", "vulnerabilities.csv", "coverage.json"),
    "vulnerabilities/vuln-0001.md",
]


def _finish_run() -> None:
    state = ReportState("run")
    state.set_scan_config({"targets": []})
    state.add_vulnerability_report(title="a", severity="low")
    state.update_scan_final_fields("a", "b", "c", "d")


def test_reports_replace_planted_links(run_dir: Path, victim: Path) -> None:
    (run_dir / "vulnerabilities").mkdir()
    for name in FILES:
        if name != "run.json":
            (run_dir / name).symlink_to(victim)
    _finish_run()
    assert victim.read_text("utf-8") == SECRET
    for name in FILES:
        assert (run_dir / name).is_file()
        assert not (run_dir / name).is_symlink()


def test_cards_are_not_written_through_a_linked_directory(run_dir: Path, tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (run_dir / "vulnerabilities").symlink_to(elsewhere)
    ReportState("run").add_vulnerability_report(title="a", severity="low")
    assert list(elsewhere.iterdir()) == []


def test_the_log_does_not_follow_a_link_on_resume(run_dir: Path, victim: Path) -> None:
    (run_dir / "ai-raider.log").symlink_to(victim)
    with pytest.raises(UnsafePathError):
        setup_scan_logging(run_dir)
    assert victim.read_text("utf-8") == SECRET
    (run_dir / "ai-raider.log").unlink()
    for _ in range(2):
        teardown = setup_scan_logging(run_dir)
        logging.getLogger("airaider.test").info("a line")
        teardown()
    assert (run_dir / "ai-raider.log").read_text("utf-8").count("a line") == 2


@pytest.mark.parametrize("suffix", ["", "-journal", "-wal"])
async def test_the_agent_database_does_not_follow_links(
    run_dir: Path, victim: Path, suffix: str
) -> None:
    path = runtime_state_dir(run_dir) / "agents.db"
    Path(f"{path}{suffix}").symlink_to(victim)
    with pytest.raises(UnsafePathError):
        open_agent_session("root", path)
    assert load_session_history(run_dir, ["root"]) == []
    assert victim.read_text("utf-8") == SECRET


@pytest.mark.parametrize(
    ("hydrate", "persist", "name"),
    [
        (notes.hydrate_notes_from_disk, notes._persist, "notes.json"),
        (todo.hydrate_todos_from_disk, todo._persist, "todos.json"),
        (coverage.hydrate_coverage_from_disk, coverage._persist_locked, "coverage.json"),
        (
            threat_model.hydrate_threat_models_from_disk,
            threat_model._persist_locked,
            "threat_models.json",
        ),
    ],
)
def test_agent_state_does_not_follow_links(
    run_dir: Path, tmp_path: Path, hydrate: Any, persist: Any, name: str
) -> None:
    target = tmp_path / "target.json"
    target.write_text("{}", encoding="utf-8")
    state_dir = runtime_state_dir(run_dir)
    hydrate(state_dir)
    (state_dir / name).symlink_to(target)
    persist()
    assert not (state_dir / name).is_symlink()
    (state_dir / name).unlink()
    state_dir.rmdir()
    (tmp_path / "elsewhere").mkdir()
    state_dir.symlink_to(tmp_path / "elsewhere")
    persist()
    assert list((tmp_path / "elsewhere").iterdir()) == []
    assert target.read_text("utf-8") == "{}"


def test_the_patch_does_not_follow_a_link(
    run_dir: Path, victim: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    victim.unlink()
    (run_dir / "workspace-changes.patch").symlink_to(victim)
    monkeypatch.setattr("airaider.interface.checkout_copy._diff", lambda _scratch: b"diff")
    (tmp_path / "copy" / "tree").mkdir(parents=True)
    (tmp_path / "copy" / "tree" / "new").write_text("x", encoding="utf-8")
    copy = CheckoutCopy(tmp_path / "work", Place(tmp_path / "copy", clones=False), "", "run")
    patch = _save_changes(copy, run_dir)
    assert patch == run_dir / "workspace-changes-2.patch"
    assert not victim.exists()


# --- reads that decide something ----------------------------------------------------


def test_run_records_behind_links_are_refused(run_dir: Path, tmp_path: Path) -> None:
    _finish_run()
    for name in ("vulnerabilities.json", "run.json"):
        moved = (run_dir / name).rename(tmp_path / name)
        (run_dir / name).symlink_to(moved)
        with pytest.raises(RunFilesError, match="refusing a link"):
            load_run(run_dir)
        with pytest.raises(UnsafePathError):
            generate_report_pdf(run_dir)
        assert run_report(["render", "run"]) == 1
        if name == "run.json":
            with pytest.raises(RuntimeError, match="refusing a link"):
                read_run_record(run_dir)
            with pytest.raises(RuntimeError, match="refusing a link"):
                ReportState("run").hydrate_from_run_dir()
        (run_dir / name).unlink()
        moved.rename(run_dir / name)
    (run_dir / "signoff.json").symlink_to(tmp_path / "x")
    with pytest.raises(SignoffError):
        load_signoff(run_dir)


@pytest.mark.usefixtures("run_dir")
@pytest.mark.parametrize("linked", ["file", "directory"])
def test_the_default_triage_file_is_not_read_through_a_link(tmp_path: Path, linked: str) -> None:
    real = tmp_path / "real"
    real.mkdir()
    (real / "triage.yaml").write_text("version: 1\nfindings: []\n", encoding="utf-8")
    if linked == "file":
        Path(".ai-raider").mkdir()
        Path(".ai-raider/triage.yaml").symlink_to(real / "triage.yaml")
    else:
        Path(".ai-raider").symlink_to(real)
    with pytest.raises(TriageError):
        find_triage(None)
    # A file that the user names is theirs to choose.
    assert load_triage(real / "triage.yaml").entries == []


def _register_object(run_dir: Path) -> None:
    test_objects.hydrate_test_objects_from_disk(run_dir / ".state")
    test_objects.register("rec-42", "record", "agent")


def _open_audit_log(run_dir: Path) -> None:
    log = AuditLog(run_dir, policy_sha256=None, required=True)
    with pytest.raises(AuditLogError):
        log.open()
    log.close()


@pytest.mark.parametrize("dangling", [False, True])
@pytest.mark.parametrize(
    ("name", "write"),
    [
        ("test_objects.csv", _register_object),
        (".state/test_objects.json", _register_object),
        (".state/.test_objects.json.tmp", _register_object),
        ("audit.jsonl", _open_audit_log),
        (".state/untrusted-marker", lambda run_dir: run_marker(run_dir / ".state")),
    ],
)
def test_objects_audit_log_and_marker_do_not_follow_a_link(
    run_dir: Path, victim: Path, name: str, write: Callable[[Path], object], dangling: bool
) -> None:
    if dangling:
        victim.unlink()
    (run_dir / name).symlink_to(victim)
    write(run_dir)
    if dangling:
        assert not victim.exists()
    else:
        assert victim.read_text("utf-8") == SECRET


def test_the_gateways_log_does_not_follow_a_link(run_dir: Path, victim: Path) -> None:
    client = MagicMock()
    stack = EgressStack(MagicMock(), client=client, relay_port=1)
    stack._gateway = MagicMock()
    stack._gateway.logs.return_value = b'{"event": "summary"}\n'
    (run_dir / "egress-gateway.jsonl").symlink_to(victim)
    stack.close(run_dir / "egress-gateway.jsonl")
    assert victim.read_text("utf-8") == SECRET
    # The audit log still gets what the gateway said.
    assert stack.final_events == [{"event": "summary"}]


def test_modules_write_run_files_only_through_the_helper() -> None:
    """A new direct write in these packages is most likely a new way through a link."""
    package = Path(run_files.__file__).resolve().parents[1]
    direct = re.compile(
        r"\.write_text\(|\.write_bytes\(|NamedTemporaryFile|FileHandler\(|\.mkdir\("
        r"|\.open\(\"[wa]|\.read_text\(|\.read_bytes\("
    )
    allowed = {
        "core/run_files.py",
        # Not files of a run: packaged data, a logo the user names, the MCP configuration.
        *("report/standards/__init__.py", "report/branding.py", "tools/mcp/loader.py"),
        "tools/mcp/client.py",
        # Its own helper script, read on the host and in the sandbox. Sessions go to the
        # sandbox only, never to a file of the run.
        *("authn/sandbox.py", "authn/sandbox_client.py"),
        # Its list of runs directories lies in the user's home.
        "core/runs_registry.py",
        # The handler that opens the log through the helper.
        "telemetry/logging.py",
        # The .git file of a checkout, to find what else to mount.
        "runtime/session_manager.py",
    }
    found = {
        path.relative_to(package).as_posix()
        for folder in ("authn", "core", "report", "tools", "telemetry", "audit", "runtime")
        for path in (package / folder).rglob("*.py")
        if direct.search(path.read_text("utf-8"))
    }
    assert found <= allowed | {"telemetry/_common.py"}
