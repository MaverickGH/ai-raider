"""Nothing the agents leave in the disposable copy ends a scan, or stops the next one."""

from __future__ import annotations

import argparse
import asyncio
import importlib
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

from airaider.core.paths import run_dir_for
from airaider.interface import checkout_copy, copy_place, scan_setup
from airaider.interface.checkout_copy import finish_checkout_copies, protect_checkout
from airaider.report.state import ReportState, set_global_report_state
from airaider.runtime import session_manager


if TYPE_CHECKING:
    from collections.abc import Callable

main = importlib.import_module("airaider.interface.main")
cli = importlib.import_module("airaider.interface.cli")

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="file modes")
ROOT = Path(__file__).parents[1]


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "project"
    (directory / "src").mkdir(parents=True)
    (directory / "a.py").write_text("a = 1\n", encoding="utf-8")
    (directory / "src/b.py").write_text("b = 1\n", encoding="utf-8")
    (directory / ".env").write_text("SECRET=1\n", encoding="utf-8")
    monkeypatch.chdir(directory)
    return directory


def _start(project: Path) -> tuple[Path, list[str]]:
    source = {"source_path": str(project), "workspace_subdir": "p", "protect_metadata": True}
    args = argparse.Namespace(local_sources=[source], run_name="r")
    messages = protect_checkout(args)
    run_dir_for("r").mkdir(parents=True, exist_ok=True)
    return Path(args.local_sources[0]["source_path"]), messages


def _acl(path: Path, rule: str) -> None:
    subprocess.run(["/bin/chmod", "+a", rule, str(path)], check=True)  # noqa: S603


def _several(copy: Path) -> None:
    for number in range(300):
        (copy / f"x{number}").mkdir()
        (copy / f"x{number}").chmod((0o000, 0o600, 0o200)[number % 3])


def _nested(copy: Path) -> None:
    deepest = copy / "one/two/three"
    deepest.mkdir(parents=True)
    (deepest / "f").write_text("x", encoding="utf-8")
    (deepest / "f").chmod(0)
    for directory in (deepest, deepest.parent, copy / "one", copy / "src"):
        directory.chmod(0)


def _access_lists(copy: Path) -> None:
    (copy / "src/new").mkdir()
    (copy / "src/new/f").write_text("x", encoding="utf-8")
    for path in (copy / "src/new/f", copy / "src/new", copy / "src", copy / "a.py"):
        _acl(path, "everyone deny delete,read,readattr,write,writeattr")
    _acl(copy / "src", "everyone deny delete_child,list,search,add_file")
    os.chflags(copy / ".env", 2)


@pytest.mark.parametrize(
    "damage",
    [
        _several,
        _nested,
        pytest.param(
            _access_lists,
            marks=pytest.mark.skipif(sys.platform != "darwin", reason="macOS access lists"),
        ),
    ],
)
def test_missing_permissions_cost_neither_the_patch_nor_the_cleanup(
    project: Path, damage: Callable[[Path], None]
) -> None:
    copy, _ = _start(project)
    (copy / "a.py").write_text("a = 2\n", encoding="utf-8")
    damage(copy)
    messages = finish_checkout_copies()
    assert not copy.parent.exists()
    assert "Edits the agents made" in messages[0]
    patch = (run_dir_for("r") / "workspace-changes.patch").read_text(encoding="utf-8")
    assert "+a = 2" in patch
    # A directory that could not be read looked like one whose files were deleted.
    assert "b = 1" not in patch


def test_a_link_in_the_copy_leads_the_repair_nowhere(project: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "f").write_text("x", encoding="utf-8")
    (outside / "f").chmod(0o400)
    outside.chmod(0o500)
    copy, _ = _start(project)
    (copy / "link").symlink_to(outside)
    (copy / "file").symlink_to(outside / "f")
    (copy / "z").mkdir()
    (copy / "z").chmod(0)
    finish_checkout_copies()
    assert not copy.parent.exists()
    assert outside.stat().st_mode & 0o777 == 0o500
    assert (outside / "f").stat().st_mode & 0o777 == 0o400
    outside.chmod(0o700)


@pytest.mark.parametrize("failure", ["locked", "cleanup", "check"])
def test_the_exit_code_stays(
    project: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    failure: str,
) -> None:
    """The whole program, with a stub for the agents, which report a critical finding."""
    for name in (
        *("check_docker_installed", "pull_docker_image", "validate_environment"),
        *("start_background_check", "display_completion_message"),
    ):
        monkeypatch.setattr(main, name, lambda *_args, **_options: None)
    monkeypatch.setattr(main.posthog, "end", lambda *_args, **_options: None)
    monkeypatch.setattr(main.scarf, "end", lambda *_args, **_options: None)
    monkeypatch.setattr(main, "_bootstrap_scan", scan_setup.prepare_run)
    monkeypatch.setattr(sys, "argv", ["ai-raider", "-n", "-t", "."])
    seen: list[Path] = []

    async def agents(args: argparse.Namespace) -> None:
        state = ReportState(args.run_name)
        set_global_report_state(state)
        state.add_vulnerability_report(title="t", severity="critical")
        state.run_record["status"] = "completed"
        copy = Path(args.local_sources[0]["source_path"])
        seen.append(copy)
        (copy / "a.py").write_text("fix\n", encoding="utf-8")
        if failure == "locked":
            for number in range(5):
                (copy / f"x{number}").mkdir()
                (copy / f"x{number}").chmod(0)

    def broken(*_args: Any) -> Any:
        raise TypeError("open() missing required argument")

    if failure == "cleanup":
        monkeypatch.setattr(checkout_copy, "_save_changes", broken)
    elif failure == "check":
        monkeypatch.setattr("airaider.interface.live_checkout.check_live_checkout", broken)
    monkeypatch.setattr(cli, "run_cli", agents)
    with pytest.raises(SystemExit) as stopped:
        main.main()
    assert stopped.value.code == 2
    assert not seen[0].parent.exists()
    expected = {"cleanup": "were not saved", "check": "a step after the scan failed"}
    assert expected.get(failure, "workspace-changes.patch") in capsys.readouterr().out
    assert project.is_dir()


# --- what cannot be deleted ---------------------------------------------------------


def test_a_copy_that_stays_is_named_now_and_by_the_next_scan(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Such as files that agents made as root on Linux."""
    copy, _ = _start(project)
    place = checkout_copy._active[0].place
    with monkeypatch.context() as broken:
        broken.setattr("shutil.rmtree", lambda *_args, **_options: None)
        [message] = finish_checkout_copies()
        assert str(copy.parent) in message
        assert "could not be deleted" in message
        # The end of this process releases the lock.
        assert place.lock is not None
        os.close(place.lock)
        other, messages = _start(project)
        assert str(copy.parent) in messages[0]
        assert other.is_dir()
    checkout_copy._discard_all()
    _start(project)
    assert not copy.exists()


def test_a_broken_leftover_does_not_stop_the_next_scan(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    copy, _ = _start(project)
    place = checkout_copy._active.pop().place
    assert place.lock is not None
    os.close(place.lock)

    def broken(*_args: Any, **_options: Any) -> None:
        raise TypeError("open() missing required argument")

    with monkeypatch.context() as patched:
        patched.setattr("shutil.rmtree", broken)
        other, messages = _start(project)
        assert other.is_dir()
        assert str(copy.parent) in messages[0]
    checkout_copy._discard_all()
    _start(project)
    assert not copy.exists()


@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_files_of_root_go_back_to_the_user_before_the_sandbox_stops(
    monkeypatch: pytest.MonkeyPatch, platform: str
) -> None:
    calls: list[Any] = []

    class Session:
        async def exec(self, *command: str, **options: Any) -> Any:
            calls.append((command, options.get("user")))
            return SimpleNamespace(ok=lambda: True, stdout=b"1234:99\n")

    class Client:
        async def delete(self, _session: Any) -> None:
            calls.append("deleted")

    monkeypatch.setattr(session_manager.sys, "platform", platform)
    session = Session()
    sources = [
        {"source_path": "/c", "workspace_subdir": "p", "original_path": "/p"},
        {"source_path": "/live", "workspace_subdir": "q"},
    ]

    async def run() -> None:
        owners = await session_manager._owners_of_copies(session, sources)  # type: ignore[arg-type]
        bundle = {"client": Client(), "session": session, "owned_copies": owners}
        session_manager._SESSION_CACHE["x"] = bundle
        await session_manager.cleanup("x")

    asyncio.run(run())
    assert calls[-1] == "deleted"
    if platform == "darwin":
        assert calls == ["deleted"]
        return
    command, user = calls[-2]
    assert user == "root"
    assert command[:2] == ("find", "/workspace/p")
    assert command[-5:] == ("chown", "-h", "1234:99", "{}", "+")
    assert not any("/workspace/q" in str(call) for call in calls)


# --- several scans, and scans that are stopped --------------------------------------


def test_a_record_that_another_scan_looks_at_is_locked_in_the_end(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = copy_place.try_lock
    looking: list[int] = []

    def racing(handle: int) -> bool:
        if not looking:
            [path] = copy_place._records().glob("*.json")
            looking.append(os.open(path, os.O_RDWR))
            assert real(looking[0])
            assert not real(handle)
            os.close(looking[0])
            return False
        return real(handle)

    monkeypatch.setattr(copy_place, "try_lock", racing)
    copy, _ = _start(project)
    [path] = copy_place._records().glob("*.json")
    handle = os.open(path, os.O_RDWR)
    try:
        assert not real(handle), "the next scan would delete this copy"
    finally:
        os.close(handle)
    assert copy.is_dir()


_STOPPED = """
import importlib, sys, time
from airaider.interface import scan_setup
main = importlib.import_module("airaider.interface.main")
for name in ("check_docker_installed", "pull_docker_image", "validate_environment",
             "start_background_check", "display_completion_message"):
    setattr(main, name, lambda *a, **k: None)
def scan(args):
    scan_setup.prepare_run(args)
    print("COPY", args.local_sources[0]["source_path"], file=sys.__stdout__, flush=True)
    time.sleep(30)
async def interface(args):
    scan(args)
main._bootstrap_scan = scan
main.run_tui = interface
main.main()
"""


@pytest.mark.parametrize("options", [("-n",), ()], ids=["headless", "interactive"])
@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGHUP])
def test_a_closed_terminal_leaves_no_copy(
    project: Path, options: tuple[str, ...], number: signal.Signals
) -> None:
    environment = {**os.environ, "PYTHONPATH": str(ROOT), "AIRAIDER_TELEMETRY": "0"}
    with subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", _STOPPED, *options, "-t", "."],
        cwd=project,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    ) as process:
        assert process.stdout is not None
        line = next(line for line in process.stdout if line.startswith("COPY "))
        copy = Path(line.removeprefix("COPY ").strip())
        assert copy.is_dir()
        process.send_signal(number)
        process.wait(timeout=30)
    assert process.returncode == 1
    left = copy.parent.exists()
    if left:
        # A failure of this test must not leave it either.
        shutil.rmtree(copy.parent)
    assert not left
