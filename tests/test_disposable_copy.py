"""Every scan of a local directory works in a disposable copy, whatever the project is like."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from airaider.interface import checkout_copy, copy_place, scan_setup
from airaider.interface.change_trust import ChangeTrustError
from airaider.interface.checkout_copy import finish_checkout_copies, protect_checkout
from airaider.interface.cli_args import parse_arguments
from airaider.utils import tree_copy


if TYPE_CHECKING:
    from collections.abc import Iterator


@pytest.fixture(autouse=True)
def _local(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for name in ("CI", "GITHUB_BASE_REF", "GITHUB_ACTIONS", "AIRAIDER_LIVE_CHECKOUT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(checkout_copy, "_active", [])
    yield
    finish_checkout_copies()


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "home" / "project"
    directory.mkdir(parents=True)
    (directory / "app.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.chdir(directory)
    return directory


def _args(*directories: Path, **extra: Any) -> argparse.Namespace:
    sources = [
        {"source_path": str(path), "workspace_subdir": path.name, "protect_metadata": True}
        for path in directories
    ]
    return argparse.Namespace(local_sources=sources, run_name="r", **extra)


def _copies(args: argparse.Namespace) -> list[Path]:
    return [Path(source["source_path"]) for source in args.local_sources]


def _parse(monkeypatch: pytest.MonkeyPatch, *options: str) -> argparse.Namespace:
    monkeypatch.setattr(sys, "argv", ["ai-raider", "-n", "-t", ".", *options])
    return parse_arguments()


# --- which scans --------------------------------------------------------------------


def test_the_copy_is_the_default(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    args = _parse(monkeypatch)
    scan_setup.prepare_run(args)
    [copy] = _copies(args)
    assert copy != project.resolve()
    assert args.local_sources[0]["original_path"] == str(project.resolve())
    (copy / "app.py").write_text("broken\n", encoding="utf-8")
    assert (project / "app.py").read_text(encoding="utf-8") == "x = 1\n"


def test_the_live_directory_needs_a_flag_or_a_setting(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    args = _parse(monkeypatch, "--live-checkout")
    scan_setup.prepare_run(args)
    assert _copies(args) == [project.resolve()]
    assert capsys.readouterr().out.count("WARNING: live checkout") == 1

    monkeypatch.setenv("AIRAIDER_LIVE_CHECKOUT", "true")
    monkeypatch.setattr("airaider.config.loader._cached", None)
    args = _parse(monkeypatch)
    scan_setup.prepare_run(args)
    assert _copies(args) == [project.resolve()]
    args = _parse(monkeypatch, "--protect-checkout")
    scan_setup.prepare_run(args)
    assert _copies(args) != [project.resolve()]
    with pytest.raises(SystemExit):
        _parse(monkeypatch, "--protect-checkout", "--live-checkout")


def test_a_change_scan_is_never_live(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    git = ("git", "-C", str(project), "-c", "user.name=t", "-c", "user.email=t@example.com")
    for command in (("init", "-q"), ("add", "-A"), ("commit", "-qm", "c")):
        subprocess.run([*git, *command], check=True)  # noqa: S603
    subprocess.run([*git, "update-ref", "refs/remotes/origin/main", "HEAD"], check=True)  # noqa: S603
    monkeypatch.setenv("CI", "true")
    monkeypatch.setenv("GITHUB_BASE_REF", "main")
    with pytest.raises(SystemExit) as stopped:
        _parse(monkeypatch, "--live-checkout")
    assert stopped.value.code == 1
    assert "--live-checkout is not possible" in capsys.readouterr().err
    # The same decision again where the directory is mounted.
    args = _args(project, live_checkout=True)
    with pytest.raises(ChangeTrustError):
        scan_setup._wants_live_checkout(args)
    monkeypatch.setenv("AIRAIDER_LIVE_CHECKOUT", "true")
    monkeypatch.setattr("airaider.config.loader._cached", None)
    assert scan_setup._wants_live_checkout(_args(project)) is False


def test_the_terminal_interface_gets_the_messages(project: Path) -> None:
    args = _args(project, non_interactive=False)
    scan_setup._protect_checkout(args)
    assert "disposable copy" in args.notices[0]


# --- what is in the copy ------------------------------------------------------------


def test_an_ordinary_project_is_copied_completely(project: Path) -> None:
    """Not a git repository, with ignored files, links, and permissions of all kinds."""
    for name in (".env", ".gitignore", "node_modules/a/index.js", "build/out.bin", "новый файл"):
        (project / name).parent.mkdir(parents=True, exist_ok=True)
        (project / name).write_text(name, encoding="utf-8")
    (project / "run.sh").write_text("x", encoding="utf-8")
    (project / "run.sh").chmod(0o755)
    os.utime(project / "run.sh", (1_000_000_000, 1_000_000_000))
    (project / "empty").mkdir()
    (project / "link").symlink_to("app.py")
    (project / "dangling").symlink_to("/nowhere")
    (project / "folder-link").symlink_to("node_modules")
    (project / "frozen").mkdir()
    (project / "frozen/f").write_text("1", encoding="utf-8")
    (project / "frozen").chmod(0o555)
    os.mkfifo(project / "pipe")
    (project / "ai-raider_runs/old").mkdir(parents=True)
    args = _args(project)
    [message] = protect_checkout(args)
    assert "ignored files such as .env" in message
    [copy] = _copies(args)

    def listing(root: Path) -> set[str]:
        return {path.relative_to(root).as_posix() for path in root.rglob("*")}

    runs = {"ai-raider_runs", "ai-raider_runs/old"}
    assert listing(copy) == listing(project) - runs - {"pipe"}
    assert (copy / "link").readlink() == Path("app.py")
    assert (copy / "node_modules/a/index.js").read_text(encoding="utf-8") == (
        "node_modules/a/index.js"
    )
    assert (copy / "run.sh").stat().st_mode == (project / "run.sh").stat().st_mode
    assert (copy / "run.sh").stat().st_mtime == 1_000_000_000
    assert (copy / "frozen").stat().st_mode & 0o777 == 0o555
    root = copy.parent
    # Nothing was edited, so there is no patch to name.
    assert finish_checkout_copies() == []
    assert not root.exists()
    (project / "frozen").chmod(0o755)


def test_a_worktree_is_copied_with_its_link_to_the_repository(project: Path) -> None:
    git = ("git", "-C", str(project), "-c", "user.name=t", "-c", "user.email=t@example.com")
    worktree = project.parent / "worktree"
    for command in (
        ("init", "-q"),
        ("add", "-A"),
        ("commit", "-qm", "c"),
        ("worktree", "add", "-q", str(worktree)),
    ):
        subprocess.run([*git, *command], check=True)  # noqa: S603
    args = _args(worktree)
    _, message = protect_checkout(args)
    assert "no Git history" in message
    [copy] = _copies(args)
    assert (copy / ".git").read_bytes() == (worktree / ".git").read_bytes()
    assert (copy / "app.py").is_file()


@pytest.mark.parametrize("clones", [True, False])
def test_cloned_files_are_independent(project: Path, tmp_path: Path, clones: bool) -> None:
    if clones and not tree_copy.can_clone(tmp_path):
        pytest.skip("this disk cannot clone files")
    (project / "app.py").chmod(0o640)
    target = tmp_path / "copy"
    assert tree_copy.copy_tree(project, target, lambda *_: False, clone=clones) == []
    (target / "app.py").write_text("other", encoding="utf-8")
    assert (project / "app.py").read_text(encoding="utf-8") == "x = 1\n"
    assert (target / "app.py").stat().st_mode & 0o777 == 0o640


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root reads all")
def test_files_the_user_cannot_read_are_named(project: Path) -> None:
    """Such as the data directory of a database container; it must not stop the scan."""
    (project / "secret").write_text("x", encoding="utf-8")
    (project / "secret").chmod(0)
    (project / "db").mkdir()
    (project / "db").chmod(0)
    args = _args(project)
    try:
        messages = protect_checkout(args)
    finally:
        (project / "db").chmod(0o755)
    assert '"secret"' in messages[-1]
    assert '"db"' in messages[-1]
    assert "not tested" in messages[-1]
    assert (_copies(args)[0] / "app.py").is_file()


def test_several_targets_and_excluded_entries(project: Path) -> None:
    other = project.parent / "other"
    for name in ("data/raw/a.bin", "data/ok.txt", "lib/node_modules/x.js", "disk.iso"):
        (other / name).parent.mkdir(parents=True, exist_ok=True)
        (other / name).write_text("x", encoding="utf-8")
    args = _args(project, other, copy_exclude=["node_modules/", "*.iso", "data/raw"])
    messages = protect_checkout(args)
    first, second = _copies(args)
    assert (first / "app.py").is_file()
    found = sorted(p.relative_to(second).as_posix() for p in second.rglob("*"))
    assert found == ["data", "data/ok.txt", "lib"]
    for name in ("node_modules/", "*.iso", "data/raw"):
        assert f"{name} (1)" in messages[-1]
    # The agents install the packages again. That is no edit of the user's files.
    (second / "lib/node_modules").mkdir()
    (second / "lib/node_modules/x.js").write_text("agent", encoding="utf-8")
    assert finish_checkout_copies() == []


# --- where it goes ------------------------------------------------------------------


def test_no_copy_lies_where_agents_can_write(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (project / "tmp").mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(project / "tmp"))
    args = _args(project)
    protect_checkout(args)
    assert not _copies(args)[0].is_relative_to(project.resolve())


def test_a_target_that_does_not_fit_stops_the_scan(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (project / "videos").mkdir()
    (project / "videos/a").write_bytes(b"x" * 3_000_000)
    monkeypatch.setattr(copy_place, "can_clone", lambda _: False)
    usage = type(shutil.disk_usage(project))(10**9, 10**9 - 4_000_000, 4_000_000)
    monkeypatch.setattr(copy_place.shutil, "disk_usage", lambda _: usage)
    places = {path for parent in project.resolve().parents for path in _leftovers(parent)}
    with pytest.raises(ValueError, match="Largest entries") as stopped:
        protect_checkout(_args(project))
    for part in ("--live-checkout", "--copy-exclude", '"videos" 2.9 MB', "3.8 MB free"):
        assert part in str(stopped.value)
    assert {path for parent in project.resolve().parents for path in _leftovers(parent)} == places
    # Without the large part it fits.
    protect_checkout(_args(project, copy_exclude=["videos"]))


def _leftovers(parent: Path) -> list[Path]:
    try:
        return list(parent.glob(f"{copy_place.PREFIX}*"))
    except OSError:
        return []


def test_a_failure_removes_the_copies_made_before(project: Path) -> None:
    args = _args(project, project.parent / "missing")
    with pytest.raises(ValueError, match="no copy of"):
        protect_checkout(args)
    assert checkout_copy._active == []


# --- after a crash ------------------------------------------------------------------

_KILLED = """
import argparse, os, sys
from pathlib import Path
from airaider.interface.checkout_copy import protect_checkout
source = {"source_path": sys.argv[1], "workspace_subdir": "p", "protect_metadata": True}
args = argparse.Namespace(local_sources=[source], run_name="r")
protect_checkout(args)
print(args.local_sources[0]["source_path"], flush=True)
if sys.argv[2] == "wait":
    sys.stdin.read()
os._exit(9)
"""


def test_the_next_scan_deletes_what_a_killed_one_left(project: Path) -> None:
    home = Path.home()
    command = [sys.executable, "-c", _KILLED, str(project)]
    environment = {**os.environ, "HOME": str(home), "USERPROFILE": str(home)}
    options: dict[str, Any] = {"env": environment, "text": True, "stdout": subprocess.PIPE}
    options["cwd"] = Path(__file__).parents[1]
    with subprocess.Popen([*command, "wait"], stdin=subprocess.PIPE, **options) as running:  # noqa: S603
        assert running.stdout is not None
        used = Path(running.stdout.readline().strip())
        killed = subprocess.run([*command, "die"], check=False, **options)  # noqa: S603
        left = Path(killed.stdout.strip())
        assert used.is_dir()
        assert left.is_dir()
        messages = protect_checkout(_args(project))
        assert "interrupted scan left behind" in messages[0]
        assert not left.parent.exists()
        assert used.is_dir(), "the copy of a running scan must stay"
        running.communicate("")
    assert "interrupted" in protect_checkout(_args(project))[0]
    assert not used.parent.exists()


def test_a_record_cannot_delete_another_directory(project: Path) -> None:
    records = copy_place._records()
    records.mkdir(parents=True, exist_ok=True)
    victim = project.parent / f"{copy_place.PREFIX}victim"
    victim.mkdir()
    data = {"root": str(victim), "inode": 1, "original": "x"}
    (records / f"{victim.name}.json").write_text(json.dumps(data), encoding="utf-8")
    data = {"root": str(project), "inode": project.stat().st_ino, "original": "x"}
    (records / f"{copy_place.PREFIX}other.json").write_text(json.dumps(data), encoding="utf-8")
    protect_checkout(_args(project))
    assert victim.is_dir()
    assert (project / "app.py").is_file()
