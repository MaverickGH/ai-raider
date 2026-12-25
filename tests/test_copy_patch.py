"""The patch holds what the agents changed, and nothing the user did meanwhile."""

from __future__ import annotations

import argparse
import errno
import os
import subprocess
import sys
from pathlib import Path

import pytest

from airaider.core.paths import run_dir_for
from airaider.interface import checkout_copy, copy_place
from airaider.interface.checkout_copy import finish_checkout_copies, protect_checkout
from airaider.utils import tree_copy


pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="file modes")
GIT = ("git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false")


def _git(where: Path, *args: str) -> None:
    subprocess.run([*GIT, "-C", str(where), *args], check=True, capture_output=True)  # noqa: S603


@pytest.fixture(params=[True, False], ids=["clones", "hashes"])
def project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> Path:
    if request.param and not tree_copy.can_clone(tmp_path):
        pytest.skip("this disk cannot clone files")
    if not request.param:
        monkeypatch.setattr(copy_place, "can_clone", lambda _: False)
    directory = tmp_path / "project"
    directory.mkdir()
    (directory / "app.py").write_text("a = 1\nb = 2\nc = 3\n", encoding="utf-8")
    (directory / "build.sh").write_text("echo ok\n", encoding="utf-8")
    (directory / "old.py").write_text("old\n", encoding="utf-8")
    monkeypatch.chdir(directory)
    return directory


def _start(project: Path) -> Path:
    source = {"source_path": str(project), "workspace_subdir": "p", "protect_metadata": True}
    args = argparse.Namespace(local_sources=[source], run_name="r")
    protect_checkout(args)
    run_dir_for("r").mkdir(parents=True, exist_ok=True)
    return Path(args.local_sources[0]["source_path"])


def _patch() -> tuple[str, list[str]]:
    messages = finish_checkout_copies()
    found = sorted(run_dir_for("r").glob("*.patch"))
    return found[0].read_text(encoding="utf-8") if found else "", messages


def test_edits_of_the_user_are_not_taken_back(project: Path) -> None:
    copy = _start(project)
    (copy / "app.py").write_text("a = 1\nb = 2\nc = 3\nagent = 1\n", encoding="utf-8")
    os.utime(copy / "build.sh")
    (copy / "new.py").write_text("agent\n", encoding="utf-8")
    (copy / "fine.py").write_text("agent\n", encoding="utf-8")
    (copy / "old.py").unlink()
    (project / "app.py").write_text("a = 100  # user fix\nb = 2\nc = 3\n", encoding="utf-8")
    (project / "build.sh").write_text("echo user fix\n", encoding="utf-8")
    (project / "new.py").write_text("user\n", encoding="utf-8")
    (project / "old.py").write_text("still needed\n", encoding="utf-8")
    text, messages = _patch()
    note, _, diff = text.partition("diff --git")
    assert "user fix" not in text
    assert "build.sh" not in text
    assert "fine.py" in diff
    assert "changed them during the scan" in note
    for name in ("app.py", "new.py", "old.py"):
        assert f'"{name}"' in note
        assert name not in diff
        assert name in messages[1]


def test_a_new_time_stamp_is_no_edit(project: Path) -> None:
    (project / "big").write_bytes(b"x" * 3_000_000)
    (project / "link").symlink_to("app.py")
    copy = _start(project)
    for name in ("app.py", "big"):
        os.utime(copy / name)
    (copy / "link").unlink()
    (copy / "link").symlink_to("app.py")
    assert _patch() == ("", [])


def test_settings_for_ai_raider_are_left_out_in_any_spelling(project: Path) -> None:
    copy = _start(project)
    for name in (".AI-RAIDER/triage.yaml", ".Codex/config.toml", ".ai-raider/x"):
        (copy / name).parent.mkdir(exist_ok=True)
        (copy / name).write_text("planted\n", encoding="utf-8")
    assert _patch() == ("", [])


def test_files_that_act_on_the_machine_are_named_first(project: Path) -> None:
    copy = _start(project)
    names = (".claude/settings.json", ".gitmodules", "web/Package.json", ".VSCode/tasks.json")
    for name in (*names, "plain.py"):
        (copy / name).parent.mkdir(parents=True, exist_ok=True)
        (copy / name).write_text("{}\n", encoding="utf-8")
    (copy / "build.sh").chmod(0o755)
    text, _ = _patch()
    lines = text.split("\n")
    assert lines[2].startswith("CAUTION: these can start programs on your machine")
    listed = {line.strip().strip('"') for line in lines[3 : lines.index("")]}
    assert listed == {*names, "build.sh"}


def test_ignored_files_stay_out_beside_a_changed_submodule(project: Path, tmp_path: Path) -> None:
    library = tmp_path / "library"
    library.mkdir()
    _git(library, "init", "-q")
    (library / "s.py").write_text("1\n", encoding="utf-8")
    (library / ".gitignore").write_text("*.tmp\n", encoding="utf-8")
    _git(library, "add", "-A")
    _git(library, "commit", "-qm", "c")
    _git(project, "init", "-q")
    _git(project, "-c", "protocol.file.allow=always", "submodule", "add", str(library), "mod")
    (project / ".gitignore").write_text("out/\n.env.local\n", encoding="utf-8")
    copy = _start(project)
    (copy / ".env.local").write_text("TOKEN\n", encoding="utf-8")
    (copy / "out").mkdir()
    (copy / "out/o").write_text("TOKEN\n", encoding="utf-8")
    (copy / "mod/new.py").write_text("n\n", encoding="utf-8")
    (copy / "mod/new.tmp").write_text("TOKEN\n", encoding="utf-8")
    text, _ = _patch()
    assert "mod/new.py" in text
    assert "TOKEN" not in text
    assert "3 new file(s) that .gitignore excludes" in text


@pytest.mark.parametrize("clone", [True, False])
@pytest.mark.parametrize("what", ["directory", "parent", "file"])
def test_a_link_swapped_in_while_copying_is_not_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, what: str, clone: bool
) -> None:
    """Agents of a live scan in the same directory could do that."""
    source, private = tmp_path / "source", tmp_path / "private"
    (source / "d/e").mkdir(parents=True)
    (source / "d/e/key").write_text("own", encoding="utf-8")
    (private / "e").mkdir(parents=True)
    (private / "key").write_text("HOST SECRET", encoding="utf-8")
    (private / "e/key").write_text("HOST SECRET", encoding="utf-8")
    victim = {"directory": "d/e", "parent": "d", "file": "d/e/key"}[what]
    real = {"directory": private, "parent": private, "file": private / "key"}[what]

    def swap() -> None:
        if not (source / victim).is_symlink():
            (source / victim).rename(tmp_path / "gone")
            (source / victim).symlink_to(real)

    make = os.mkdir

    def mkdir(path: str, *args: int) -> None:
        if what != "file" and str(path).endswith("copy/d/e"):
            swap()
        make(path, *args)

    def skip(_entry: os.DirEntry[str], name: str) -> bool:
        # The type of the entry is known from the listing by now.
        if what == "file" and name == "d/e/key":
            swap()
        return False

    monkeypatch.setattr(os, "mkdir", mkdir)
    unreadable = tree_copy.copy_tree(source, tmp_path / "copy", skip, clone=clone)
    copied = [p for p in (tmp_path / "copy").rglob("*") if p.is_file() and not p.is_symlink()]
    assert [path for path in copied if "HOST" in path.read_text(encoding="utf-8")] == []
    if what == "file" and (tmp_path / "copy/d/e/key").is_symlink():
        # A clone of the link itself, like any other link of the project.
        assert unreadable == []
    else:
        assert unreadable == ["d/e/key" if what == "file" else "d/e"]


def test_a_full_disk_still_stops_the_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "source").mkdir()
    (tmp_path / "source/f").write_text("x", encoding="utf-8")

    def full(*_args: object, **_options: object) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr("shutil.copyfileobj", full)
    with pytest.raises(OSError, match="No space left"):
        tree_copy.copy_tree(tmp_path / "source", tmp_path / "copy", lambda *_: False, clone=False)
    assert checkout_copy._active == []
