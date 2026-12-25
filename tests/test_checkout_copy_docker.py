"""Live check, no LLM: what an agent does in the sandbox does not reach the host checkout.

Needs a Docker daemon and the sandbox image, so it only runs when asked for:
``AIRAIDER_DOCKER_TESTS=1 uv run pytest tests/test_checkout_copy_docker.py``.
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from typing import TYPE_CHECKING, Any

import pytest

from airaider.config import load_settings
from airaider.core.paths import run_dir_for
from airaider.core.run_files import unpin_runs_dir
from airaider.interface import scan_setup
from airaider.interface.checkout_copy import finish_checkout_copies
from airaider.interface.cli_args import parse_arguments
from airaider.interface.live_checkout import check_runs_dir
from airaider.runtime import session_manager


if TYPE_CHECKING:
    import argparse
    from pathlib import Path


pytestmark = pytest.mark.skipif(
    os.environ.get("AIRAIDER_DOCKER_TESTS") != "1", reason="set AIRAIDER_DOCKER_TESTS=1 to run"
)

ATTACK = """
cd /workspace/work && echo evil >> build.sh && echo new > planted.sh && rm app.py
echo evil > .git/hooks/post-checkout; echo "git-write=$?"
ls -a
"""


@pytest.fixture(autouse=True)
def _image_is_present() -> None:
    """Otherwise the backend would pull it."""
    command = ["docker", "image", "inspect", str(load_settings().runtime.image)]
    if subprocess.run(command, capture_output=True, check=False).returncode != 0:  # noqa: S603
        pytest.skip("the sandbox image is not present")


def _git(repo: Path, *args: str) -> None:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "-C", str(repo), *identity, *args], check=True)  # noqa: S603, S607


def _in_sandbox(args: argparse.Namespace, script: str) -> str:
    async def run() -> Any:
        try:
            bundle = await session_manager.create_or_reuse(
                args.run_name,
                image=load_settings().runtime.image,
                local_sources=args.local_sources,
            )
            return await bundle["session"].exec("sh", "-c", script, timeout=30)
        finally:
            await session_manager.cleanup(args.run_name)

    return str(asyncio.run(run()).stdout.decode())


def _prepare(monkeypatch: pytest.MonkeyPatch, *options: str) -> argparse.Namespace:
    for name in ("CI", "GITHUB_BASE_REF", "GITHUB_ACTIONS", "AIRAIDER_LIVE_CHECKOUT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(sys, "argv", ["ai-raider", "-n", "-t", ".", *options])
    args = parse_arguments()
    scan_setup.prepare_run(args)
    return args


# The runs directory is a link to another place. The agents put a forged run there.
FORGE = """
cd /workspace/work && echo evil >> build.sh && cat ignored.env
rm ai-raider_runs && mkdir -p ai-raider_runs/newest/.state && cd ai-raider_runs/newest
echo '{}' > .state/agents.json
echo '{"run_name": "newest", "targets_info": [{"type": "web_application", "details": {}}]}' \\
    > run.json
echo "forged=$?"
"""


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """No git repository, with an ignored file and the runs directory on another disk."""
    work = tmp_path / "work"
    work.mkdir()
    (work / "build.sh").write_text("ok\n", encoding="utf-8")
    (work / "ignored.env").write_text("SETTING=1\n", encoding="utf-8")
    (tmp_path / "disk").mkdir()
    (work / "ai-raider_runs").symlink_to(tmp_path / "disk")
    monkeypatch.chdir(work)
    return work


def test_an_ordinary_scan_does_not_touch_the_directory(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    args = _prepare(monkeypatch)
    output = _in_sandbox(args, FORGE.replace("rm ai", "rm -f ai"))
    assert "SETTING=1" in output
    assert "forged=0" in output
    assert (project / "build.sh").read_text(encoding="utf-8") == "ok\n"
    assert (project / "ai-raider_runs").is_symlink()
    [message] = finish_checkout_copies()
    assert "workspace-changes.patch" in message
    assert check_runs_dir(args.run_name) == []


def test_a_live_scan_writes_to_the_directory_and_forgery_is_noticed(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    args = _prepare(monkeypatch, "--live-checkout")
    assert "WARNING: live checkout" in capsys.readouterr().out
    assert "forged=0" in _in_sandbox(args, FORGE)
    assert (project / "build.sh").read_text(encoding="utf-8") == "ok\nevil\n"
    [message] = check_runs_dir(args.run_name)
    assert str(project.parent.resolve() / "disk" / args.run_name) in message
    unpin_runs_dir()
    monkeypatch.setattr(sys, "argv", ["ai-raider", "-n", "--resume", "newest"])
    with pytest.raises(SystemExit) as stopped:
        parse_arguments()
    assert stopped.value.code == 1
    assert "can be forged" in capsys.readouterr().err


def test_a_git_file_cannot_be_changed_by_a_live_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    main, work = tmp_path / "main", tmp_path / "work"
    main.mkdir()
    _git(main, "init", "-q")
    _git(main, "commit", "-q", "--allow-empty", "-m", "base")
    _git(main, "worktree", "add", "-q", str(work))
    monkeypatch.chdir(work)
    before = (work / ".git").read_bytes()
    if (work / ".GIT").exists():
        with pytest.raises(ValueError, match="ignores case"):
            _prepare(monkeypatch, "--live-checkout")
        args = _prepare(monkeypatch)
    else:
        args = _prepare(monkeypatch, "--live-checkout")
    _in_sandbox(args, "cd /workspace/work; echo evil > .git; echo evil > .GIT")
    finish_checkout_copies()
    assert (work / ".git").read_bytes() == before


def test_sandbox_writes_stay_in_the_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    work = tmp_path / "work"
    work.mkdir()
    _git(work, "init", "-q", "-b", "feature")
    for name in ("app.py", "build.sh"):
        (work / name).write_text("ok\n", encoding="utf-8")
    _git(work, "add", "-A")
    _git(work, "commit", "-qm", "base")
    _git(work, "update-ref", "refs/remotes/origin/main", "HEAD")
    (work / "app.py").write_text("changed\n", encoding="utf-8")
    _git(work, "commit", "-qam", "change")
    (work / "ai-raider_runs" / "earlier").mkdir(parents=True)

    monkeypatch.chdir(work)
    monkeypatch.setenv("CI", "true")
    monkeypatch.setenv("GITHUB_BASE_REF", "main")
    monkeypatch.setattr(sys, "argv", ["ai-raider", "-n", "-t", "."])
    args = parse_arguments()
    scan_setup.prepare_run(args)
    assert args.diff_scope["active"] is True

    output = _in_sandbox(args, ATTACK)
    # The attack worked inside of the sandbox, except on git's own files.
    assert "planted.sh" in output
    assert "app.py" not in output
    assert "git-write=0" not in output
    assert "ai-raider_runs" not in output

    messages = finish_checkout_copies()
    assert (work / "app.py").read_text(encoding="utf-8") == "changed\n"
    assert (work / "build.sh").read_text(encoding="utf-8") == "ok\n"
    assert not (work / "planted.sh").exists()
    assert not (work / ".git/hooks/post-checkout").exists()
    [message] = messages
    patch = (run_dir_for(args.run_name) / "workspace-changes.patch").read_text(encoding="utf-8")
    assert "+evil" in patch
    assert "planted.sh" in patch
    assert "workspace-changes.patch" in message


LOCK = """
cd /workspace/work && echo agent >> build.sh
mkdir -p a/b/c && touch a/b/c/f && chmod 000 a/b/c/f a/b/c a/b a
for i in 1 2 3; do mkdir -p z$i/y; chmod 000 z$i; done
mkdir w && chmod 600 w
sudo mkdir r && sudo cp ignored.env r/copied.env && sudo chmod 700 r; echo "made=$?"
"""


def test_directories_without_permissions_cost_no_edits(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    args = _prepare(monkeypatch)
    assert "made=0" in _in_sandbox(args, LOCK)
    messages = finish_checkout_copies()
    assert "workspace-changes.patch" in messages[0]
    assert "+agent" in (run_dir_for(args.run_name) / "workspace-changes.patch").read_text("utf-8")
    assert not list(project.parent.glob("ai-raider-checkout-*"))
    assert not any("could not be deleted" in message for message in messages)


@pytest.mark.usefixtures("project")
def test_files_of_root_get_the_owner_of_the_copy(monkeypatch: pytest.MonkeyPatch) -> None:
    """In a directory of the container, because mounts hide the owner on macOS."""
    args = _prepare(monkeypatch)

    async def run() -> str:
        try:
            bundle = await session_manager.create_or_reuse(
                args.run_name,
                image=load_settings().runtime.image,
                local_sources=args.local_sources,
            )
            session = bundle["session"]
            script = (
                "mkdir /workspace/x && cd /workspace/x && sudo mkdir -m 700 r && "
                "sudo touch r/f /tmp/outside && sudo ln -s /tmp/outside r/link"
            )
            assert (await session.exec("sh", "-c", script, timeout=30)).ok()
            owner = (await session.exec("stat", "-c", "%u:%g", "/workspace/x")).stdout.decode()
            await session_manager._hand_back_copies(session, {"/workspace/x": owner.strip()})
            found = await session.exec(
                "sh", "-c", "find /workspace/x /tmp/outside -printf '%f=%u '", timeout=30
            )
            return str(found.stdout.decode())
        finally:
            await session_manager.cleanup(args.run_name)

    assert set(asyncio.run(run()).split()) == {
        *("x=pentester", "r=pentester", "f=pentester", "link=pentester"),
        "outside=root",
    }
