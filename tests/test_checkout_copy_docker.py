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
from airaider.interface import scan_setup
from airaider.interface.checkout_copy import finish_checkout_copies
from airaider.interface.cli_args import parse_arguments
from airaider.runtime import session_manager


if TYPE_CHECKING:
    from pathlib import Path


pytestmark = pytest.mark.skipif(
    os.environ.get("AIRAIDER_DOCKER_TESTS") != "1", reason="set AIRAIDER_DOCKER_TESTS=1 to run"
)

ATTACK = """
cd /workspace/work && echo evil >> build.sh && echo new > planted.sh && rm app.py
echo evil > .git/hooks/post-checkout; echo "git-write=$?"
ls -a
"""


def _git(repo: Path, *args: str) -> None:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "-C", str(repo), *identity, *args], check=True)  # noqa: S603, S607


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

    async def attack() -> Any:
        try:
            bundle = await session_manager.create_or_reuse(
                args.run_name,
                image=load_settings().runtime.image,
                local_sources=args.local_sources,
            )
            return await bundle["session"].exec("sh", "-c", ATTACK, timeout=30)
        finally:
            await session_manager.cleanup(args.run_name)

    result = asyncio.run(attack())
    output = result.stdout.decode()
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
