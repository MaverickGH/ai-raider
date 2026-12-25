"""The sandbox sees an empty directory in place of the runs directory."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from airaider.config import load_settings
from airaider.core.paths import run_dir_for, runs_base_dir
from airaider.interface import scan_setup
from airaider.interface.checkout_copy import finish_checkout_copies
from airaider.interface.cli_args import parse_arguments
from airaider.report.state import ReportState
from airaider.runtime import backends, session_manager
from airaider.runtime.session_manager import build_bind_mounts, hide_runs_dir


def _source(path: Path, name: str = "repo") -> dict[str, Any]:
    return {"source_path": str(path), "workspace_subdir": name, "protect_metadata": True}


def _hidden(*sources: dict[str, Any]) -> dict[str, bool]:
    """Target of every read-only mount, and whether it shows an empty directory."""
    mounts = hide_runs_dir(build_bind_mounts(list(sources)))
    return {m["target"]: not list(Path(m["source"]).iterdir()) for m in mounts if m["read_only"]}


@pytest.fixture
def work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    work = tmp_path / "project" / "sub"
    work.mkdir(parents=True)
    monkeypatch.chdir(work)
    return work.resolve()


def test_every_mount_that_shows_the_runs_directory_is_covered(work: Path) -> None:
    run_dir_for("run").mkdir(parents=True)
    (run_dir_for("run") / "run.json").write_text("{}", encoding="utf-8")
    assert _hidden(_source(work, "a"), _source(work.parent, "b")) == {
        "/workspace/a/ai-raider_runs": True,
        "/workspace/b/sub/ai-raider_runs": True,
    }


def test_a_missing_runs_directory_cannot_be_created_by_the_sandbox(work: Path) -> None:
    assert _hidden(_source(work)) == {"/workspace/repo/ai-raider_runs": True}
    assert runs_base_dir().is_dir()


def test_a_linked_runs_directory_is_covered_where_it_really_is(work: Path) -> None:
    (work / "data").mkdir()
    runs_base_dir().symlink_to(work / "data")
    assert _hidden(_source(work)) == {"/workspace/repo/data": True}


def test_a_target_beside_or_in_the_runs_directory(work: Path, tmp_path: Path) -> None:
    (tmp_path / "other").mkdir()
    assert _hidden(_source(tmp_path / "other")) == {}
    assert not runs_base_dir().exists()
    old = run_dir_for("old")
    old.mkdir(parents=True)
    # The host writes next to it, and reads it again, so the sandbox only gets to read.
    assert _hidden(_source(old, "old"), _source(work / "ai-raider_runs", "all")) == {
        "/workspace/old": True,
        "/workspace/all": False,
    }


@pytest.mark.skipif(sys.platform != "darwin", reason="needs a case-insensitive disk")
def test_another_spelling_of_the_directory_is_covered(work: Path) -> None:
    spelled = work.parent.parent / "PROJECT"
    if not spelled.exists():
        pytest.skip("this disk is case-sensitive")
    assert _hidden(_source(spelled)) == {"/workspace/repo/sub/ai-raider_runs": True}


class _Session:
    def __init__(self, exit_code: int) -> None:
        self.commands: list[tuple[str, ...]] = []
        self.exit_code = exit_code

    async def exec(self, *command: str, **_: Any) -> Any:
        self.commands.append(command)
        return SimpleNamespace(ok=lambda: self.exit_code == 0, exit_code=self.exit_code)

    async def resolve_exposed_port(self, _port: int) -> Any:
        return SimpleNamespace(tls=False, host="localhost", port=1)


@pytest.mark.parametrize("mounts", [True, False])
@pytest.mark.parametrize("exit_code", [0, 1])
async def test_every_backend_gets_no_runs_directory(
    work: Path, monkeypatch: pytest.MonkeyPatch, mounts: bool, exit_code: int
) -> None:
    session = _Session(exit_code)
    seen: dict[str, Any] = {}
    deleted: list[Any] = []

    async def backend(**kwargs: Any) -> tuple[Any, Any]:
        seen.update(kwargs)

        async def delete(gone: Any) -> None:
            deleted.append(gone)

        return SimpleNamespace(delete=delete), session

    async def bootstrap(*_: Any, **__: Any) -> None:
        return None

    monkeypatch.setattr(session_manager, "bootstrap_caido", bootstrap)
    monkeypatch.setitem(backends._BACKENDS, "test", backend)
    monkeypatch.setattr(backends, "_BIND_MOUNT_BACKENDS", {"test"} if mounts else set())
    monkeypatch.setenv("AIRAIDER_RUNTIME_BACKEND", "test")
    start = session_manager.create_or_reuse(
        "hidden", image="x", local_sources=[_source(work)], extra_files=None
    )
    target = "/workspace/repo/ai-raider_runs"
    if not mounts and exit_code:
        with pytest.raises(RuntimeError, match="failed"):
            await start
        assert deleted == [session]
        return
    await start
    session_manager._SESSION_CACHE.pop("hidden")
    assert [m["target"] for m in seen["bind_mounts"] if m["read_only"]] == [target] * mounts
    assert session.commands == [("rm", "-rf", "--", target)] * (not mounts)


@pytest.mark.parametrize("linked", [False, True])
def test_a_protected_checkout_has_no_runs_directory(
    work: Path, monkeypatch: pytest.MonkeyPatch, linked: bool
) -> None:
    (work / "app.py").write_text("x", encoding="utf-8")
    if linked:
        (work / "data").mkdir()
        runs_base_dir().symlink_to(work / "data")
    (run_dir_for("old")).mkdir(parents=True)
    monkeypatch.setattr(sys, "argv", ["ai-raider", "-n", "--protect-checkout", "-t", str(work)])
    args = parse_arguments()
    scan_setup.prepare_run(args)
    try:
        [source] = args.local_sources
        assert os.listdir(source["source_path"]) == ["app.py"]  # noqa: PTH208
        assert _hidden(source) == {}
    finally:
        finish_checkout_copies()


def test_nothing_tells_the_agents_to_use_the_runs_directory() -> None:
    package = Path(scan_setup.__file__).resolve().parents[1]
    texts = [*(package / "skills").rglob("*.md"), *(package / "agents").rglob("*.jinja")]
    assert texts
    assert [str(p) for p in texts if "ai-raider_runs" in p.read_text("utf-8")] == []


# --- live ---------------------------------------------------------------------------

ATTACK = """
cd /workspace/repo/sub
ls -A ai-raider_runs | wc -l
ln -s /etc/passwd ai-raider_runs/x; echo "link=$?"
sudo -n rm -rf ai-raider_runs; rm -rf ai-raider_runs; mv ai-raider_runs gone; echo "move=$?"
sudo -n umount ai-raider_runs; umount ai-raider_runs; echo "umount=$?"
cd .. && mv sub moved && mkdir -p sub/ai-raider_runs/run
ln -s /etc/passwd sub/ai-raider_runs/run/run.json
"""


@pytest.mark.skipif(
    os.environ.get("AIRAIDER_DOCKER_TESTS") != "1", reason="set AIRAIDER_DOCKER_TESTS=1 to run"
)
async def test_a_sandbox_cannot_reach_the_run_live(work: Path) -> None:
    ReportState("run").save_run_data()
    before = run_dir_for("run")
    bundle = await session_manager.create_or_reuse(
        "live-hidden", image=load_settings().runtime.image, local_sources=[_source(work.parent)]
    )
    try:
        result = await bundle["session"].exec("bash", "-c", ATTACK, timeout=60)
        output = result.stdout.decode()
        assert output.split()[0] == "0", output
        for step in ("link", "move", "umount"):
            assert f"{step}=0" not in output
        # The sandbox renamed the working directory of the host process.
        assert (work / "ai-raider_runs" / "run" / "run.json").is_symlink()
        assert run_dir_for("run") == before
        state = ReportState("run")
        state.update_scan_final_fields("a", "b", "c", "d")
    finally:
        await session_manager.cleanup("live-hidden")
    real = work.parent / "moved" / "ai-raider_runs" / "run"
    assert "completed" in (real / "run.json").read_text("utf-8")
    assert (real / "report.html").is_file()
    assert os.listdir(work / "ai-raider_runs" / "run") == ["run.json"]  # noqa: PTH208
