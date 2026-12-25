"""Files that agents can write in a live checkout, and that the host acts on."""

from __future__ import annotations

import argparse
import json
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

from airaider.interface import scan_setup, utils
from airaider.interface.live_checkout import find_new_metadata, guard_live_checkout
from airaider.runtime.session_manager import build_bind_mounts
from airaider.skills import SKILLS_DIR_ENV, load_skills
from airaider.tools.mcp import launch
from airaider.tools.mcp.client import _build_server
from airaider.tools.mcp.config import McpConnectionConfig


@pytest.fixture
def work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "work"
    directory.mkdir()
    monkeypatch.chdir(directory)
    monkeypatch.setattr(launch, "_isolation", None)
    return directory


def _args(work: Path, **extra: Any) -> argparse.Namespace:
    source = {"source_path": str(work), "workspace_subdir": "work", "protect_metadata": True}
    return argparse.Namespace(local_sources=[source], **extra)


def _servers(path: Path, monkeypatch: pytest.MonkeyPatch, **servers: dict[str, Any]) -> None:
    entries = [{"name": name, "transport": "stdio", **server} for name, server in servers.items()]
    path.write_text(json.dumps(entries), encoding="utf-8")
    monkeypatch.setenv("AIRAIDER_MCP_CONFIG", str(path))


def _started(command: str, *args: str) -> Any:
    config = McpConnectionConfig(name="x", transport="stdio", command=command, args=list(args))
    return _build_server(config).server.params  # type: ignore[attr-defined]


@pytest.mark.parametrize("command", ["npx", "uvx", "/usr/local/bin/npx", "C:\\node\\npx.cmd"])
def test_launchers_do_not_read_settings_the_agents_wrote(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    _servers(tmp_path / "mcp.json", monkeypatch, files={"command": command, "args": ["pkg"]})
    [message] = guard_live_checkout(_args(work))
    assert "files start in an empty directory" in message
    started = _started(command, "pkg", "./data")
    assert started.cwd is not None
    assert not Path(started.cwd).is_relative_to(work)
    assert list(Path(started.cwd).iterdir()) == []
    # Relative paths keep their meaning.
    assert started.args == ["pkg", str((work / "data").resolve())]


def test_other_servers_and_places_start_as_before(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _servers(tmp_path / "mcp.json", monkeypatch, a={"command": "npx"}, b={"command": "./server"})
    assert guard_live_checkout(_args(work))
    assert _started("./server", "./data").command == "./server"
    assert _started("./server").cwd is None
    monkeypatch.setattr(launch, "_isolation", None)
    monkeypatch.chdir(tmp_path)
    assert guard_live_checkout(_args(work)) == []
    assert _started("npx").cwd is None


def test_skills_are_read_before_the_agents_can_change_them(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = tmp_path / "secret.md"
    secret.write_text("private key", encoding="utf-8")
    skills = work / "skills"
    (skills / "team").mkdir(parents=True)
    (skills / "team" / "method.md").write_text("reviewed", encoding="utf-8")
    (skills / "alias.md").symlink_to("team/method.md")
    (skills / "leak.md").symlink_to(secret)
    monkeypatch.setenv(SKILLS_DIR_ENV, str(skills))

    messages = guard_live_checkout(_args(work))
    assert "the agents can edit the skills directory" in messages[0]
    assert "leak.md is not loaded" in messages[1]
    (skills / "team" / "method.md").write_text("planted", encoding="utf-8")
    loaded = load_skills(["method", "alias", "leak"])
    assert "reviewed" in loaded["method"]
    assert "reviewed" in loaded["alias"]
    assert "private key" not in str(loaded)


def test_files_the_next_scan_would_trust_are_named(work: Path, tmp_path: Path) -> None:
    inside, outside = work / "task.md", tmp_path / "config.json"
    inside.write_text("x", encoding="utf-8")
    outside.write_text("{}", encoding="utf-8")
    [message] = guard_live_checkout(_args(work, instruction_file=str(inside), config=str(outside)))
    assert "instruction file" in message
    assert str(outside) not in message
    assert "--protect-checkout" in message


def test_a_copy_needs_none_of_this(work: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _servers(work / "mcp.json", monkeypatch, files={"command": "npx"})
    args = _args(work)
    args.local_sources[0]["original_path"] = str(work)
    assert guard_live_checkout(args) == []


def test_triage_decisions_are_read_only_in_the_sandbox(work: Path) -> None:
    (work / ".ai-raider").mkdir()
    mounts = build_bind_mounts(_args(work).local_sources)
    assert {
        "source": str(work.resolve() / ".ai-raider"),
        "target": "/workspace/work/.ai-raider",
        "read_only": True,
    } in mounts


@pytest.mark.parametrize("name", [".git", ".ai-raider", ".codex"])
def test_metadata_that_appears_during_the_scan_is_reported(work: Path, name: str) -> None:
    guard_live_checkout(_args(work))
    assert find_new_metadata() == []
    guard_live_checkout(_args(work))
    (work / name).mkdir()
    [message] = find_new_metadata()
    assert str(work / name) in message
    assert find_new_metadata() == []
    # It exists now, so the next scan mounts it read-only.
    guard_live_checkout(_args(work))
    assert find_new_metadata() == []


def test_a_replaced_git_link_is_reported(work: Path, tmp_path: Path) -> None:
    (tmp_path / "real").mkdir()
    (work / ".git").symlink_to(tmp_path / "real")
    guard_live_checkout(_args(work))
    (work / ".git").unlink()
    (work / ".git").mkdir()
    assert len(find_new_metadata()) == 1


@pytest.mark.parametrize("resume", [None, "earlier"])
def test_every_scan_is_guarded(
    work: Path, monkeypatch: pytest.MonkeyPatch, resume: str | None
) -> None:
    seen: list[str] = []
    monkeypatch.setattr(scan_setup, "_guard_live_checkout", lambda _args: seen.append("guarded"))
    monkeypatch.setattr(scan_setup, "_pin_triage", lambda _args: None)
    args = _args(
        work,
        resume=resume,
        targets_info=[],
        scope_mode="full",
        diff_base=None,
        non_interactive=True,
        instruction=None,
    )
    monkeypatch.setattr(scan_setup, "attach_workspace_mount", lambda _args: None)
    monkeypatch.setattr(scan_setup, "_persist_run_record", lambda _args: None)
    scan_setup.prepare_run(args)
    assert seen == ["guarded"]


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.mark.skipif(sys.platform == "win32", reason="file modes")
def test_fetched_collections_are_private(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    # As an earlier version left it.
    (tmp_path / "airaider_api_specs" / "fetched").mkdir(parents=True)
    fetched = Path(utils.write_fetched_collection({"token": "x"}, "abc"))
    assert _mode(fetched) == 0o600
    assert _mode(tmp_path / "airaider_api_specs") == 0o700

    details = {"target_spec": str(fetched)}
    [source] = utils.stage_api_specs([{"type": "api_spec", "details": details}], "run")
    staged = Path(source["source_path"])
    # The user in the sandbox reads this directory through its mount.
    assert _mode(staged) == 0o755
    assert _mode(staged / fetched.name) == 0o644


@pytest.mark.skipif(sys.platform == "win32", reason="file modes")
def test_a_planted_staging_directory_is_not_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / "airaider_api_specs").symlink_to(elsewhere)
    fetched = Path(utils.write_fetched_collection({"token": "x"}, "abc"))
    assert not fetched.resolve().is_relative_to(elsewhere)
    assert list(elsewhere.iterdir()) == []
    assert _mode(fetched.parent.parent) == 0o700


def test_an_auth_profile_the_agents_can_edit_is_named(work: Path, tmp_path: Path) -> None:
    text = """
version: 1
origin: https://a.test
check: {url: /me, status: 200}
identities:
  user_a:
    role: customer
    auth:
      method: form
      login_url: /login
      username: a
      password: "file:pw"
      otp_command: {command: [./code.sh]}
"""
    for directory in (work, tmp_path):
        (directory / "auth.yaml").write_text(text, encoding="utf-8")
        (directory / "pw").write_text("password-1", encoding="utf-8")
    command, files = guard_live_checkout(_args(work, auth_profile=str(work / "auth.yaml")))
    assert "commands of user_a" in command
    assert "--protect-checkout" in command
    assert "the auth profile" in files
    assert "the secret file of identity user_a" in files
    assert guard_live_checkout(_args(work, auth_profile=str(tmp_path / "auth.yaml"))) == []
