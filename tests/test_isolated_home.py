"""The suite cannot reach the developer's real settings."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from airaider.config import codex, loader, persist_current
from airaider.interface import platform_identity, update_check
from airaider.interface.viewer import auth
from airaider.tools.mcp import loader as mcp_loader
from tests.isolated_home import HOME, REAL_CONFIG, RealConfigTouchedError


def test_every_user_file_lies_in_the_test_home() -> None:
    for path in (
        loader._DEFAULT_PATH,
        mcp_loader._DEFAULT_PATH,
        codex.AUTH_PATH,
        auth.AUTH_PATH,
        update_check._CACHE_PATH,
        platform_identity.IDENTITY_PATH,
    ):
        assert path.is_relative_to(HOME)


def test_saving_settings_stays_in_the_test_home(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIRAIDER_LLM", "openai/gpt-5")
    persist_current()
    assert (HOME / ".ai-raider" / "cli-config.json").is_file()


@pytest.mark.parametrize("action", [Path.read_text, Path.unlink, Path.mkdir, os.listdir])
def test_touching_the_real_directory_fails(action: object) -> None:
    with pytest.raises(RealConfigTouchedError):
        action(Path(REAL_CONFIG) / "no-such-file")  # type: ignore[operator]


def test_child_processes_inherit_the_test_home() -> None:
    code = "from pathlib import Path; print(Path.home())"
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    assert result.stdout.strip() == str(HOME)
