from __future__ import annotations

from typing import TYPE_CHECKING, Any

from airaider.interface.completions import completion_candidates, run_completions
from tests.lifecycle_helpers import make_run


if TYPE_CHECKING:
    from pathlib import Path

    import pytest


def test_root_completion_candidates() -> None:
    assert completion_candidates(["au"]) == ["audit", "auth", "auth-check"]
    assert "completions" in completion_candidates([""])
    assert "view" in completion_candidates([""])
    # The managed-cloud subcommand was removed; it must not be offered.
    assert "cloud" not in completion_candidates([""])


def test_auth_subcommand_candidates() -> None:
    candidates = completion_candidates(["auth", ""])
    assert {"login", "status", "logout"} <= set(candidates)


def test_lifecycle_candidates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert {"findings", "compare", "retest"} <= set(completion_candidates([""]))
    assert completion_candidates(["findings", ""]) == ["list", "triage"]
    assert completion_candidates(["retest", ""]) == []
    make_run(tmp_path, "app_1a2b", [])
    assert completion_candidates(["retest", "app"]) == ["app_1a2b"]
    assert completion_candidates(["compare", "app_1a2b", ""]) == ["app_1a2b"]


def test_unknown_group_has_no_candidates() -> None:
    assert completion_candidates(["view", ""]) == []


def test_completion_scripts_cover_supported_shells(capsys: Any) -> None:
    for shell in ("zsh", "bash", "fish"):
        assert run_completions([shell]) == 0
        output = capsys.readouterr().out
        assert "completions --candidates" in output


def test_completion_scripts_register_the_installed_command(capsys: Any) -> None:
    registrations = {
        "zsh": "compdef _airaider ai-raider\n",
        "bash": "complete -F _airaider_completion ai-raider\n",
        "fish": "complete -c ai-raider ",
    }
    for shell, registration in registrations.items():
        assert run_completions([shell]) == 0
        assert registration in capsys.readouterr().out


def test_bash_completion_preserves_candidates_with_spaces(capsys: Any) -> None:
    assert run_completions(["bash"]) == 0
    output = capsys.readouterr().out
    assert 'COMPREPLY=("${candidates[@]}")' in output
    assert "while IFS= read -r candidate" in output
    assert "mapfile" not in output


def test_completion_rejects_unknown_shell(capsys: Any) -> None:
    assert run_completions(["powershell\x1b]52;c;payload\x07"]) == 2
    error = capsys.readouterr().err
    assert "Choose zsh, bash, or fish" in error
    assert "\x1b" not in error
    assert "\\x1b" in error
