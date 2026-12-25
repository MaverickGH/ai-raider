"""Scanner commands that agents and readers copy must not phone home."""

from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_trufflehog_neither_updates_itself_nor_tests_the_secrets_it_finds() -> None:
    """By default it replaces its own binary and logs in to providers with found keys."""
    commands = [
        (str(path.relative_to(ROOT)), line.strip())
        for folder in ("airaider/skills", "airaider/agents/prompts", "docs", "skills")
        for path in sorted((ROOT / folder).rglob("*"))
        if path.suffix in {".md", ".mdx", ".jinja"}
        for line in path.read_text(encoding="utf-8").splitlines()
        if "trufflehog filesystem" in line or "trufflehog git" in line
    ]

    assert len(commands) >= 3
    assert [
        command
        for command in commands
        if "--no-update" not in command[1] or "--no-verification" not in command[1]
    ] == []
