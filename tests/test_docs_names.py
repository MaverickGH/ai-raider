"""Paths and options named to the user must exist."""

from __future__ import annotations

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_docs_name_the_real_config_directory() -> None:
    pages = [*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md*"), *(ROOT / "skills").rglob("*.md")]
    assert pages
    wrong = [str(page) for page in pages if "~/.airaider" in page.read_text(encoding="utf-8")]
    assert wrong == []


def test_messages_name_only_options_that_exist() -> None:
    source = (ROOT / "airaider" / "interface" / "cli_args.py").read_text(encoding="utf-8")
    declared = set(re.findall(r"^\s+\"(--[a-z-]+)\",?$", source, re.MULTILINE))
    declared |= set(re.findall(r"add_argument\([^)]*?\"(--[a-z-]+)\"", source))
    assert "--resume" in declared
    assert set(re.findall(r"(?<![\w-])--[a-z][a-z-]+[a-z]", source)) - declared == set()
