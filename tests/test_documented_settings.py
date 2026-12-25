"""The documentation, the help text and NOTICE must describe what the code does."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

from airaider.interface.cli_args import parse_arguments


ROOT = Path(__file__).resolve().parents[1]


def test_every_documented_setting_is_read_by_something() -> None:
    documents = [*(ROOT / "docs").rglob("*.mdx"), *(ROOT / "skills").rglob("*.md")]
    documents += [ROOT / name for name in ("README.md", "SELF-HOST.md", "env.example", "AGENTS.md")]
    named = {
        name
        for path in documents
        for name in re.findall(r"\bAIRAIDER_[A-Z0-9_]*[A-Z0-9]\b", path.read_text("utf-8"))
    }
    assert len(named) > 30
    sources = [
        *(ROOT / "airaider").rglob("*.py"),
        *(path for path in (ROOT / "containers").rglob("*") if path.is_file()),
        *(ROOT / "scripts").glob("*"),
    ]
    code = "\n".join(p.read_text("utf-8", "replace") for p in sources if p.is_file())
    assert named - set(re.findall(r"\bAIRAIDER_[A-Z0-9_]*[A-Z0-9]\b", code)) == set()


def test_the_help_says_that_local_targets_are_copied(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["ai-raider", "--help"])
    monkeypatch.setenv("COLUMNS", "2000")
    with pytest.raises(SystemExit):
        parse_arguments()
    text = " ".join(capsys.readouterr().out.split())
    assert "mounted into the sandbox writable" not in text
    assert "disposable copy of a local directory, unless --live-checkout" in text


def test_the_notice_covers_the_data_of_others_that_asks_for_one() -> None:
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    files = [path.name for path in (ROOT / "airaider/report/standards").glob("*.json")]
    # The PCI DSS file has requirement numbers and titles in our own words, no licensed text.
    missing = [name for name in files if name not in notice]
    assert missing == ["pci_dss_4_0_1.json"]
    assert "The MITRE Corporation hereby grants you" in " ".join(notice.split())
