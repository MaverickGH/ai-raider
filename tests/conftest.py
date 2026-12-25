"""Shared test fixtures."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest

# First: it moves the home directory before the package computes paths in it.
from tests import isolated_home  # isort: split


from airaider.authn import manager
from airaider.config import loader
from airaider.core import paths, run_files
from airaider.core.run_files import unpin_runs_dir
from airaider.engagement import set_active_policy
from airaider.interface import checkout_copy, copy_place
from airaider.interface.copy_cleanup import delete_tree
from airaider.report.i18n import set_report_lang
from airaider.report.model_prices import run_prices
from airaider.report.state import set_global_report_state


if TYPE_CHECKING:
    from collections.abc import Iterator


@pytest.fixture(autouse=True)
def _fresh_home() -> Iterator[None]:
    """Start every test without saved settings, and without settings read by another one."""
    shutil.rmtree(isolated_home.HOME / ".ai-raider", ignore_errors=True)
    loader._cached = None
    loader._override = None
    yield
    loader._cached = None
    loader._override = None
    unpin_runs_dir()
    run_files._roots.clear()


@pytest.fixture(autouse=True)
def _no_copy_left(_fresh_home: None, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Delete the disposable copies of a test, which lie outside of its own directory.

    Without this they would stay: the record that tells the next scan about them is in the
    home directory of the test.
    """
    monkeypatch.setattr(checkout_copy, "_active", [])
    yield
    checkout_copy._discard_all()
    records = copy_place._records()
    left = [json.loads(path.read_text(encoding="utf-8"))["root"] for path in _json_in(records)]
    left = [root for root in left if Path(root).name.startswith(copy_place.PREFIX)]
    for root in left:
        delete_tree(Path(root))
    assert left == [], "the test left copies behind"


def _json_in(directory: Path) -> list[Path]:
    try:
        return [path for path in directory.glob("*.json") if path.stat().st_size]
    except OSError:
        return []


@pytest.fixture(autouse=True)
def _no_renewal_pause(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests of cookies that carry the time in seconds set the real pause again."""
    monkeypatch.setattr(manager, "_RENEWAL_PAUSE", 0.0)


@pytest.fixture(autouse=True)
def _isolate_mcp_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Keep the whole suite from reading the developer's real MCP config.

    ``run_airaider_scan`` connects the MCP servers listed in
    ``~/.ai-raider/mcp-servers.json`` and threads an inventory of them into the
    prompt context. Without isolation, any test that drives the runner on a
    machine that has a real config would do real network I/O and see MCP
    connections it never asked for. Point the loader at a path that does not
    exist so it resolves to "no connections", and clear the per-run selection
    env vars. Tests that exercise the loader itself set their own
    ``AIRAIDER_MCP_CONFIG`` after this runs and so override it.
    """
    missing = tmp_path_factory.mktemp("mcp-isolation") / "no-servers.json"
    monkeypatch.setenv("AIRAIDER_MCP_CONFIG", str(missing))
    monkeypatch.delenv("AIRAIDER_MCP_ONLY", raising=False)
    monkeypatch.delenv("AIRAIDER_MCP_EXCLUDE", raising=False)


@pytest.fixture(autouse=True)
def _isolate_model_prices(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Forget prices and reported costs an earlier test left in the process."""
    monkeypatch.delenv("AIRAIDER_MODEL_PRICES", raising=False)
    # Set first, so that an endpoint the code itself exports is removed after the test. With a
    # local one left behind, every later model would count as free.
    monkeypatch.setenv("OPENAI_BASE_URL", "")
    monkeypatch.delenv("OPENAI_BASE_URL")
    run_prices.clear()
    yield
    run_prices.clear()


@pytest.fixture(autouse=True)
def _plain_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make Rich output identical on every developer's machine.

    Many CLI tests force ``isatty()`` to ``True`` to exercise the human-readable
    code path and then assert on the plain text. Rich picks its color system
    from ``TERM``, ``COLORTERM``, and ``FORCE_COLOR``, so on a real terminal
    those assertions would meet ANSI escape codes instead of the words they
    look for. A dumb terminal renders the same text without any styling.
    """
    monkeypatch.setenv("TERM", "dumb")
    for name in ("COLORTERM", "FORCE_COLOR", "NO_COLOR", "TTY_COMPATIBLE"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _no_active_engagement() -> Iterator[None]:
    """Keep one test's engagement policy from restricting the next."""
    yield
    set_active_policy(None)


@pytest.fixture(autouse=True)
def _isolate_runs_dir(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[None]:
    """Keep the suite from writing run directories into the developer's checkout.

    Run directories resolve against the working directory, so any test that saves
    a ``ReportState`` without changing directory first used to leave a
    ``run-<id>`` folder in the repository's own ``ai-raider_runs/``. Such a folder
    looks like an unfinished scan and can be picked up as "the latest run".

    While the working directory is still the one pytest was started from, the path
    helpers see a temporary directory instead. A test that calls ``chdir`` gets
    the real behaviour in the directory it chose. Patching the helpers' own
    ``Path`` name covers every module that imported them, and leaves the process
    working directory alone for tests that read repository files.

    The global report state is reset as well: one left behind by an earlier test
    resolves its run directory lazily, inside whichever test touches it next. So
    is the report language, which otherwise makes results depend on test order.
    """
    start = Path.cwd()
    sandbox = tmp_path_factory.mktemp("runs-isolation")

    def _cwd() -> Path:
        current = Path.cwd()
        return sandbox if current == start else current

    monkeypatch.setattr(paths, "Path", SimpleNamespace(cwd=_cwd))
    set_global_report_state(None)
    set_report_lang(None)
    yield
    set_global_report_state(None)
