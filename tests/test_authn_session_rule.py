"""However a session is replaced, results from a time without one do not count as clean."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from airaider.authn import manager as manager_module
from airaider.authn import sandbox as sandbox_module
from airaider.authn import set_active_auth, set_sandbox_auth
from airaider.authn.manager import AuthManager, IdentityUnavailableError
from airaider.authn.profile import load_profile
from airaider.authn.redaction import clear_secrets
from airaider.authn.run import detach_sandbox
from airaider.authn.sandbox import SandboxAuth
from airaider.core.agents import AgentCoordinator
from airaider.report.audit import AuditContext, authentication_blocks
from airaider.report.authentication import authentication_notice, in_gap
from airaider.report.coverage import _completeness
from airaider.tools.agents_graph.tools import agent_finish
from airaider.tools.coverage import tools as coverage
from tests.auth_app import PASSWORDS, AuthApp
from tests.test_authn_browser import SELECTORS, BrowserSandbox


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


PROFILE = """
version: 1
origin: {url}
check: {{url: /me, text: Signed in}}
max_login_attempts: {limit}
identities:
  user_a:
    role: customer
    auth: {{method: {method}, login_url: /login, username: alice, password: "env:PW_ALICE"}}
  user_b:
    role: customer
    auth: {{method: form, login_url: /login, username: {second}, password: "env:PW_B"}}
"""


class Sandbox(BrowserSandbox):
    """Session files can fail to arrive."""

    broken = False
    writes = 0

    async def write(self, path: Path, data: Any) -> None:
        if self.broken:
            raise RuntimeError("the container did not answer")
        self.writes += 1
        await super().write(path, data)


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    clear_secrets()
    monkeypatch.setenv("PW_ALICE", PASSWORDS["alice"])
    monkeypatch.setenv("PW_B", PASSWORDS["bob"])
    coverage.hydrate_coverage_from_disk(tmp_path / "nothing")
    yield
    clear_secrets()
    set_active_auth(None)
    set_sandbox_auth(None)
    coverage.hydrate_coverage_from_disk(tmp_path / "nothing")


@pytest.fixture
def app() -> Iterator[AuthApp]:
    with AuthApp() as application:
        yield application


def _manager(app: AuthApp, tmp_path: Path, method: str = "form", **extra: Any) -> AuthManager:
    file = tmp_path / "auth.yaml"
    values = {"url": app.url, "method": method, "limit": 2, "second": "bob", **extra}
    file.write_text(PROFILE.format(**values), encoding="utf-8")
    manager = AuthManager(load_profile(file))
    set_active_auth(manager)
    return manager


def _sandbox(manager: AuthManager, app: AuthApp, root: Path) -> tuple[SandboxAuth, Sandbox]:
    box = Sandbox(root, app.url)
    sandbox = SandboxAuth(manager, box)  # type: ignore[arg-type]
    set_sandbox_auth(sandbox)
    return sandbox, box


def _gaps(manager: AuthManager) -> list[tuple[str, str, bool]]:
    return [(g["identity"], g["kind"], g["to"] is None) for g in manager.record()["gaps"]]


def _now(manager: AuthManager) -> float:
    """The time for a result; it can be ahead of the system clock after other tests."""
    recorded = manager.record().get("recorded_at")
    return datetime.fromisoformat(recorded).timestamp() if recorded else time.time()


def _counts(manager: AuthManager, at: float) -> bool:
    entry = {"identities": ["user_a"], "at": at}
    return in_gap(entry, manager.record()["gaps"]) is None


async def test_browser_login_does_not_hide_the_end_of_the_session_before_it(
    app: AuthApp, tmp_path: Path
) -> None:
    manager = _manager(app, tmp_path, "browser")
    sandbox, _ = _sandbox(manager, app, tmp_path / "box")
    await sandbox.browser_login("user_a", SELECTORS)
    assert await sandbox.confirm_before_recording("root", ["user_a"]) == ""
    app.expire_sessions()
    tested_at = _now(manager)
    # The agent sees a logout and logs in again, without asking for the session first.
    await sandbox.browser_login("user_a", SELECTORS)
    assert _gaps(manager) == [("user_a", "expired", False)]
    assert not _counts(manager, tested_at)
    assert "Repeat everything" in await sandbox.confirm_before_recording("root", ["user_a"])
    assert await sandbox.confirm_before_recording("root", ["user_a"]) == ""


async def test_session_that_dies_during_a_browser_login_is_noticed(
    app: AuthApp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manager = _manager(app, tmp_path, "browser")
    sandbox, _ = _sandbox(manager, app, tmp_path / "box")
    await sandbox.browser_login("user_a", SELECTORS)
    page = sandbox._log_in_through_page

    async def slow(*args: Any) -> None:
        app.expire_sessions()
        await page(*args)

    monkeypatch.setattr(sandbox, "_log_in_through_page", slow)
    await sandbox.browser_login("user_a", SELECTORS)
    assert len(_gaps(manager)) == 1


async def test_gap_lasts_until_the_new_session_is_in_the_sandbox(
    app: AuthApp, tmp_path: Path
) -> None:
    manager = _manager(app, tmp_path)
    sandbox, box = _sandbox(manager, app, tmp_path / "box")
    await sandbox.deliver("user_a")
    await sandbox.deliver("user_b")
    app.expire_sessions()
    box.broken = True
    assert "user_a" in await sandbox.confirm_before_recording("root", ["user_a"])
    # The next login worked, but the agents still have the dead session.
    tested_at = _now(manager)
    assert not _counts(manager, tested_at)
    box.broken, before = False, box.writes
    assert "user_a" in await sandbox.confirm_before_recording("root", ["user_a"])
    assert box.writes > before
    assert not _counts(manager, tested_at)
    assert _counts(manager, _now(manager))
    assert _owner(app, tmp_path, "user_a") == "alice"


async def test_planned_renewal_that_does_not_arrive_is_a_gap(app: AuthApp, tmp_path: Path) -> None:
    manager = _manager(app, tmp_path)
    sandbox, box = _sandbox(manager, app, tmp_path / "box")
    await sandbox.deliver("user_a")
    state = manager.state("user_a")
    assert state.session is not None
    [old] = app.sessions
    state.session.expires_at = time.time() + 10
    state.verified_at -= 31
    box.broken = True
    await sandbox.check_health()  # the old session still works at this moment
    box.broken = False
    del app.sessions[old]
    tested_at = _now(manager)
    assert "user_a" in await sandbox.confirm_before_recording("root", ["user_a"])
    assert not _counts(manager, tested_at)


def _owner(app: AuthApp, tmp_path: Path, name: str) -> str | None:
    text = (tmp_path / "box" / ".ai-raider-auth" / f"{name}.headers").read_text(encoding="utf-8")
    return app.sessions.get(text.partition("sid=")[2].split(";")[0].strip())


async def test_failed_delivery_does_not_skip_the_other_identities(
    app: AuthApp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manager = _manager(app, tmp_path)
    sandbox, _ = _sandbox(manager, app, tmp_path / "box")
    await sandbox.deliver("user_a")
    await sandbox.deliver("user_b")
    app.expire_sessions()
    deliver = sandbox.deliver

    async def one_fails(name: str) -> dict[str, Any]:
        if name == "user_a":
            raise RuntimeError("the container did not answer")
        return await deliver(name)

    monkeypatch.setattr(sandbox, "deliver", one_fails)
    await sandbox.confirm_before_recording("root", [])
    assert _owner(app, tmp_path, "user_a") is None
    assert _owner(app, tmp_path, "user_b") == "bob"


async def test_silent_login_during_the_check_is_a_gap(app: AuthApp, tmp_path: Path) -> None:
    app.remember = True
    manager = _manager(app, tmp_path)
    sandbox, _ = _sandbox(manager, app, tmp_path / "box")
    await sandbox.deliver("user_a")
    assert await sandbox.confirm_before_recording("root", ["user_a"]) == ""
    app.expire_sessions()
    assert "user_a" in await sandbox.confirm_before_recording("root", ["user_a"])
    assert app.logins() == 1  # the page logged in again, not the program
    assert _gaps(manager) == [("user_a", "unverified", False)]
    assert _owner(app, tmp_path, "user_a") == "alice"


async def test_site_that_rotates_its_cookie_has_no_gaps_but_a_remark(
    app: AuthApp, tmp_path: Path
) -> None:
    app.rotate = True
    manager = _manager(app, tmp_path)
    manager.check_all()
    sandbox, _ = _sandbox(manager, app, tmp_path / "box")
    await sandbox.deliver("user_a")
    version = manager.state("user_a").version
    for _ in range(3):
        assert await sandbox.confirm_before_recording("root", ["user_a"]) == ""
    assert manager.state("user_a").version > version
    record = manager.record()
    assert (record["gaps"], record["complete"]) == ([], True)
    run = {"status": "completed", "authentication": record}
    assert "changes the session cookie of" in authentication_notice(run) + str(
        _completeness(run, [], None)["caveats"]
    )
    blocks = authentication_blocks(AuditContext(run, []))
    assert any("silent new login" in block.text for block in blocks)
    # Known without the check in a resumed run as well.
    again = _manager(app, tmp_path)
    again.restore(record)
    assert again.record()["identities"][0]["rotates_session_cookie"] is True


async def test_resume_after_a_kill_starts_a_gap_at_the_last_good_check(
    app: AuthApp, tmp_path: Path
) -> None:
    manager = _manager(app, tmp_path)
    manager.check_all()
    sandbox, _ = _sandbox(manager, app, tmp_path / "box")
    await sandbox.deliver("user_a")
    record = json.loads(json.dumps(manager.record()))
    app.expire_sessions()
    tested_at = _now(manager)  # and then the process is killed

    resumed = _manager(app, tmp_path)
    resumed.restore(record)
    resumed.check_all()
    sandbox, _ = _sandbox(resumed, app, tmp_path / "box2")
    assert "user_a" in await sandbox.confirm_before_recording("root", ["user_a"])
    assert _gaps(resumed) == [("user_a", "unverified", False)]
    assert not _counts(resumed, tested_at)


async def test_resume_after_a_clean_end_has_no_gap(app: AuthApp, tmp_path: Path) -> None:
    manager = _manager(app, tmp_path)
    sandbox, _ = _sandbox(manager, app, tmp_path / "box")
    await sandbox.deliver("user_a")
    await detach_sandbox(sandbox, final_check=True)
    resumed = _manager(app, tmp_path)
    resumed.restore(json.loads(json.dumps(manager.record())))
    resumed.check_all()
    assert _gaps(resumed) == []


async def test_update_is_checked_for_the_identities_already_named(
    app: AuthApp, tmp_path: Path
) -> None:
    manager = _manager(app, tmp_path)
    sandbox, _ = _sandbox(manager, app, tmp_path / "box")
    await sandbox.deliver("user_a")
    entry: dict[str, Any] = {
        "surface": "/orders", "risk_area": "IDOR", "outcome": "no_issue_found",
        "evidence": "refused", "agent_id": "a", "agent_name": "a",
    }  # fmt: skip
    app.expire_sessions()
    entry_id = coverage._record_impl(**entry, identities=["user_a"])["entry_id"]

    async def update(*names: str) -> dict[str, Any]:
        raw = json.dumps(
            {
                "entry_id": entry_id, "outcome": "no_issue_found", "evidence": "as visitor",
                "identities": names,
            }
        )  # fmt: skip
        context = ToolContext(
            context={"agent_id": "b"}, tool_name="x", tool_call_id="1", tool_arguments=raw
        )
        answer = json.loads(str(await coverage.update_coverage.on_invoke_tool(context, raw)))
        assert isinstance(answer, dict)
        return answer

    # The first answer tells about the gap. After that, the agent still cannot move the part
    # of user_a out of it with a test that it made as a visitor.
    for _ in range(2):
        answer = await update("anonymous")
        assert answer["success"] is False
        assert "user_a" in answer["error"]
    assert (await update("anonymous", "user_a"))["success"] is True


async def test_agent_that_records_the_work_of_another_is_told(app: AuthApp, tmp_path: Path) -> None:
    manager = _manager(app, tmp_path)
    sandbox, _ = _sandbox(manager, app, tmp_path / "box")
    await sandbox.deliver("user_a")
    app.expire_sessions()
    await sandbox.check_health()
    await sandbox.deliver("user_a")
    note_use = getattr(manager, "note_use", None)  # what get_session did before the fix
    if note_use is not None:
        note_use("parent", "user_a")
    assert "user_a" in await sandbox.confirm_before_recording("parent", ["user_a"])
    assert await sandbox.confirm_before_recording("parent", ["user_a"]) == ""


async def test_browser_login_cannot_exceed_a_shared_limit(
    app: AuthApp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PW_ALICE", "wrong-password")
    monkeypatch.setenv("PW_B", "wrong-password")
    manager = _manager(app, tmp_path, "browser", limit=1, second="alice")
    sandbox, _ = _sandbox(manager, app, tmp_path / "box")
    check_page = sandbox._require_login_page

    async def other_login_first(name: str) -> None:
        await check_page(name)
        await asyncio.to_thread(manager.refresh, "user_b")

    monkeypatch.setattr(sandbox, "_require_login_page", other_login_first)
    with pytest.raises(IdentityUnavailableError, match="no login attempt is left"):
        await sandbox.browser_login("user_a", SELECTORS)
    assert app.failures["alice"] == 1
    assert manager.state("user_a").failed_attempts == 1


async def test_clock_that_is_set_back_does_not_hide_a_gap(
    app: AuthApp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manager = _manager(app, tmp_path)
    sandbox, _ = _sandbox(manager, app, tmp_path / "box")
    await sandbox.deliver("user_a")
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() - 3600)
    app.expire_sessions()
    entry = coverage._record_impl(
        surface="/orders", risk_area="IDOR", outcome="no_issue_found", evidence="refused",
        agent_id="a", agent_name="a", identities=["user_a"],
    )  # fmt: skip
    assert entry["success"] is True
    assert "user_a" in await sandbox.confirm_before_recording("root", ["user_a"])
    [gap] = manager.record()["gaps"]
    assert datetime.fromisoformat(gap["from"]) < datetime.fromisoformat(gap["to"])
    [row] = coverage.get_coverage_entries()
    assert in_gap(row, [gap]) is gap


async def test_old_session_is_checked_again_after_the_clock_was_set_back(
    app: AuthApp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manager = _manager(app, tmp_path)
    sandbox, _ = _sandbox(manager, app, tmp_path / "box")
    await sandbox.deliver("user_a")
    app.expire_sessions()
    real, slept = time.monotonic, 60
    now = time.time()
    monkeypatch.setattr(time, "monotonic", lambda: real() + slept)
    monkeypatch.setattr(time, "time", lambda: now - 3600)
    await sandbox.deliver("user_a")
    assert _owner(app, tmp_path, "user_a") == "alice"


def test_resumed_run_goes_on_from_the_last_time_of_the_earlier_part(
    app: AuthApp, tmp_path: Path
) -> None:
    manager = _manager(app, tmp_path)
    ahead = _now(manager) + 50
    manager.restore({"recorded_at": datetime.fromtimestamp(ahead, UTC).isoformat()})
    assert datetime.fromisoformat(manager.record()["recorded_at"]).timestamp() >= ahead - 0.001


@pytest.mark.parametrize("step", ['"click"', "batch --json", " close"])
async def test_second_cancel_does_not_leave_the_browser_open(
    app: AuthApp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, step: str
) -> None:
    manager = _manager(app, tmp_path, "browser")
    sandbox, box = _sandbox(manager, app, tmp_path / "box")
    run, reached = box.exec, asyncio.Event()

    async def slow(*command: str, timeout: float | None = None) -> Any:
        if step in command[0] and not reached.is_set():
            reached.set()
            await asyncio.sleep(0.3 if step == " close" else 30)
        await asyncio.sleep(0.03)
        return await run(*command, timeout=timeout)

    monkeypatch.setattr(sandbox_module, "_CLEANUP_TIMEOUT", 1.0)
    monkeypatch.setattr(box, "exec", slow)
    task = asyncio.create_task(sandbox.browser_login("user_a", SELECTORS))
    await asyncio.wait_for(reached.wait(), 20)
    task.cancel()
    await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert box.pages == {}
    folder = tmp_path / "box" / ".ai-raider-auth"
    assert not [file.name for file in folder.glob("*") if file.suffix == ".fill"]
    assert not sandbox._browser_lock.locked()


async def test_child_is_told_before_it_reports_to_its_parent(app: AuthApp, tmp_path: Path) -> None:
    """The parent may know about the gap already, and would take the result as it is."""
    manager = _manager(app, tmp_path)
    sandbox, _ = _sandbox(manager, app, tmp_path / "box")
    await sandbox.deliver("user_a")
    app.expire_sessions()
    assert await sandbox.confirm_before_recording("root", []) != ""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    raw = json.dumps({"result_summary": "no IDOR"})
    context = ToolContext(
        context={"agent_id": "child", "parent_id": "root", "coordinator": coordinator},
        tool_name="x", tool_call_id="1", tool_arguments=raw,
    )  # fmt: skip
    first = json.loads(str(await agent_finish.on_invoke_tool(context, raw)))
    assert first["success"] is False
    assert "Not finished" in first["error"]
    assert "Not finished" not in str(await agent_finish.on_invoke_tool(context, raw))


class StampedApp(AuthApp):
    """Like a permanent session of Flask: every answer renews the cookie, which contains the
    time in whole seconds. The old value goes on working."""

    def _new_session(self, user: str) -> str:
        sid = f"{user[::-1]}.{int(time.time()):x}.signature"
        self.sessions[sid] = user
        return sid


@pytest.fixture
def stamped(monkeypatch: pytest.MonkeyPatch) -> Iterator[StampedApp]:
    monkeypatch.setattr(manager_module, "_RENEWAL_PAUSE", 1.1, raising=False)
    with StampedApp() as application:
        # The checks of one login fall into the same second.
        time.sleep(1 - time.time() % 1)
        yield application


async def test_cookie_with_a_time_in_seconds_is_recognised_at_the_login(
    stamped: StampedApp, tmp_path: Path
) -> None:
    stamped.rotate = True
    manager = _manager(stamped, tmp_path)
    manager.check_all()
    sandbox, _ = _sandbox(manager, stamped, tmp_path / "box")
    await sandbox.deliver("user_a")
    for _ in range(3):
        await asyncio.sleep(1.05)
        assert await sandbox.confirm_before_recording("root", ["user_a"]) == ""
    assert (_gaps(manager), manager.state("user_a").rotates) == ([], True)


async def test_renewal_that_starts_later_is_learned_after_one_gap(
    stamped: StampedApp, tmp_path: Path
) -> None:
    manager = _manager(stamped, tmp_path)
    manager.check_all()
    sandbox, _ = _sandbox(manager, stamped, tmp_path / "box")
    await sandbox.deliver("user_a")
    stamped.rotate = True
    await asyncio.sleep(1.05)
    # It may have been a new login, so this one counts.
    assert "Repeat everything" in await sandbox.confirm_before_recording("root", ["user_a"])
    for _ in range(3):
        await asyncio.sleep(1.05)
        assert await sandbox.confirm_before_recording("root", ["user_a"]) == ""
    assert _gaps(manager) == [("user_a", "unverified", False)]


async def test_every_real_replacement_of_the_session_stays_a_gap(
    stamped: StampedApp, tmp_path: Path
) -> None:
    stamped.remember = True
    manager = _manager(stamped, tmp_path)
    manager.check_all()
    sandbox, _ = _sandbox(manager, stamped, tmp_path / "box")
    await sandbox.deliver("user_a")
    for number in (1, 2):
        await asyncio.sleep(1.05)
        stamped.expire_sessions()
        assert "user_a" in await sandbox.confirm_before_recording("root", ["user_a"])
        assert _gaps(manager) == [("user_a", "unverified", False)] * number
        assert await sandbox.confirm_before_recording("root", ["user_a"]) == ""
    assert manager.state("user_a").rotates is False


@pytest.mark.parametrize("killed", [True, False])
async def test_identity_that_was_renamed_before_the_resume_keeps_its_open_period(
    app: AuthApp, tmp_path: Path, killed: bool
) -> None:
    manager = _manager(app, tmp_path)
    manager.check_all()
    sandbox, _ = _sandbox(manager, app, tmp_path / "box")
    await sandbox.deliver("user_a")
    if not killed:
        await detach_sandbox(sandbox, final_check=True)
    record = json.loads(json.dumps(manager.record()))
    tested_at = _now(manager)

    file = tmp_path / "auth.yaml"
    file.write_text(file.read_text().replace("user_a:", "user_a2:"), encoding="utf-8")
    resumed = AuthManager(load_profile(file))
    resumed.restore(record)
    resumed.check_all()
    sandbox, _ = _sandbox(resumed, app, tmp_path / "box2")
    told = await sandbox.confirm_before_recording("root", [])
    assert _gaps(resumed) == ([("user_a", "unverified", False)] if killed else [])
    assert ("user_a from" in told) is killed
    if killed:
        assert not _counts(resumed, tested_at)
    # Told once, and a second resume does not add the period again.
    assert await sandbox.confirm_before_recording("root", []) == ""
    again = AuthManager(load_profile(file))
    again.restore(json.loads(json.dumps(resumed.record())))
    assert [gap for gap in _gaps(again) if gap[0] == "user_a"] == _gaps(resumed)[:1]


@pytest.mark.parametrize("site", ["regenerate", "stamp"])
async def test_new_login_on_a_site_that_also_changes_cookies_stays_a_gap(
    app: AuthApp, tmp_path: Path, site: str
) -> None:
    app.remember = True
    setattr(app, site, True)
    manager = _manager(app, tmp_path)
    manager.check_all()
    sandbox, _ = _sandbox(manager, app, tmp_path / "box")
    await sandbox.deliver("user_a")
    for number in (1, 2, 3):
        app.expire_sessions()
        assert "user_a" in await sandbox.confirm_before_recording("root", ["user_a"])
        assert len(_gaps(manager)) == number
        # Without a new login there is no gap, whatever else changes.
        assert await sandbox.confirm_before_recording("root", ["user_a"]) == ""
    assert manager.state("user_a").rotating == ({"auth_token"} if site == "stamp" else set())
