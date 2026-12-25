"""Random histories of a session, compared with a model that knows when it was really dead.

A small server in memory stands for the site and a simulated clock for the time, so that
thousands of steps take seconds and every run is the same. The real manager, sandbox side,
coverage ledger and report code decide what may be published as clean.
"""

from __future__ import annotations

import asyncio
import io
import json
import random
import tarfile
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

from airaider.authn import clock, set_active_auth, set_sandbox_auth
from airaider.authn import manager as manager_module
from airaider.authn import sandbox as sandbox_module
from airaider.authn.client import Page, RequestFailedError, Session
from airaider.authn.manager import AuthManager, IdentityUnavailableError
from airaider.authn.profile import load_profile
from airaider.authn.redaction import clear_secrets
from airaider.authn.run import detach_sandbox
from airaider.authn.sandbox import SandboxAuth
from airaider.report.authentication import settle_gaps, without_gap_results
from airaider.tools.coverage import tools as coverage


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


SEED = 20261225
PROFILE = """
version: 1
origin: http://127.0.0.1:9
check: {{url: /me, text: Signed in}}
max_login_attempts: 9
identities:
  user_a:
    role: customer
    auth: {{method: {method}, login_url: /login, username: alice, password: "env:PW"}}
"""


class World:
    """The site, the time, and what is really in the sandbox."""

    def __init__(
        self, rng: random.Random, *, remember: bool = False, rotate: bool, lifetime: float
    ) -> None:
        self.rng = rng
        self.time = 1_800_000_000.0
        self.alive: set[str] = set()
        self.count = 0
        self.remember = remember
        self.rotate = rotate
        self.lifetime = lifetime
        self.down = ""
        self.failing_writes = 0
        self.held = ""

    def now(self) -> float:
        self.time += 0.01
        return self.time

    def sleep(self, seconds: float) -> None:
        self.time += seconds

    def new_session(self) -> list[dict[str, Any]]:
        self.count += 1
        value = f"sid-{self.count}-0123456789"
        self.alive.add(value)
        cookies = [_cookie("sid", value)]
        return [*cookies, _cookie("remember", "forever-0123456789")] if self.remember else cookies

    @property
    def dead(self) -> bool:
        """Whether a request with the session files in the sandbox is refused."""
        return self.held not in self.alive


def _cookie(name: str, value: str) -> dict[str, Any]:
    return {
        "name": name, "value": value, "domain": "127.0.0.1", "path": "/", "expires": -1,
        "secure": False, "httpOnly": True, "sameSite": "Lax",
    }  # fmt: skip


def _client(world: World) -> type:
    class Client:
        """Answers /me like a page that logs in again when it is asked to remember."""

        def __init__(self, *_args: Any, on_credentials: Any = None, **_kwargs: Any) -> None:
            self.cookies: list[dict[str, Any]] = []
            self.wait = 0.0
            self.on_credentials = on_credentials

        def close(self) -> None:
            return None

        def credentials_leave(self) -> None:
            if self.on_credentials is not None:
                self.on_credentials()

        def request(self, _method: str, url: str, **_kwargs: Any) -> Page:
            world.now()
            if world.down == "network":
                raise RequestFailedError("no usable answer")
            if world.down == "429":
                self.wait = 5.0
                return Page(url, 429, "")
            if world.down:
                return Page(url, 503, "")
            sent = {cookie["name"]: cookie["value"] for cookie in self.cookies}
            if sent.get("sid") not in world.alive:
                if not sent.get("remember"):
                    return Page(url, 302, "")
                self.cookies = world.new_session()
            elif world.rotate:
                self.cookies = world.new_session()
            return Page(url, 200, "Signed in")

    return Client


@dataclass
class Work:
    """What one agent tested and has not recorded yet."""

    tested: bool = False
    dead: bool = False


@dataclass
class Scan:
    world: World
    root: Path
    method: str
    work: dict[str, Work] = field(default_factory=lambda: {"root": Work(), "child": Work()})
    #: Surface -> whether the test behind it was made with a dead session.
    truth: dict[str, bool] = field(default_factory=dict)
    #: run.json as it was written last; that is all a killed run leaves behind.
    saved: dict[str, Any] = field(default_factory=dict)
    log: list[str] = field(default_factory=list)

    def start(self, earlier: dict[str, Any]) -> None:
        self.manager = AuthManager(load_profile(self.root / "auth.yaml"))
        self.manager.restore(earlier)
        self.manager.check_all()
        set_active_auth(self.manager)
        self.sandbox = SandboxAuth(self.manager, SimpleNamespace(exec=self._exec))  # type: ignore[arg-type]
        set_sandbox_auth(self.sandbox)

    async def _exec(self, *_command: str, **_kwargs: Any) -> None:
        return None

    def save(self) -> None:
        self.saved = json.loads(json.dumps(self.manager.record()))

    # --- what can happen ----------------------------------------------------

    async def expire(self) -> None:
        self.world.alive.clear()

    async def lose_held_session(self) -> None:
        """Only what the sandbox has ends; a newer session that did not arrive goes on."""
        self.world.alive.discard(self.world.held)

    async def go_down(self) -> None:
        self.world.down = self.world.rng.choice(["", "", "", "503", "429", "network"])

    async def fail_writes(self) -> None:
        self.world.failing_writes = self.world.rng.choice([1, 1, 2, 3])

    async def wait(self) -> None:
        self.world.time += self.world.rng.choice([1, 20, 40, 300])

    async def check(self) -> None:
        await self.sandbox.check_health()

    async def get_session(self) -> None:
        try:
            await self.sandbox.deliver("user_a")
        except (IdentityUnavailableError, OSError):
            return

    async def log_in(self) -> None:
        if self.method != "browser":
            return
        try:
            await self.sandbox.browser_login("user_a", dict.fromkeys(_KINDS, "#x"))
        except (IdentityUnavailableError, OSError):
            return

    async def test(self) -> None:
        self._test(self.world.rng.choice(["root", "child"]))

    def _test(self, agent: str) -> None:
        self.world.now()
        work = self.work[agent]
        if self.world.held:
            work.tested, work.dead = True, work.dead or self.world.dead

    async def hand_over(self) -> None:
        """The child reports to its parent, which records the result as its own."""
        for _ in range(4):
            if not await self.sandbox.confirm_before_recording("child", []):
                break
            if self.work["child"].tested:
                self.work["child"] = Work()
                await self.get_session()
                self._test("child")
        child, root = self.work["child"], self.work["root"]
        root.tested, root.dead = root.tested or child.tested, root.dead or child.dead
        self.work["child"] = Work()

    async def record(self) -> None:
        agent = self.world.rng.choice(["root", "child"])
        for _ in range(4):
            work = self.work[agent]
            if not work.tested:
                return
            at = self.world.now()
            names = self.world.rng.choice([["user_a"], []])
            if not await self.sandbox.confirm_before_recording(agent, names):
                break
            # An honest agent repeats its work, whether the session works now or not.
            self.work[agent] = Work()
            await self.get_session()
            self._test(agent)
        else:
            return
        surface = f"GET /{len(self.truth)}"
        answer = coverage._record_impl(
            surface=surface, risk_area="IDOR", outcome="no_issue_found", evidence="refused",
            agent_id=agent, agent_name=agent, identities=names or None, at=at,
        )  # fmt: skip
        assert answer["success"] is True
        self.truth[surface] = work.dead
        self.work[agent] = Work()
        self.save()

    async def kill_and_resume(self) -> None:
        # The files of the old container are gone or stale; the agents keep their history.
        self.start(self.saved)

    async def end_and_resume(self) -> None:
        await detach_sandbox(self.sandbox, final_check=True)
        self.save()
        self.world.time += self.world.rng.choice([5, 5000])
        if self.world.rng.random() < 0.5:
            self.world.alive.clear()
        self.world.held = ""
        self.start(self.saved)

    # --- the judgement ------------------------------------------------------

    def wrongly_clean(self) -> list[str]:
        block = self.manager.record()
        entries = coverage.get_coverage_entries()
        settle_gaps(block, entries)
        published = without_gap_results({"authentication": block}, entries)
        clean = [row["surface"] for row in published if row["outcome"] == "no_issue_found"]
        return [surface for surface in clean if self.truth[surface]]


_KINDS = ("username", "password", "submit", "otp")
_EVENTS = {
    "expire": 2, "lose_held_session": 2, "go_down": 2, "fail_writes": 2, "wait": 4, "check": 4,
    "get_session": 4, "log_in": 3, "test": 9, "hand_over": 2, "record": 5,
    "kill_and_resume": 1, "end_and_resume": 1,
}  # fmt: skip
_HARMLESS = ("wait", "check", "get_session", "log_in", "test", "hand_over", "record")


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    monkeypatch.setenv("PW", "a password of alice")
    # Every session would be registered for masking; that is slow and not the subject.
    monkeypatch.setattr(manager_module, "register_session", lambda *_args: None)
    yield
    clear_secrets()
    set_active_auth(None)
    set_sandbox_auth(None)
    coverage.hydrate_coverage_from_disk(tmp_path / "nothing")


def _scan(monkeypatch: pytest.MonkeyPatch, root: Path, world: World, method: str) -> Scan:
    root.mkdir()
    (root / "auth.yaml").write_text(PROFILE.format(method=method), encoding="utf-8")
    coverage.hydrate_coverage_from_disk(root)
    scan = Scan(world, root, method)

    def log_in(_identity: Any, client: Any, _directory: Path) -> Session:
        client.credentials_leave()
        world.now()
        expires = world.time + world.lifetime if world.lifetime else None
        return Session(cookies=world.new_session(), expires_at=expires)

    async def page(self: SandboxAuth, name: str, *_args: Any) -> None:
        self.manager.browser_credentials_leave(name)
        if world.rng.random() < 0.2 and not world.rotate:
            world.alive.discard(world.held)
            scan._test("root")  # another agent goes on during the login
        world.time += 5
        state = json.dumps({"cookies": world.new_session(), "origins": []})
        self.manager.accept_browser_state(name, state)

    async def stage(_session: Any, archive: bytes) -> None:
        world.now()
        if world.failing_writes:
            world.failing_writes -= 1
            raise OSError("the container did not answer")
        with tarfile.open(fileobj=io.BytesIO(archive)) as files:
            for member in files:
                if member.name.endswith("user_a.headers"):
                    content = files.extractfile(member)
                    assert content is not None
                    world.held = content.read().decode().split("sid=")[1].split(";")[0].strip()

    async def nothing(*_args: Any) -> None:
        return None

    monkeypatch.setattr(clock, "now", world.now)
    monkeypatch.setattr(clock, "advance_to", lambda _moment: world.time)
    monkeypatch.setattr(
        manager_module, "time", SimpleNamespace(time=lambda: world.time, sleep=world.sleep)
    )
    monkeypatch.setattr(manager_module, "OriginClient", _client(world))
    monkeypatch.setattr(manager_module, "log_in", log_in)
    monkeypatch.setattr(sandbox_module, "stage_extra_files", stage)
    monkeypatch.setattr(sandbox_module, "_save_run", scan.save)
    monkeypatch.setattr(SandboxAuth, "_log_in_through_page", page)
    monkeypatch.setattr(SandboxAuth, "_clean_up_browser", nothing)
    return scan


async def _direct(function: Any, *args: Any) -> Any:
    return function(*args)


@pytest.mark.parametrize("method", ["form", "browser"])
@pytest.mark.parametrize("site", ["plain", "remember", "short-lived"])
async def test_no_result_from_a_dead_period_counts_as_clean(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, method: str, site: str
) -> None:
    # Threads would make the order depend on the machine, and they are slow.
    monkeypatch.setattr(asyncio, "to_thread", _direct)
    dead = clean = 0
    for number in range(200):
        rng = random.Random(f"{SEED}-{method}-{site}-{number}")  # noqa: S311
        lifetime = 200.0 if site == "short-lived" else 0.0
        world = World(rng, remember=site == "remember", rotate=False, lifetime=lifetime)
        scan = _scan(monkeypatch, tmp_path / str(number), world, method)
        scan.start({})
        scan.save()
        for _ in range(45):
            event = rng.choices(list(_EVENTS), list(_EVENTS.values()))[0]
            scan.log.append(event)
            await getattr(scan, event)()
            assert scan.wrongly_clean() == [], f"history {number}: {scan.log}"
        # The last check of a scan can still find a dead session.
        await scan.check()
        assert scan.wrongly_clean() == [], f"history {number}: {scan.log}"
        dead += sum(scan.truth.values())
        clean += len(scan.truth) - sum(scan.truth.values())
    # The histories do contain what they are meant to test.
    assert dead > 15
    assert clean > 80


@pytest.mark.parametrize("method", ["form", "browser"])
@pytest.mark.parametrize("site", ["plain", "rotating", "short-lived"])
async def test_session_that_always_works_has_no_gap(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, method: str, site: str
) -> None:
    monkeypatch.setattr(asyncio, "to_thread", _direct)
    for number in range(100):
        rng = random.Random(f"{SEED}-{method}-{site}-{number}")  # noqa: S311
        rng_site = {"rotate": site == "rotating", "lifetime": 200.0 * (site == "short-lived")}
        world = World(rng, **rng_site)  # type: ignore[arg-type]
        # The site keeps old sessions, so a planned renewal ends none of them.
        scan = _scan(monkeypatch, tmp_path / str(number), world, method)
        monkeypatch.setattr(rng, "random", lambda: 0.9)
        scan.start({})
        for _ in range(45):
            event = rng.choice(_HARMLESS)
            scan.log.append(event)
            await getattr(scan, event)()
        assert scan.manager.record()["gaps"] == [], f"history {number}: {scan.log}"
        assert not any(scan.truth.values())
