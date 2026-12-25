"""An engagement policy in a run: CLI, resume, sandbox wiring, prompt and tool layer."""

from __future__ import annotations

import asyncio
import importlib
import ipaddress
import json
import os
import socket
import sys
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import pytest
from agents.tool import FunctionTool

from airaider.agents.factory import _wrap_exec_command, _wrap_write_stdin
from airaider.agents.prompt import render_system_prompt
from airaider.authn.redaction import add_secret, clear_secrets, redact_data
from airaider.core import runner
from airaider.core.agents import AgentCoordinator
from airaider.engagement import (
    EnforcementLostError,
    EngagementError,
    TestingWindowClosedError,
    get_active_policy,
    parse_policy,
    set_active_policy,
)
from airaider.engagement import run as engagement_run
from airaider.engagement.run import (
    note_masked_policy,
    refuse_text,
    refuse_url,
    resume_policy,
    run_under_policy,
)
from airaider.engagement.targets import (
    UNENFORCED_SCOPE_WARNING,
    check_targets,
    is_repository_in_scope,
)
from airaider.interface import scan_setup
from airaider.interface import utils as interface_utils
from airaider.report.state import ReportState
from airaider.report.writer import read_run_record, write_run_record
from airaider.runtime import backends, egress, session_manager
from airaider.runtime.images import ImageNotBuiltError
from airaider.tools.proxy import tools as proxy_tools
from airaider.tools.web_search import tool as web_search
from tests.test_runner_interrupt import _root_status, _wire_runner


if TYPE_CHECKING:
    from pathlib import Path


cli_main: Any = importlib.import_module("airaider.interface.main")

POLICY = """
version: 1
engagement: {name: Spring test, client: Example Ltd}
authorization: Signed
scope:
  hosts: ["*.example.com"]
  repositories: [github.com/acme/shop, "github.com/tools/*"]
  local_paths: [src]
exclusions: {hosts: [prod.example.com], paths: [/admin]}
"""


@pytest.fixture
def policy_file(tmp_path: Path) -> Path:
    path = tmp_path / "engagement.yaml"
    path.write_text(POLICY, encoding="utf-8")
    (tmp_path / "src").mkdir()
    return path


def parse(monkeypatch: pytest.MonkeyPatch, *argv: str) -> Any:
    monkeypatch.setattr(sys, "argv", ["ai-raider", "-n", *argv])
    return cli_main.parse_arguments()


# ------------------------------------------------------------------- start of a run


def test_in_scope_targets_are_accepted(monkeypatch: pytest.MonkeyPatch, policy_file: Path) -> None:
    args = parse(
        monkeypatch,
        "--engagement",
        str(policy_file),
        "-t",
        "https://app.example.com",
        "-t",
        "git@github.com:acme/shop.git",
        "-t",
        str(policy_file.parent / "src"),
    )
    assert [t["type"] for t in args.targets_info] == ["web_application", "repository", "local_code"]
    assert get_active_policy() is not None


@pytest.mark.parametrize(
    "target",
    [
        "https://notexample.com",
        "https://example.com",
        "https://prod.example.com",
        "https://app.example.com/admin/",
        "203.0.113.5",
        "2001:db8::1",
        "http://localhost:3000",
        "https://github.com/acme/other.git",
        "https://evil.test/a/b",
    ],
)
def test_an_out_of_scope_target_stops_the_run_before_any_request(
    monkeypatch: pytest.MonkeyPatch,
    policy_file: Path,
    capsys: pytest.CaptureFixture[str],
    target: str,
) -> None:
    def no_network(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("contacted a target before checking it")

    monkeypatch.setattr(interface_utils.requests, "get", no_network)
    with pytest.raises(SystemExit) as stopped:
        parse(
            monkeypatch,
            "--engagement",
            str(policy_file),
            "-t",
            "https://app.example.com",
            "-t",
            target,
        )
    assert stopped.value.code == 2
    assert "does not cover every target" in capsys.readouterr().err


def test_a_directory_outside_local_paths_is_refused(
    monkeypatch: pytest.MonkeyPatch, policy_file: Path, tmp_path: Path
) -> None:
    (tmp_path / "other").mkdir()
    with pytest.raises(SystemExit):
        parse(monkeypatch, "--engagement", str(policy_file), "-t", str(tmp_path / "other"))


def test_an_invalid_policy_stops_the_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 1\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        parse(monkeypatch, "--engagement", str(bad), "-t", "https://app.example.com")
    assert "--engagement" in capsys.readouterr().err


def test_a_closed_window_stops_the_run(
    monkeypatch: pytest.MonkeyPatch, policy_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy_file.write_text(
        POLICY + "testing_window: {timezone: UTC, end: 2020-01-01T00:00}\n", encoding="utf-8"
    )
    with pytest.raises(SystemExit):
        parse(monkeypatch, "--engagement", str(policy_file), "-t", "https://app.example.com")
    assert "testing window closed" in capsys.readouterr().err


def test_api_spec_servers_must_be_in_scope() -> None:
    policy = parse_policy(POLICY)

    def spec(url: str) -> list[dict[str, Any]]:
        return [{"type": "api_spec", "details": {"target_spec": "x.yaml", "base_urls": [url]}}]

    check_targets(policy, spec("https://api.example.com/v1"))
    with pytest.raises(EngagementError, match="evil"):
        check_targets(policy, spec("https://evil.test/v1"))
    with pytest.raises(EngagementError, match="cannot be checked"):
        check_targets(policy, [{"type": "something_new"}])


@pytest.mark.parametrize(
    ("url", "allowed"),
    [
        ("https://github.com/acme/shop", True),
        ("https://GitHub.com/acme/shop.git", True),
        ("ssh://git@github.com/acme/shop.git", True),
        ("git@github.com:acme/shop.git", True),
        ("https://token@github.com/tools/anything", True),
        ("https://github.com/acme/shop2", False),
        ("https://github.com/tools", False),
        ("https://github.com.evil.test/acme/shop", False),
        ("https://github.com/tools/../acme/other", False),
    ],
)
def test_repository_matching(url: str, allowed: bool) -> None:
    assert is_repository_in_scope(parse_policy(POLICY), url) is allowed


def test_the_unenforced_scope_warning_is_for_remote_targets_only() -> None:
    def warning(kind: str, **details: Any) -> str | None:
        return scan_setup.unenforced_scope_warning([{"type": kind, "details": details}])

    assert "\n" not in UNENFORCED_SCOPE_WARNING
    remote = "https://example.com"
    assert warning("web_application", target_url=remote) == UNENFORCED_SCOPE_WARNING
    assert warning("ip_address", target_ip="203.0.113.5") == UNENFORCED_SCOPE_WARNING
    assert warning("api_spec", base_urls=[remote]) == UNENFORCED_SCOPE_WARNING
    assert warning("web_application", target_url="http://host.docker.internal:3000") is None
    assert warning("local_code", target_path="/src") is None
    set_active_policy(parse_policy(POLICY))
    assert warning("web_application", target_url=remote) is None


# ------------------------------------------------------------------ record and resume


def test_the_policy_is_recorded_with_its_hash(
    monkeypatch: pytest.MonkeyPatch, policy_file: Path, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    args = parse(monkeypatch, "--engagement", str(policy_file), "-t", "https://app.example.com")
    scan_setup.prepare_run(args)
    record = json.loads((scan_setup.run_dir_for(args.run_name) / "run.json").read_text())
    active = get_active_policy()
    assert active is not None
    assert record["engagement"] == {
        "sha256": active.sha256,
        "source": str(policy_file.resolve()),
        "document": POLICY,
    }


def test_resume_reuses_the_recorded_policy(policy_file: Path) -> None:
    recorded = parse_policy(POLICY, source=str(policy_file))
    resume_policy(recorded.run_record(), None)
    assert get_active_policy() == recorded
    resume_policy(recorded.run_record(), str(policy_file))
    assert get_active_policy() == recorded
    policy_file.unlink()
    resume_policy(recorded.run_record(), None)
    assert get_active_policy() == recorded


def test_resume_refuses_a_changed_policy(policy_file: Path, tmp_path: Path) -> None:
    record = parse_policy(POLICY, source=str(policy_file)).run_record()
    wider = POLICY.replace("*.example.com", "*.other.example")

    other = tmp_path / "other.yaml"
    other.write_text(wider, encoding="utf-8")
    with pytest.raises(EngagementError, match="differs"):
        resume_policy(record, str(other))

    policy_file.write_text(wider, encoding="utf-8")
    with pytest.raises(EngagementError, match="has changed"):
        resume_policy(record, None)

    with pytest.raises(EngagementError, match="SHA-256"):
        resume_policy({**record, "document": wider}, None)
    with pytest.raises(EngagementError, match="unreadable"):
        resume_policy({"sha256": record["sha256"]}, None)


def test_a_policy_with_a_masked_secret_resumes_from_its_file(
    policy_file: Path, tmp_path: Path
) -> None:
    policy = parse_policy(POLICY, source=str(policy_file))
    kept = {"engagement": policy.run_record()}
    add_secret("example.com", "odd password")
    add_secret(policy.sha256[10:14], "short")
    try:
        saved = redact_data(kept)
    finally:
        clear_secrets()
    assert saved["engagement"]["document"] != POLICY
    note_masked_policy(kept, saved)
    record = saved["engagement"]
    assert record["masked"] is True
    assert record["sha256"] == policy.sha256

    resume_policy(record, None)
    assert get_active_policy() == policy
    moved = policy_file.rename(tmp_path / "moved.yaml")
    with pytest.raises(EngagementError, match="pass the original file"):
        resume_policy(record, None)
    resume_policy(record, str(moved))
    assert get_active_policy() == policy
    moved.write_text(POLICY.replace("*.example.com", "*.other.example"), encoding="utf-8")
    with pytest.raises(EngagementError, match="is not the original"):
        resume_policy(record, str(moved))


def test_every_written_record_says_that_the_policy_was_masked(
    policy_file: Path, tmp_path: Path
) -> None:
    policy = parse_policy(POLICY, source=str(policy_file))
    add_secret("example.com", "odd password")
    # A short secret can occur in the hash by chance; the hash must stay whole.
    add_secret(policy.sha256[10:14], "short")
    try:
        write_run_record(tmp_path, {"engagement": policy.run_record(), "status": "running"})
        # Read, changed and written again, as a retest does it.
        write_run_record(tmp_path, read_run_record(tmp_path))
    finally:
        clear_secrets()
    record = read_run_record(tmp_path)["engagement"]
    assert "example.com" not in record["document"]
    assert (record["masked"], record["sha256"]) == (True, policy.sha256)
    resume_policy(record, None)
    assert get_active_policy() == policy


def test_an_unmasked_policy_is_recorded_as_before() -> None:
    kept = {"engagement": parse_policy(POLICY).run_record()}
    saved = redact_data(kept)
    note_masked_policy(kept, saved)
    assert "masked" not in saved["engagement"]


def test_resume_cannot_add_a_policy_to_an_unconfined_run(policy_file: Path) -> None:
    resume_policy(None, None)
    assert get_active_policy() is None
    with pytest.raises(EngagementError, match="without an engagement policy"):
        resume_policy(None, str(policy_file))


# --------------------------------------------------------------------- testing window


async def test_work_is_cancelled_when_the_window_closes() -> None:
    end = (datetime.now(UTC) + timedelta(seconds=0.5)).replace(tzinfo=None).isoformat()
    policy = parse_policy(POLICY + f"testing_window: {{timezone: UTC, end: {end}}}\n")
    cancelled = asyncio.Event()

    async def work() -> None:
        try:
            await asyncio.sleep(60)
        finally:
            cancelled.set()

    with pytest.raises(TestingWindowClosedError):
        await run_under_policy(policy, work())
    assert cancelled.is_set()


async def test_finished_work_and_errors_pass_through() -> None:
    policy = parse_policy(POLICY + "testing_window: {timezone: UTC, end: 2999-01-01T00:00}\n")

    async def value() -> int:
        return 7

    async def failure() -> None:
        raise LookupError("boom")

    assert await run_under_policy(policy, value()) == 7
    assert await run_under_policy(None, value()) == 7
    with pytest.raises(LookupError):
        await run_under_policy(policy, failure())


async def test_a_clock_set_back_does_not_extend_the_window(monkeypatch: pytest.MonkeyPatch) -> None:
    real = datetime

    class Clock(datetime):
        shift = timedelta(0)

        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return real.now(tz) + cls.shift

    monkeypatch.setattr(engagement_run, "datetime", Clock)
    guard = asyncio.create_task(
        engagement_run._until_window_closes(datetime.now(UTC) + timedelta(seconds=0.4))
    )
    await asyncio.sleep(0.05)
    Clock.shift = -timedelta(hours=5)
    with pytest.raises(TestingWindowClosedError):
        await asyncio.wait_for(guard, timeout=10)


# ---------------------------------------------------------------- losing enforcement


def lost() -> bool:
    raise EnforcementLostError("gone")


async def test_work_is_cancelled_when_enforcement_is_lost() -> None:
    cancelled = asyncio.Event()

    async def work() -> None:
        try:
            await asyncio.sleep(60)
        finally:
            cancelled.set()

    with pytest.raises(EnforcementLostError):
        await run_under_policy(parse_policy(POLICY), work(), check=lost)
    assert cancelled.is_set()


async def test_finished_work_counts_only_if_enforcement_still_stands() -> None:
    answers = iter([True, False, True])
    asked: list[bool] = []

    def check() -> bool:
        asked.append(next(answers))
        return asked[-1]

    async def value() -> int:
        await asyncio.sleep(0.2)
        return 7

    assert await run_under_policy(parse_policy(POLICY), value(), check=check) == 7
    assert asked == [True, False, True]  # an unanswered check is repeated, not believed

    outcomes = iter([True])

    def then_lost() -> bool:
        return next(outcomes, None) or lost()

    with pytest.raises(EnforcementLostError):
        await run_under_policy(parse_policy(POLICY), value(), check=then_lost)


async def test_losing_enforcement_fails_the_run_even_after_it_was_completed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    state = ReportState("lost-run")
    monkeypatch.setattr(runner, "get_global_report_state", lambda: state)
    _wire_runner(monkeypatch, tmp_path)
    set_active_policy(parse_policy(POLICY))

    async def bundle(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        stack = SimpleNamespace(check=lost)
        return {"client": None, "session": None, "caido_client": None, "egress": stack}

    async def finish(*_args: Any, **_kwargs: Any) -> None:
        state.scan_results = {"executive_summary": "Nothing found."}
        state.save_run_data(mark_complete=True)

    monkeypatch.setattr(session_manager, "create_or_reuse", bundle)
    monkeypatch.setattr(runner, "run_agent_loop", finish)
    monkeypatch.setattr(runner, "build_scope_context", lambda _config: {})
    coordinator = AgentCoordinator()
    with pytest.raises(EnforcementLostError):
        await runner.run_airaider_scan(
            scan_config={"targets": []}, scan_id="lost-run", image="i", coordinator=coordinator
        )
    state.cleanup()
    record = json.loads((state.get_run_dir() / "run.json").read_text())
    assert (record["status"], record["stop"]["detail"]) == ("failed", "gone")
    report = (state.get_run_dir() / "penetration_test_report.md").read_text(encoding="utf-8")
    assert report.index("Incomplete results") < report.index("Nothing found.")
    assert _root_status(coordinator) == "failed"


# ------------------------------------------------------------------ prompt and tools


def test_the_policy_is_in_the_prompt_next_to_the_targets() -> None:
    context: dict[str, Any] = {
        "authorized_targets": [{"type": "web_application", "value": "https://app.example.com"}]
    }
    assert "ENGAGEMENT POLICY" not in render_system_prompt(system_prompt_context=context)
    context["engagement_policy"] = parse_policy(POLICY).prompt_lines()
    prompt = render_system_prompt(system_prompt_context=context)
    assert prompt.index("AUTHORIZED TARGETS") < prompt.index("ENGAGEMENT POLICY")
    assert "- Excluded, even where a rule above matches: prod.example.com" in prompt


def test_text_is_refused_only_for_excluded_urls() -> None:
    assert refuse_text("curl https://app.example.com/admin/users") is None
    set_active_policy(parse_policy(POLICY))
    assert refuse_text("curl 'https://app.example.com/admin/users'") is not None
    assert refuse_text("curl https://prod.example.com") is not None
    assert refuse_text("curl https://app.example.com/ && ls /admin") is None
    # An SSRF payload names a foreign URL and is a normal thing to send.
    assert refuse_text("curl 'https://app.example.com/?u=http://169.254.169.254/'") is None
    assert refuse_url("https://evil.test/") is not None
    assert refuse_url("https://app.example.com/") is None


async def test_shell_tools_refuse_excluded_urls() -> None:
    set_active_policy(parse_policy(POLICY))
    for wrap, field in ((_wrap_exec_command, "cmd"), (_wrap_write_stdin, "chars")):
        calls: list[str] = []

        async def invoke(_ctx: Any, raw: str, calls: list[str] = calls) -> str:
            calls.append(raw)
            return "ran"

        tool = wrap(
            FunctionTool(name="tool", description="", params_json_schema={}, on_invoke_tool=invoke)
        )
        refused = await tool.on_invoke_tool(
            None, json.dumps({field: "curl https://app.example.com/admin"})
        )
        assert "engagement policy" in refused
        assert calls == []
        assert await tool.on_invoke_tool(None, json.dumps({field: "ls"})) == "ran"


@pytest.mark.parametrize(
    ("modifications", "sent"),
    [
        ({}, True),
        ({"headers": {"Host": "attacker.test"}}, True),
        ({"url": "https://app.example.com/admin"}, False),
        ({"url": "https://evil.test/"}, False),
        ({"headers": {"Host": "prod.example.com"}}, False),
    ],
)
async def test_replayed_requests_are_checked(
    monkeypatch: pytest.MonkeyPatch, modifications: dict[str, Any], sent: bool
) -> None:
    set_active_policy(parse_policy(POLICY))
    original = SimpleNamespace(
        raw=b"GET /x HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
        host="app.example.com",
        port=443,
        is_tls=True,
        path="/x",
        query="",
    )
    replayed: list[Any] = []

    async def get_request(*_args: Any, **_kwargs: Any) -> Any:
        return SimpleNamespace(request=original)

    async def replay(*_args: Any, **kwargs: Any) -> dict[str, Any]:
        replayed.append(kwargs)
        return {"status": "DONE", "session_id": "1", "elapsed_ms": 1, "response_raw": None}

    monkeypatch.setattr(proxy_tools.caido_api, "get_request_with_client", get_request)
    monkeypatch.setattr(proxy_tools.caido_api, "replay_send_raw", replay)
    context: Any = SimpleNamespace(
        context={"caido_client": object()}, tool_name="repeat_request", run_config=None
    )
    result = await proxy_tools.repeat_request.on_invoke_tool(
        context, json.dumps({"request_id": "1", "modifications": modifications})
    )
    assert bool(replayed) is sent, result
    assert ("engagement policy" in result) is not sent


# ------------------------------------------------------------------- sandbox wiring


def fake_docker(api: str = "1.55") -> MagicMock:
    client = MagicMock()
    client.version.return_value = {"ApiVersion": api, "Version": "29"}
    client.containers.list.return_value = []
    client.networks.list.return_value = []
    network = client.networks.create.return_value
    network.name = "uplink"
    network.attrs = {
        "Internal": True,
        "EnableIPv6": False,
        "Driver": "macvlan",
        "Options": {},
        "IPAM": {"Config": [{"Subnet": "172.30.0.0/16", "Gateway": "172.30.0.1"}]},
    }
    gateway = client.containers.create.return_value
    gateway.logs.return_value = b'{"event": "ready", "gateway": "172.30.0.2"}\n'
    gateway.attrs = {
        "State": {"StartedAt": "t0", "Running": True, "Paused": False, "ExitCode": 0},
        "NetworkSettings": {"Ports": {"48080/tcp": [{"HostPort": "5555"}]}},
    }
    return client


@pytest.fixture
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        egress.SANDBOX_NETWORK_ENV,
        egress.UPLINK_NETWORK_ENV,
        egress.GATEWAY_IMAGE_ENV,
    ):
        monkeypatch.delenv(name, raising=False)


def stack_for(client: MagicMock) -> egress.EgressStack:
    return egress.EgressStack(parse_policy(POLICY), client=client, relay_port=48080)


@pytest.mark.usefixtures("_clean_env")
def test_the_sandbox_gets_the_internal_network_and_nothing_else() -> None:
    client = fake_docker()
    stack = stack_for(client)
    stack.start()
    try:
        created = client.networks.create.call_args_list[0].kwargs
        assert (created["driver"], created["internal"]) == ("macvlan", True)
        gateway = client.containers.create.call_args.kwargs
        assert gateway["cap_drop"] == ["ALL"]
        assert gateway["ports"] == {"48080/tcp": ("127.0.0.1", None)}
        config = json.loads(gateway["environment"]["AIRAIDER_GATEWAY_CONFIG"])
        assert config["host_addresses"] == ["172.30.0.1"]
        assert stack.relay_endpoint == ("127.0.0.1", 5555)

        settings: dict[str, Any] = {
            "ports": {"48080/tcp": None},
            "extra_hosts": {"host.docker.internal": "host-gateway"},
        }
        stack.confine(settings)
        assert "ports" not in settings
        assert "extra_hosts" not in settings
        assert settings["network"] == stack.network_name
        assert list(settings["networking_config"]) == [stack.network_name]
        assert settings["labels"][egress.STACK_LABEL] == stack.stack_id
        [resolv] = settings["mounts"]
        assert resolv["Target"] == "/etc/resolv.conf"
    finally:
        stack.close()


@pytest.mark.usefixtures("_clean_env")
@pytest.mark.parametrize(
    ("breakage", "message"),
    [
        ({"api": "1.44"}, "Docker Engine 26"),
        ({"EnableIPv6": True}, "IPv4-only"),
        ({"Internal": False}, "IPv4-only"),
        ({"Driver": "bridge"}, "IPv4-only"),
        ({"Options": {"parent": "eth0"}}, "IPv4-only"),
        ({"env": True}, "does not control"),
        (
            {"image": True},
            "egress gateway image .*:\n.*egress-gateway/build.sh",
        ),
        ({"exited": b"nft rejected the ruleset"}, "did not start: nft rejected"),
        ({"exited": b'{"event": "fatal", "error": "no address"}\n'}, "did not start: no address$"),
    ],
)
def test_the_stack_fails_closed(
    monkeypatch: pytest.MonkeyPatch, breakage: dict[str, Any], message: str
) -> None:
    from docker import errors  # noqa: PLC0415

    client = fake_docker(breakage.pop("api", "1.55"))
    if breakage.pop("env", None):
        monkeypatch.setenv(egress.SANDBOX_NETWORK_ENV, "bridge")
    if breakage.pop("image", None):
        client.images.get.side_effect = errors.ImageNotFound("no")
    if output := breakage.pop("exited", None):
        client.containers.create.return_value.logs.return_value = output
        client.containers.create.return_value.status = "exited"
    client.networks.create.return_value.attrs.update(breakage)
    with pytest.raises(egress.EgressError, match=message):
        stack_for(client).start()


@pytest.mark.usefixtures("_clean_env")
def test_check_tells_a_lost_gateway_from_a_slow_daemon(monkeypatch: pytest.MonkeyPatch) -> None:
    from docker import errors  # noqa: PLC0415

    client = fake_docker()
    stack = stack_for(client)
    stack.start()
    gateway = client.containers.create.return_value
    state = gateway.attrs["State"]
    healthy = dict(state)
    try:
        assert stack.check()
        for change, reason in (
            ({"Running": False, "ExitCode": 137}, "exit code 137"),
            ({"Paused": True}, "paused"),
            ({"StartedAt": "t1"}, "restarted"),
        ):
            state.update(healthy)
            state.update(change)
            with pytest.raises(EnforcementLostError, match=reason):
                stack.check()

        gateway.logs.return_value = b'{"event": "testing_window_closed"}\n'
        state.update(healthy, Running=False)
        with pytest.raises(TestingWindowClosedError):
            stack.check()

        state.update(healthy)
        gateway.reload.side_effect = errors.APIError("busy")
        assert not stack.check()
        monkeypatch.setattr(egress, "_UNCONFIRMED_LIMIT_S", 0)
        with pytest.raises(EnforcementLostError, match="not answered"):
            stack.check()
        gateway.reload.side_effect = errors.NotFound("gone")
        with pytest.raises(EnforcementLostError, match="container is gone"):
            stack.check()
    finally:
        stack.close()


@pytest.mark.usefixtures("_clean_env")
def test_a_stack_closed_before_it_started_does_not_start() -> None:
    client = fake_docker()
    stack = stack_for(client)
    stack.close()
    with pytest.raises(egress.EgressError, match="stopped before"):
        stack.start()
    client.networks.create.assert_not_called()


@pytest.mark.usefixtures("_clean_env")
def test_a_sandbox_on_another_network_is_refused() -> None:
    client = fake_docker()
    stack = stack_for(client)
    sandbox = client.containers.get.return_value
    sandbox.attrs = {
        "NetworkSettings": {"Networks": {stack.network_name: {}, "bridge": {}}},
        "HostConfig": {},
    }
    with pytest.raises(egress.EgressError, match="not confined"):
        stack.attach("abc")
    client.containers.create.assert_not_called()


@pytest.mark.usefixtures("_clean_env")
def test_a_gateway_image_that_went_away_is_not_pulled(monkeypatch: pytest.MonkeyPatch) -> None:
    from docker import errors  # noqa: PLC0415

    client = fake_docker()
    stack = stack_for(client)
    client.containers.get.return_value.attrs = {
        "NetworkSettings": {"Networks": {stack.network_name: {}}},
        "HostConfig": {},
    }
    client.containers.create.side_effect = errors.ImageNotFound("no")
    with pytest.raises(ImageNotBuiltError, match="egress gateway image"):
        stack.attach("abc")

    # An operator's own image from a registry is not fetched behind their back either.
    client.images.get.side_effect = errors.ImageNotFound("no")
    monkeypatch.setenv(egress.GATEWAY_IMAGE_ENV, "registry.example.com/gateway:1")
    with pytest.raises(egress.EgressError, match="pull it yourself"):
        stack_for(client).start()
    client.containers.run.assert_not_called()
    client.images.pull.assert_not_called()


def test_only_stacks_of_dead_local_processes_are_reaped(monkeypatch: pytest.MonkeyPatch) -> None:
    def container(stack: str, host: str, pid: str) -> SimpleNamespace:
        labels = {
            egress.STACK_LABEL: stack,
            egress.OWNER_HOST_LABEL: host,
            egress.OWNER_PID_LABEL: pid,
            egress.OWNER_SPACE_LABEL: egress._pid_space(),
        }
        return SimpleNamespace(attrs={"Config": {"Labels": labels}})

    def kill(pid: int, _signal: int) -> None:
        if pid == 4242:
            raise ProcessLookupError

    monkeypatch.setattr(egress.os, "kill", kill)
    here = socket.gethostname()
    client = MagicMock()
    client.containers.list.return_value = [
        container("mine", here, str(os.getpid())),
        container("dead", here, "4242"),
        container("elsewhere", "other-host", "4242"),
        container("garbled", here, "x"),
    ]
    client.networks.list.return_value = []
    removed: list[str] = []
    monkeypatch.setattr(egress, "_remove_stack", lambda _client, stack: removed.append(stack))
    assert egress.reap_orphans(client) == ["dead"]
    assert removed == ["dead"]


def _stack_item(stack: str, *, space: str, created: str, running: bool | None) -> Any:
    labels = {
        egress.STACK_LABEL: stack,
        egress.OWNER_HOST_LABEL: socket.gethostname(),
        egress.OWNER_PID_LABEL: "4242",
        egress.OWNER_SPACE_LABEL: space,
    }
    if running is None:
        return SimpleNamespace(attrs={"Labels": labels, "Created": created})
    return SimpleNamespace(
        attrs={"Config": {"Labels": labels}, "Created": created, "State": {"Running": running}}
    )


def test_a_run_whose_processes_cannot_be_seen_keeps_its_stack(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two WSL distributions share a host name and a Docker daemon, but no process IDs."""

    def kill(_pid: int, _signal: int) -> None:
        raise ProcessLookupError

    monkeypatch.setattr(egress.os, "kill", kill)
    monkeypatch.setattr(egress, "_pid_space", lambda: "boot/1")
    old, new = "2020-01-01T00:00:00.123456789Z", datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    client = MagicMock()
    client.containers.list.return_value = [
        _stack_item("same", space="boot/1", created=new, running=True),
        _stack_item("running", space="boot/2", created=old, running=True),
        _stack_item("starting", space="boot/2", created=new, running=False),
        _stack_item("stopped", space="boot/2", created=old, running=False),
        _stack_item("undated", space="boot/2", created="", running=False),
    ]
    client.networks.list.return_value = [
        _stack_item("running", space="boot/2", created=old, running=None),
        _stack_item("network", space="", created="2020-01-01T00:00:00.1+02:00", running=None),
    ]
    monkeypatch.setattr(egress, "_remove_stack", lambda _client, _stack: True)
    assert egress.reap_orphans(client) == ["same", "stopped", "network"]


def _docker_with_pools(client: MagicMock, chosen: str) -> list[str]:
    """Docker's own choice of a range is ``chosen``. Returns the ranges of the networks left."""
    left: list[str] = []

    def create(name: str, **settings: Any) -> Any:
        ipam = settings.get("ipam")
        subnet = ipam["Config"][0]["Subnet"] if ipam else chosen
        network = MagicMock()
        network.name = name
        network.attrs = {
            **client.networks.create.return_value.attrs,
            "IPAM": {"Config": [{"Subnet": subnet, "Gateway": subnet.split("/")[0]}]},
        }
        left.append(subnet)
        network.remove.side_effect = lambda: left.remove(subnet)
        return network

    client.networks.create.side_effect = create
    return left


def _policy_for(networks: str) -> Any:
    return parse_policy(
        "version: 1\nengagement: {name: t, client: c}\nauthorization: a\n"
        f"scope: {{networks: [{networks}]}}\n"
    )


@pytest.mark.usefixtures("_clean_env")
@pytest.mark.parametrize(
    "scope",
    [
        "172.20.0.0/16",
        "172.20.5.7/32",
        "172.16.0.0/12, 192.168.0.0/16",
        "172.16.0.0/12, 192.168.0.0/16, 10.0.0.0/8",
    ],
)
def test_the_scans_own_networks_stay_out_of_the_scope(scope: str) -> None:
    client = fake_docker()
    left = _docker_with_pools(client, "172.20.0.0/16")
    policy = _policy_for(scope)
    stack = egress.EgressStack(policy, client=client, relay_port=48080)
    stack.start()
    try:
        assert len(left) == 2  # the sandbox's network and the uplink; refused ones are removed
        for subnet in map(ipaddress.ip_network, left):
            assert not any(subnet.overlaps(rule.network) for rule in policy.rules.networks)
        environment = client.containers.create.call_args.kwargs["environment"]
        assert json.loads(environment["AIRAIDER_GATEWAY_CONFIG"])["own_networks"] == left
    finally:
        stack.close()


@pytest.mark.usefixtures("_clean_env")
def test_a_range_that_does_not_overlap_is_left_to_docker() -> None:
    client = fake_docker()
    left = _docker_with_pools(client, "172.20.0.0/16")
    stack = egress.EgressStack(_policy_for("10.0.0.0/8"), client=client, relay_port=48080)
    stack.start()
    stack.close()
    assert left == ["172.20.0.0/16"] * 2


@pytest.mark.usefixtures("_clean_env")
def test_a_scope_that_covers_every_range_stops_the_start() -> None:
    client = fake_docker()
    left = _docker_with_pools(client, "172.20.0.0/16")
    everything = "172.16.0.0/12, 192.168.0.0/16, 10.0.0.0/8, 198.18.0.0/15"
    stack = egress.EgressStack(_policy_for(everything), client=client, relay_port=48080)
    with pytest.raises(egress.EgressError, match="no private address range is free"):
        stack.start()
    assert left == []
    client.containers.create.assert_not_called()


@pytest.mark.usefixtures("_clean_env")
def test_an_uplink_without_a_host_address_is_refused() -> None:
    client = fake_docker()
    client.networks.create.return_value.attrs["IPAM"] = {"Config": [{"Subnet": "172.30.0.0/16"}]}
    with pytest.raises(egress.EgressError, match="no IPv4 gateway address"):
        stack_for(client).start()


# ------------------------------------------------------------------------ page fetches


@pytest.mark.parametrize(
    ("url", "allowed"),
    [
        ("https://nvd.nist.gov/vuln/detail/CVE-2024-1", True),
        ("nvd.nist.gov/vuln", True),
        ("https://prod.example.com/x", False),
        ("prod.example.com/x", False),
        ("//prod.example.com/x", False),
        ("PROD.example.com.:8443/x", False),
        ("https://app.example.com/", False),  # in scope: only the sandbox may contact it
        ("app.example.com", False),
        ("https://reader.test/https://app.example.com/a", False),
        ("https://reader.test/?u=https%3A%2F%2Fprod.example.com%2Fa", False),
        ("https:/prod.example.com/x", False),
        ("https:prod.example.com", False),
        ("https://nvd.nist.gov/ https://prod.example.com/", False),
        ("https://a@prod.example.com/", False),
        ("2130706433", False),
        ("", False),
    ],
)
async def test_page_fetches_through_a_third_party_follow_the_policy(
    monkeypatch: pytest.MonkeyPatch, url: str, allowed: bool
) -> None:
    fetched: list[list[str]] = []

    def fetch(urls: list[str]) -> dict[str, Any]:
        fetched.append(urls)
        return {"success": True}

    monkeypatch.setattr(web_search, "_do_get_contents", fetch)

    async def call() -> str:
        context: Any = SimpleNamespace(context={}, tool_name="web_get_contents", run_config=None)
        return str(
            await web_search.web_get_contents.on_invoke_tool(context, json.dumps({"urls": [url]}))
        )

    await call()
    assert fetched == [[url]]  # without a policy nothing changes
    fetched.clear()
    set_active_policy(parse_policy(POLICY))
    assert "allow_page_fetch" in await call()
    assert fetched == []
    set_active_policy(parse_policy(POLICY + "\nnetwork: {allow_page_fetch: true}\n"))
    answer = await call()
    assert bool(fetched) is allowed, answer
    assert ("Refused by the engagement policy" in answer) is not allowed


def test_other_backends_are_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    async def backend(**_kwargs: Any) -> tuple[Any, Any]:
        raise AssertionError("started unconfined")

    monkeypatch.setitem(backends._BACKENDS, "remote", backend)
    with pytest.raises(egress.EgressError, match="cannot enforce"):
        backends.create_egress("remote", parse_policy(POLICY), relay_port=1)


async def test_a_failed_bring_up_closes_the_stack(monkeypatch: pytest.MonkeyPatch) -> None:
    set_active_policy(parse_policy(POLICY))
    stack = MagicMock()
    monkeypatch.setattr(session_manager, "create_egress", lambda *_a, **_k: stack)

    async def backend(**kwargs: Any) -> tuple[Any, Any]:
        assert kwargs["egress"] is stack
        assert "HOST_GATEWAY" not in kwargs["manifest"].environment.value
        raise RuntimeError("no container")

    monkeypatch.setattr(session_manager, "get_backend", lambda _name: backend)
    with pytest.raises(RuntimeError, match="no container"):
        await session_manager.create_or_reuse("engagement-fail", image="i", local_sources=[])
    stack.start.assert_called_once()
    stack.close.assert_called_once()
    assert "engagement-fail" not in session_manager._SESSION_CACHE


async def test_a_cancelled_bring_up_deletes_the_late_sandbox_then_the_stack(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    set_active_policy(parse_policy(POLICY))
    order: list[str] = []
    creating, created = asyncio.Event(), asyncio.Event()
    stack = MagicMock()
    stack.close.side_effect = lambda *_a: order.append("stack closed")
    client = MagicMock()

    async def delete(_session: Any) -> None:
        order.append("sandbox deleted")

    client.delete = delete

    async def backend(**_kwargs: Any) -> tuple[Any, Any]:
        creating.set()
        await created.wait()
        return client, object()

    monkeypatch.setattr(session_manager, "create_egress", lambda *_a, **_k: stack)
    monkeypatch.setattr(session_manager, "get_backend", lambda _name: backend)
    bring_up = asyncio.create_task(
        session_manager.create_or_reuse("engagement-cancel", image="i", local_sources=[])
    )
    await creating.wait()
    bring_up.cancel()
    with pytest.raises(asyncio.CancelledError):
        await bring_up
    assert order == []
    created.set()
    async with asyncio.timeout(10):
        while len(order) < 2:
            await asyncio.sleep(0.01)
    assert order == ["sandbox deleted", "stack closed"]
