"""Live check, no LLM: sessions and a browser login in a real sandbox, against localhost.

Needs a Docker daemon that reaches this machine as ``host.docker.internal`` (Docker
Desktop) and the sandbox image, so it only runs when asked for:
``AIRAIDER_DOCKER_TESTS=1 uv run pytest tests/test_authn_docker.py``.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import uuid
from typing import TYPE_CHECKING, Any

import pytest
from agents.sandbox.capabilities import Shell
from agents.tool_context import ToolContext

from airaider.agents import factory
from airaider.authn import active_auth, sandbox_auth, set_active_auth
from airaider.authn.redaction import clear_secrets
from airaider.authn.run import activate_auth
from airaider.config import load_settings
from airaider.core import runner
from airaider.report.state import ReportState, set_global_report_state
from tests.auth_app import PASSWORDS, SEED, AuthApp


if TYPE_CHECKING:
    from pathlib import Path


pytestmark = pytest.mark.skipif(
    os.environ.get("AIRAIDER_DOCKER_TESTS") != "1", reason="set AIRAIDER_DOCKER_TESTS=1 to run"
)

PROFILE = """
version: 1
origin: {url}
check: {{url: /me, text: Signed in}}
identities:
  admin:
    role: administrator
    auth: {{method: json, login_url: /api/login, username: root, password: "env:PW_ROOT",
           token_path: data.token}}
  user_a:
    role: customer
    auth: {{method: browser, login_url: /login, username: alice, password: "env:PW_ALICE",
           totp: {{secret: "env:SEED"}}}}
"""
DIR = "/workspace/.ai-raider-auth"
# Every command line and environment that the agent can read in the sandbox.
# The first command is a control: it shows that this listing does see arguments.
PROCESSES = (
    "sh -c 'sleep 2' visible-argument & sleep 0.3; "
    "cat /proc/[0-9]*/cmdline /proc/[0-9]*/environ 2>/dev/null | tr '\\0' '\\n'"
)


async def test_sessions_and_browser_login_in_a_real_sandbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(factory, "_EXTRA_TOOLS", [])
    monkeypatch.setenv("AIRAIDER_LLM", "openai/gpt-4o")  # never called
    for name in ("alice", "root"):
        monkeypatch.setenv(f"PW_{name.upper()}", PASSWORDS[name])
    monkeypatch.setenv("SEED", SEED)
    password = PASSWORDS["alice"]
    shown: list[str] = []
    raw: dict[str, str] = {}

    with AuthApp() as app:
        app.totp_users.add("alice")
        site = app.url.replace("127.0.0.1", "host.docker.internal")
        profile = tmp_path / "auth.yaml"
        profile.write_text(PROFILE.format(url=app.url), encoding="utf-8")
        target = {
            "type": "web_application",
            "details": {"target_url": site},
            "original": app.url,
        }
        activate_auth(
            argparse.Namespace(
                auth_profile=str(profile), resume=None, instruction="", targets_info=[target]
            )
        )

        async def loop(**kwargs: Any) -> None:
            agent, sandbox = kwargs["agent"], sandbox_auth()
            assert sandbox is not None
            session = sandbox._session
            shell = next(item for item in agent.capabilities if isinstance(item, Shell))
            shell.bind(session)
            tools = {tool.name: tool for tool in [*agent.tools, *shell.tools()]}

            async def call(name: str, **arguments: Any) -> str:
                text = json.dumps(arguments)
                context = ToolContext(
                    context={"agent_id": "root"},
                    tool_name=name,
                    tool_call_id="1",
                    tool_arguments=text,
                )
                shown.append(str(await tools[name].on_invoke_tool(context, text)))
                return shown[-1]

            async def direct(command: str) -> str:
                result = await session.exec(command, timeout=60)
                return bytes(result.stdout).decode("utf-8", "replace")

            async def order(identity: str, number: int) -> str:
                return await call(
                    "exec_command",
                    cmd=f"python3 {DIR}/authn.py request -i {identity} {site}/orders/{number}",
                )

            assert json.loads(await call("get_session", identity="admin"))["success"] is True
            assert "order 1001" in await order("admin", 1001)

            login = json.loads(
                await call(
                    "browser_login",
                    identity="user_a",
                    username_selector="input[name=email]",
                    password_selector="input[name=pw]",
                    submit_selector="button[name=go]",
                    otp_selector="input[name=code]",
                )
            )
            assert login["success"] is True, login
            raw["processes"] = await direct(PROCESSES)
            raw["files"] = await direct(f"ls -la {DIR}")
            raw["search"] = await direct(
                f"grep -rlF {shlex.quote(password)} {DIR} /tmp /home /root /var/log 2>/dev/null"
            )
            assert "order 1001" in await order("user_a", 1001)
            # The agent looks at what it should not repeat.
            await call("exec_command", cmd=f"cat {DIR}/*.headers {DIR}/*.json; ps auxww; env")

        monkeypatch.setattr(runner, "run_agent_loop", loop)
        config = {"targets": [target], "user_instructions": "", "scan_mode": "quick"}
        name = f"authn-live-{uuid.uuid4().hex[:8]}"
        state = ReportState(name)
        state.set_scan_config(config)
        set_global_report_state(state)
        try:
            await runner.run_airaider_scan(
                scan_config=config, scan_id=name, image=load_settings().runtime.image
            )
            manager = active_auth()
            assert manager is not None
            assert manager.record()["complete"] is True, manager.record()
        finally:
            set_global_report_state(None)
            set_active_auth(None)
            clear_secrets()
        sessions = list(app.sessions)
        codes = [code for _, code in app.used_codes]

    assert "visible-argument" in raw["processes"]
    assert password not in raw["processes"]
    assert ".fill" not in raw["files"]
    assert ".browser.json" not in raw["files"]
    # Printed for the record: where the password can still be found inside the sandbox.
    print("files in the sandbox that hold the password:", raw["search"].split())  # noqa: T201
    assert sessions
    assert codes
    secrets = [password, PASSWORDS["root"], SEED, *sessions]
    output = "\n".join(shown)
    assert "[REDACTED:" in output
    assert not [secret for secret in secrets if secret in output]
    files = [file for file in (tmp_path / "ai-raider_runs").rglob("*") if file.is_file()]
    assert {"run.json", "agents.db", "ai-raider.log", "report.html"} & {f.name for f in files}
    for file in files:
        content = file.read_bytes()
        assert not [s for s in secrets if s.encode() in content], file.name
