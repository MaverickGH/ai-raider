"""A scan with an auth profile: tools, artifacts, coverage, exit code. No Docker, no LLM."""

from __future__ import annotations

import argparse
import base64
import json
import logging
import os
import shlex
import subprocess
import sys
import types
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

import pytest
from agents.sandbox.types import ExecResult
from agents.tool_context import ToolContext
from pypdf import PdfReader

from airaider.agents import factory
from airaider.agents.prompt import render_system_prompt
from airaider.authn import active_auth, set_active_auth, set_sandbox_auth, totp
from airaider.authn.manager import AuthManager
from airaider.authn.profile import load_profile
from airaider.authn.redaction import clear_secrets
from airaider.authn.run import activate_auth
from airaider.core import runner
from airaider.core.untrusted import unwrap
from airaider.interface import checkout_copy
from airaider.interface.findings_cli import run_compare
from airaider.interface.main import _scan_exit_code
from airaider.interface.report_cli import run_report
from airaider.report.i18n import set_report_lang
from airaider.report.retest import RetestSession, set_active_retest
from airaider.report.state import (
    ReportState,
    get_global_report_state,
    set_global_report_state,
)
from airaider.runtime import session_manager
from airaider.tools.coverage.tools import (
    _list_impl,
    _record_impl,
    _update_impl,
    hydrate_coverage_from_disk,
)
from airaider.tools.retest.tool import record_verdict
from tests.auth_app import PASSWORDS, SEED, AuthApp


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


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
    owns: [order 1001]
    auth: {{method: {method}, login_url: /login, username: alice, password: "env:PW_ALICE",
           totp: {{secret: "env:SEED"}}}}
"""

# Stands in for agent-browser: the same commands, driven by a real shell.
FAKE_BROWSER = """#!{python}
import json, pathlib, re, sys, urllib.parse, urllib.request
state = pathlib.Path({state!r} + sys.argv[2])
data = json.loads(state.read_text()) if state.exists() else {{"fields": {{}}, "cookies": {{}}}}
args = sys.argv[1:]
assert args[0] == "--session" and re.fullmatch("ai-raider-login-[0-9a-f]{{12}}", args[1])
args = args[2:]
if args == ["close"]: state.unlink(); sys.exit()
local = lambda url: url.replace("host.docker.internal", "127.0.0.1")
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
def submit(path, fields):
    body = urllib.parse.urlencode({{"csrf": "tok", **fields}}).encode()
    cookie = "; ".join(f"{{k}}={{v}}" for k, v in data["cookies"].items())
    request = urllib.request.Request({url!r} + path, data=body, headers={{"Cookie": cookie}})
    try: answer = urllib.request.build_opener(NoRedirect).open(request)
    except urllib.error.HTTPError as exc: answer = exc
    for header in answer.headers.get_all("Set-Cookie") or []:
        name, value = header.split(";")[0].split("=", 1)
        data["cookies"][name] = value
    data["page"] = data.get("page", 0) + 1
    data["text"] = answer.read().decode()
def look(step):
    if step[0] == "network": return {{"requests": []}}
    if step[0] == "eval": return {{"result": [data.get("page", 0), "complete", data["url"]]}}
    if step[0] == "is":
        text = data.get("text", "name=pw")
        return {{"visible": ("pw" if step[2] == "#p" else 'name="code"') in text}}
    cookies = [{{"name": k, "value": v, "domain": "host.docker.internal", "path": "/"}}
               for k, v in data["cookies"].items()]
    pathlib.Path(step[2]).write_text(json.dumps({{"cookies": cookies, "origins": []}}))
def step(script):
    given = json.loads(re.search(r"const a = (.*);\\n", script)[1])
    if given["type"]: data["fields"][dict(given["fields"])[given["type"]]] = given["value"]
    return ["ok", ""]
if args[:2] == ["batch", "--bail"]:
    (_, script), action = json.load(sys.stdin)
    args = action
    print('[{{"success": true}}]')
if args[0] == "batch":
    print(json.dumps([{{"success": True, "result": look(s)}} for s in json.load(sys.stdin)]))
elif args[0] == "open": data["url"] = args[1]
elif args[:2] == ["get", "url"]: print({landing!r} or data["url"])
elif args[0] == "eval":
    print(json.dumps({{"data": {{"result": step(sys.stdin.read())}}}}))
elif args[0] == "click":
    submit("/login", {{"email": data["fields"]["#u"], "pw": data["fields"]["#p"]}})
elif args[0] == "press": submit("/login/otp", {{"code": data["fields"]["#code"]}})
state.write_text(json.dumps(data))
"""


class FakeSandbox:
    """Runs commands in a local shell, with ``/workspace`` moved to a directory."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.commands: list[str] = []
        root.mkdir()

    def _local(self, text: str) -> str:
        return text.replace("/workspace", str(self.root))

    async def write(self, path: Path, data: Any) -> None:
        Path(self._local(str(path))).write_bytes(data.read())

    async def read(self, path: Path) -> Any:
        return Path(self._local(str(path))).open("rb")

    async def exec(self, *command: str, timeout: float | None = None) -> ExecResult:
        line = self._local(command[0] if len(command) == 1 else shlex.join(command))
        self.commands.append(line)
        done = subprocess.run(
            ["/bin/sh", "-c", line],
            capture_output=True,
            check=False,
            timeout=timeout,
            env={**os.environ, "PATH": f"{self.root.parent}/bin:{os.environ['PATH']}"},
        )
        return ExecResult(stdout=done.stdout, stderr=done.stderr, exit_code=done.returncode)


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    clear_secrets()
    for name, password in PASSWORDS.items():
        monkeypatch.setenv(f"PW_{name.upper()}", password)
    monkeypatch.setenv("SEED", SEED)
    monkeypatch.setenv("AIRAIDER_LLM", "openai/gpt-4o")
    monkeypatch.setattr(totp, "_wait", lambda _seconds: None)
    monkeypatch.setattr(totp, "_MARGIN", 0.0)
    monkeypatch.setattr(factory, "_EXTRA_TOOLS", [])
    monkeypatch.chdir(tmp_path)
    yield
    clear_secrets()
    set_active_auth(None)
    set_active_retest(None)
    set_sandbox_auth(None)
    hydrate_coverage_from_disk(tmp_path / "nothing")


@pytest.fixture
def app() -> Iterator[AuthApp]:
    with AuthApp() as application:
        application.totp_users.add("alice")
        yield application


def _write_profile(app: AuthApp, tmp_path: Path, *, method: str = "form") -> Path:
    file = tmp_path / "auth.yaml"
    file.write_text(PROFILE.format(url=app.url, method=method), encoding="utf-8")
    return file


def _args(profile: Path | None, app: AuthApp, **extra: Any) -> argparse.Namespace:
    values: dict[str, Any] = {
        "auth_profile": str(profile) if profile else None,
        "resume": None,
        "instruction": f"Log in with alice / {PASSWORDS['alice']}",
        "user_instruction": None,
        "user_explicit_instruction": None,
        "targets_info": [
            {
                "type": "web_application",
                "details": {"target_url": app.url.replace("127.0.0.1", "host.docker.internal")},
                "original": app.url,
            }
        ],
    }
    return argparse.Namespace(**{**values, **extra})


async def _call(agent: Any, name: str, **arguments: Any) -> str:
    tool = next(tool for tool in agent.tools if tool.name == name)
    raw = json.dumps(arguments)
    context = ToolContext(
        context={"agent_id": "root"}, tool_name=name, tool_call_id="1", tool_arguments=raw
    )
    # AI-Raider's own instructions follow the block.
    return str(unwrap(await tool.on_invoke_tool(context, raw))).split("\n\nNote from AI-Raider")[0]


async def _scan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    args: argparse.Namespace,
    agent_work: Callable[..., Any],
) -> tuple[ReportState, FakeSandbox]:
    """Run the real runner with a scripted agent instead of a model."""
    sandbox = FakeSandbox(tmp_path / "workspace")

    async def create(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"client": object(), "session": sandbox, "caido_client": None}

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        return None

    async def loop(**kwargs: Any) -> None:
        await agent_work(kwargs["agent"], kwargs["session"])

    monkeypatch.setattr(session_manager, "create_or_reuse", create)
    monkeypatch.setattr(session_manager, "cleanup", cleanup)
    monkeypatch.setattr(runner, "run_agent_loop", loop)
    config = {
        "targets": args.targets_info,
        "user_instructions": args.instruction,
        "scan_mode": "quick",
    }
    state = ReportState("auth-run")
    state.set_scan_config(config)
    set_global_report_state(state)
    await runner.run_airaider_scan(scan_config=config, scan_id="auth-run", image="unused")
    return state, sandbox


def _finish(state: ReportState) -> None:
    state.update_scan_final_fields("Summary.", "Method.", "Analysis.", "Advice.")


async def test_no_secret_reaches_any_artifact(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, app: AuthApp
) -> None:
    args = _args(_write_profile(app, tmp_path), app)
    activate_auth(args)
    assert PASSWORDS["alice"] not in args.instruction
    results: list[str] = []
    prompts: list[str] = []
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / "app.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(checkout_copy, "_active", [])
    source = {
        "source_path": str(checkout), "workspace_subdir": "checkout", "protect_metadata": True,
    }  # fmt: skip
    copied = argparse.Namespace(local_sources=[source], run_name="auth-run")
    checkout_copy.protect_checkout(copied)
    copy = Path(copied.local_sources[0]["source_path"])
    old = {"id": "vuln-0001", "title": "Old", "severity": "high", "endpoint": "/orders/1"}
    retest = RetestSession(original_run={"run_name": "orig"}, findings=[old], run_name="auth-run")
    retest.write_findings(tmp_path / "ai-raider_runs" / "auth-run")
    set_active_retest(retest)
    leaked: dict[str, str] = {"password": PASSWORDS["alice"], "root": PASSWORDS["root"]}

    async def work(agent: Any, session: Any) -> None:
        prompts.append(str(agent.instructions))
        results.append(await _call(agent, "list_identities"))
        results.append(await _call(agent, "get_session", identity="admin"))
        results.append(await _call(agent, "get_session", identity="user_a"))
        # The worst case: the agent copies every secret into everything it can write.
        cookie = next(sid for sid, user in app.sessions.items() if user == "alice")
        token = next(sid for sid, user in app.sessions.items() if user == "root")
        code = next(iter(app.used_codes))[1]
        leaked.update(cookie=cookie, token=token, code=code, seed=SEED)
        basic = base64.b64encode(f"alice:{PASSWORDS['alice']}".encode()).decode()
        text = (
            f"pw={PASSWORDS['alice']} url={quote(PASSWORDS['alice'], safe='')} basic={basic} "
            f"Cookie: sid={cookie} Bearer {token} otp={code} seed={SEED} root={PASSWORDS['root']}"
        )
        await session.add_items([{"role": "user", "content": text}])
        await _call(agent, "create_note", title=text[:80], content=text)
        await _call(agent, "create_todo", todos=[{"title": text}])
        await _call(
            agent, "record_coverage", surface="GET /orders/{id}", risk_area="IDOR",
            outcome="no_issue_found", evidence=text, identities=["user_a", "admin"],
        )  # fmt: skip
        logging.getLogger("airaider.test").error("log %s", text)
        state = get_global_report_state()
        assert state is not None
        shown: list[dict[str, Any]] = []
        state.vulnerability_found_callback = shown.append
        report_id = state.add_vulnerability_report(
            title=f"IDOR {text}", severity="high", description=text, evidence=text,
            poc_script_code=f"```python\nrequests.get(u, headers={{'x': {text!r}}})\n```",
            endpoint=f"/orders/1001?t={token}",
        )  # fmt: skip
        state.update_vulnerability_report(report_id, {"impact": text}, update_reason=text)
        results.append(json.dumps(shown))
        verdict = record_verdict(
            finding_id="vuln-0001", verdict="still_vulnerable", evidence=text,
            target_reached=True, authentication="succeeded", control_evidence=text,
        )  # fmt: skip
        assert verdict["success"] is True
        await _call(agent, "save_threat_model", target=app.url, content=text)
        state.run_record["engagement"] = {
            "document": json.dumps({"authorization": text, "scope": {"include": [text]}})
        }
        # Sessions saved into the project: as text, in a file name, and inside a binary file.
        (copy / "app.py").write_text(f"x = 2\n# {text}\n", encoding="utf-8")
        (copy / "headers.txt").write_text(text, encoding="utf-8")
        (copy / f"{token}.txt").write_text("x", encoding="utf-8")
        (copy / "dump.bin").write_bytes(b"\0" + text.encode())
        (copy / "wide.txt").write_bytes(text.encode("utf-16"))
        state.update_scan_final_fields(text, text, text, text)

    await _scan(monkeypatch, tmp_path, args, work)
    run_dir = tmp_path / "ai-raider_runs" / "auth-run"
    assert len(checkout_copy.finish_checkout_copies()) == 1
    patch = (run_dir / "workspace-changes.patch").read_text(encoding="utf-8")
    assert "[REDACTED:user_a password]" in patch
    for name in ("dump.bin", "wide.txt", "[REDACTED:admin session].txt"):
        assert f'  "{name}"' in patch, patch
    git = ["git", "-C", str(checkout), "apply", "--check", str(run_dir / "workspace-changes.patch")]
    subprocess.run(git, check=True)

    # Later commands run in a process that no longer knows any secret.
    clear_secrets()
    set_active_retest(None)
    assert run_report(["sign", "auth-run", "--tester", "Dana Lee"]) == 0
    assert run_report(["render", "auth-run", "--pdf", str(run_dir / "report.pdf")]) == 0
    assert run_compare(
        ["auth-run", "auth-run", "--format", "markdown", "--output", str(run_dir / "diff.md")]
    ) == 0  # fmt: skip
    pages = PdfReader(run_dir / "report.pdf").pages
    pdf_text = "".join("".join((page.extract_text() or "").split()) for page in pages)
    (run_dir / "report.pdf.txt").write_text(pdf_text, encoding="utf-8")

    files = [file for file in run_dir.rglob("*") if file.is_file()]
    names = {file.name for file in files}
    assert {
        "workspace-changes.patch", "retest.json", "signoff.json", "report.pdf", "diff.md",
        "run.json", "ai-raider.log", "report.html", "findings.sarif", "coverage.json",
        "vulnerabilities.json", "vulnerabilities.csv", "vuln-0001.md",
        "penetration_test_report.md", "agents.db", "notes.json",
    } <= names  # fmt: skip

    needles = {label: value for label, value in leaked.items() if label != "code"}
    forms: dict[str, bytes] = {}
    for label, value in needles.items():
        forms[label] = value.encode()
        forms[f"{label} url"] = quote(value, safe="").encode()
        forms[f"{label} json"] = json.dumps(value)[1:-1].encode()
        forms[f"{label} base64"] = base64.b64encode(value.encode()).rstrip(b"=")
    forms["basic"] = base64.b64encode(f"alice:{PASSWORDS['alice']}".encode())
    forms["code"] = f"otp={leaked['code']}".encode()
    for file in files:
        content = file.read_bytes()
        for label, needle in forms.items():
            assert needle not in content, f"{label} is in {file.name}"
    for output in [*results, *prompts]:
        for label, needle in forms.items():
            assert needle.decode() not in output, f"{label} was shown to the model"
    assert "user_a: customer" in prompts[0]
    assert "owns: order 1001" in prompts[0]
    # Every JSON artifact is still valid, and the masking says whose secret it was.
    for file in files:
        if file.suffix in (".json", ".sarif"):
            json.loads(file.read_text(encoding="utf-8"))
    for name in ("report.html", "penetration_test_report.md", "retest.json", "run.json"):
        assert "[REDACTED:user_a password]" in (run_dir / name).read_text(encoding="utf-8"), name
    assert "[REDACTED:user_apassword]" in pdf_text

    coverage = json.loads((run_dir / "coverage.json").read_text(encoding="utf-8"))
    assert coverage["entries"][0]["identities"] == ["user_a", "admin"]
    assert coverage["machine_observed"]["authentication"]["complete"] is True
    assert not any("identity" in gap for gap in coverage["gaps"])


async def test_session_files_work_and_stay_private(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, app: AuthApp
) -> None:
    args = _args(_write_profile(app, tmp_path), app)
    activate_auth(args)

    folder = tmp_path / "workspace" / ".ai-raider-auth"
    kept: dict[str, Path] = {}
    modes: dict[str, int] = {}
    content: dict[str, str] = {}

    async def work(agent: Any, _session: Any) -> None:
        answer = json.loads(await _call(agent, "get_session", identity="user_a"))
        assert answer["success"] is True
        assert answer["cookie_names"] == ["pre", "sid"]
        kept.update((file.name, file) for file in folder.iterdir())
        modes.update((name, file.stat().st_mode) for name, file in kept.items())
        content.update((name, file.read_text(encoding="utf-8")) for name, file in kept.items())
        unknown = json.loads(await _call(agent, "get_session", identity="nobody"))
        assert unknown["success"] is False

    state, sandbox = await _scan(monkeypatch, tmp_path, args, work)
    assert content["user_a.headers"].startswith("Cookie: ")
    assert modes["user_a.json"] & 0o077 == 0
    everything = "".join(content.values())
    assert PASSWORDS["alice"] not in everything
    assert SEED not in everything
    # The container can outlive the scan, so the sessions are deleted at its end.
    assert sandbox.root.is_dir()
    assert not folder.exists()
    # The admin identity was never used, and the record says so without failing the run.
    record = state.run_record["authentication"]
    assert record["complete"] is True
    assert [p["identity"] for p in record["problems"]] == ["admin"]


@pytest.mark.parametrize(("lang", "phrase"), [
    ("en", "Authenticated coverage is incomplete"),
    ("ru", "Проверка под учётными записями неполная"),
])  # fmt: skip
async def test_lost_identity_is_never_a_clean_scan(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, app: AuthApp, lang: str, phrase: str
) -> None:
    set_report_lang(lang)
    args = _args(_write_profile(app, tmp_path), app)
    activate_auth(args)

    async def work(agent: Any, _session: Any) -> None:
        for name in ("admin", "user_a"):
            await _call(agent, "get_session", identity=name)
        # The session dies after the last request and the account no longer lets us in.
        app.expire_sessions()
        app.failures["alice"] = 99
        state = get_global_report_state()
        assert state is not None
        _finish(state)

    state, _ = await _scan(monkeypatch, tmp_path, args, work)
    assert state.run_record["status"] == "completed"
    record = state.run_record["authentication"]
    assert record["complete"] is False
    assert record["problems"][0] | {"reason": ""} == {
        "identity": "user_a",
        "problem": "lost",
        "reason": "",
    }
    assert _scan_exit_code(state) == 1
    run_dir = tmp_path / "ai-raider_runs" / "auth-run"
    for name in ("penetration_test_report.md", "report.html"):
        assert phrase in (run_dir / name).read_text(encoding="utf-8")
    coverage = json.loads((run_dir / "coverage.json").read_text(encoding="utf-8"))
    assert coverage["completeness"]["complete"] is False
    assert "'user_a' lost its session" in " ".join(coverage["completeness"]["caveats"])
    sarif = (run_dir / "findings.sarif").read_text(encoding="utf-8")
    assert "Authenticated coverage is incomplete" in sarif


async def _browser_run(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    app: AuthApp,
    landing: str = "",
    listing: list[str] | None = None,
) -> tuple[dict[str, Any], FakeSandbox]:
    binary = tmp_path / "bin" / "agent-browser"
    binary.parent.mkdir()
    binary.write_text(
        FAKE_BROWSER.format(
            python=sys.executable, state=str(tmp_path / "b.json"), url=app.url, landing=landing
        ),
        encoding="utf-8",
    )
    binary.chmod(0o755)
    args = _args(_write_profile(app, tmp_path, method="browser"), app)
    activate_auth(args)
    answers: list[str] = []

    async def work(agent: Any, _session: Any) -> None:
        early = json.loads(await _call(agent, "get_session", identity="user_a"))
        assert "browser_login" in early["error"]
        answers.append(
            await _call(
                agent,
                "browser_login",
                identity="user_a",
                username_selector="#u",
                password_selector="#p",
                submit_selector="#go",
                otp_selector="#code",
            )
        )
        if listing is not None:
            assert json.loads(answers[0])["success"] is True, answers[0]
            folder = tmp_path / "workspace" / ".ai-raider-auth"
            listing.extend(file.name for file in folder.iterdir())

    _, sandbox = await _scan(monkeypatch, tmp_path, args, work)
    assert PASSWORDS["alice"] not in answers[0]
    return json.loads(answers[0]), sandbox


async def test_browser_login_hides_the_password_from_the_model(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, app: AuthApp
) -> None:
    listing: list[str] = []
    answer, sandbox = await _browser_run(monkeypatch, tmp_path, app, listing=listing)
    assert answer["success"] is True, answer
    assert answer["cookie_names"] == ["pre", "sid"]
    manager = active_auth()
    assert manager is not None
    assert manager.state("user_a").status == "ok"
    # The command line carries a file name, and the file is gone after use.
    assert not any(PASSWORDS["alice"] in command for command in sandbox.commands)
    assert "user_a.json" in listing
    assert not any(name.endswith((".fill", ".browser.json")) for name in listing)


async def test_browser_login_types_nothing_on_another_host(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, app: AuthApp
) -> None:
    answer, sandbox = await _browser_run(monkeypatch, tmp_path, app, "https://idp.example/login")
    assert answer["success"] is False
    assert "nothing was typed" in answer["error"]
    assert not any(" eval " in command for command in sandbox.commands)


def test_failed_required_identity_stops_the_scan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    app: AuthApp,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("PW_ROOT", "wrong-password")
    profile = _write_profile(app, tmp_path)
    with pytest.raises(SystemExit) as stop:
        activate_auth(_args(profile, app))
    assert stop.value.code == 1
    assert "required identities do not work: admin" in capsys.readouterr().err
    assert active_auth() is None

    text = profile.read_text(encoding="utf-8")
    profile.write_text(
        text.replace("role: administrator", "role: administrator\n    required: false")
    )
    activate_auth(_args(profile, app))
    manager = active_auth()
    assert manager is not None
    assert manager.record()["complete"] is False


def test_profile_outside_the_targets_stops_the_scan(
    tmp_path: Path, app: AuthApp, capsys: pytest.CaptureFixture[str]
) -> None:
    args = _args(_write_profile(app, tmp_path), app)
    args.targets_info[0]["details"]["target_url"] = "https://app.example.com"
    with pytest.raises(SystemExit):
        activate_auth(args)
    assert "is not one of the targets" in capsys.readouterr().err
    assert app.requests == []


def test_resume_needs_the_profile_and_remembers_problems(
    tmp_path: Path, app: AuthApp, capsys: pytest.CaptureFixture[str]
) -> None:
    run_dir = tmp_path / "ai-raider_runs" / "old"
    run_dir.mkdir(parents=True)
    lost = {"identity": "user_a", "problem": "lost", "reason": "gone"}
    (run_dir / "run.json").write_text(json.dumps({"authentication": {"problems": [lost]}}))
    with pytest.raises(SystemExit):
        activate_auth(_args(None, app, resume="old"))
    assert "Pass --auth-profile again" in capsys.readouterr().err
    activate_auth(_args(_write_profile(app, tmp_path), app, resume="old"))
    manager = active_auth()
    assert manager is not None
    assert manager.record()["earlier_problems"] == [lost]
    assert manager.record()["complete"] is False


def test_coverage_rejects_an_unknown_identity(tmp_path: Path, app: AuthApp) -> None:
    set_active_auth(AuthManager(load_profile(_write_profile(app, tmp_path))))
    hydrate_coverage_from_disk(tmp_path)
    base: dict[str, Any] = {
        "surface": "GET /x", "risk_area": "IDOR", "outcome": "no_issue_found",
        "evidence": "compared", "agent_id": None, "agent_name": None,
    }  # fmt: skip
    assert "Unknown identities" in _record_impl(**base, identities=["superuser"])["errors"][0]
    entry = _record_impl(**base, identities=["user_a", "anonymous"])
    assert entry["success"] is True
    _update_impl(
        entry_id=entry["entry_id"], outcome="reported", evidence="", agent_id=None,
        agent_name=None, identities=["admin"],
    )  # fmt: skip
    listing = _list_impl(outcome=None, surface=None, caller_agent_id=None)["entries"][0]
    assert listing["identities"] == ["user_a", "anonymous", "admin"]


def test_run_without_a_profile_is_unchanged(app: AuthApp) -> None:
    args = _args(None, app)
    activate_auth(args)
    assert PASSWORDS["alice"] in args.instruction
    assert factory.registered_agent_tools() == ()
    assert "TEST IDENTITIES" not in render_system_prompt(system_prompt_context={})
    state = ReportState("plain")
    _finish(state)
    assert "authentication" not in state.run_record
    assert _scan_exit_code(types.SimpleNamespace(
        run_record=state.run_record, run_name="plain", vulnerability_reports=[]
    )) == 0  # fmt: skip
