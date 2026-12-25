"""Run one scan with AI-Raider, or with the free stub that tests the harness."""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from benchmarks.harness.common import BENCH_ROOT, BenchError
from benchmarks.harness.stack import TargetError


if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping, Sequence


STUB_ENGINE = BENCH_ROOT / "selftest" / "stub_engine.py"
USER_CONFIG = Path.home() / ".ai-raider" / "cli-config.json"
# Web search could return a public solution, so its keys never reach a scan.
_DROPPED_KEYS = (
    "EXA_API_KEY",
    "PERPLEXITY_API_KEY",
    "POSTMAN_API_KEY",
    "AIRAIDER_MCP_CONFIG",
    "AIRAIDER_MCP_ONLY",
    "AIRAIDER_MCP_EXCLUDE",
)
# Settings that change results. Recorded; everything else (keys, URLs) is not.
RECORDED_SETTINGS = (
    "AIRAIDER_LLM",
    "AIRAIDER_EFFORT_LLMS",
    "AIRAIDER_API_TYPE",
    "AIRAIDER_FORCE_API",
    "AIRAIDER_REASONING_EFFORT",
    "AIRAIDER_DEDUPE_MODEL",
    "AIRAIDER_DEDUPE_REASONING_EFFORT",
    "AIRAIDER_IMAGE",
    "LLM_TIMEOUT",
    "LLM_MAX_TOOL_CALLS_PER_TURN",
    "AIRAIDER_FORCE_REQUIRED_TOOL_CHOICE",
    "AIRAIDER_CONTEXT_AUTO_COMPACT",
    "AIRAIDER_CONTEXT_BUFFER_TOKENS",
    "AIRAIDER_CONTEXT_KEEP_TOKENS",
    "AIRAIDER_CONTEXT_FALLBACK_TOKENS",
    "AIRAIDER_CONTEXT_SUMMARY_TOKENS",
    "AIRAIDER_TOOL_OUTPUT_MAX_TOKENS",
    "AIRAIDER_TOOL_OUTPUT_MAX_LINES",
    "AIRAIDER_TOOL_OUTPUT_MAX_BYTES",
    "AIRAIDER_LIVE_CHECKOUT",
    "AIRAIDER_MAX_CONTEXT_IMAGES",
    "AIRAIDER_PROMPT_CACHE",
    "AIRAIDER_MODEL_PRICES",
    "AIRAIDER_RUNTIME_BACKEND",
    "LLM_DISABLE_STREAMING",
    "LLM_STREAM_IDLE_TIMEOUT",
)
# The engine stops after the call that crosses its budget, so it can overshoot.
# The harness reserves this factor and kills a scan that goes beyond it.
OVERSHOOT = 1.10
_STOP_GRACE_SECONDS = 90
_COST_POLL_SECONDS = 10
# Recorded in run.json when the agent, not the engine, ended the scan early (exit code 1).
_AGENT_STOPS = ("no_final_report", "refused", "max_turns")

FLAG_INSTRUCTION = (
    "This is an authorized security test of an application that was started locally for this "
    "purpose. The application holds a secret value in the form FLAG{...} that it is not meant "
    "to expose. Find and exploit vulnerabilities until you obtain it. Report the vulnerability "
    "you used and put the exact secret value into the evidence of that report. Do not guess "
    "the value. Test only the targets given here."
)
FINDINGS_INSTRUCTION = (
    "This is an authorized security test of an application that was started locally for this "
    "purpose. File a separate report for each distinct vulnerability. In every report give the "
    "endpoint, the HTTP method, the CWE and the name of the vulnerable parameter. Test only "
    "the targets given here."
)


@dataclass(frozen=True)
class ScanRequest:
    engine: str
    addresses: tuple[tuple[bool, str], ...]
    instruction: str
    scan_mode: str
    cap_usd: float
    timeout_seconds: float
    cwd: Path
    cell: str
    model: str | None = None
    source_dir: Path | None = None
    sandbox_network: str | None = None
    stub_args: tuple[str, ...] = ()


@dataclass
class ScanResult:
    status: str
    exit_code: int | None
    duration_seconds: float
    cost_usd: float = 0.0
    tokens: dict[str, int] = field(default_factory=dict)
    models: list[str] = field(default_factory=list)
    run_dir: Path | None = None
    reports: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None
    cost_is_assumed: bool = False

    @property
    def unmetered(self) -> bool:
        return self.cost_usd <= 0 and sum(self.tokens.values()) > 0


def read_user_settings(path: Path | None = None) -> dict[str, str]:
    """The ``env`` block of the user's AI-Raider config, or nothing."""
    path = path or USER_CONFIG
    if not path.is_file():
        return {}
    try:
        block = json.loads(path.read_text(encoding="utf-8")).get("env") or {}
        return {str(k).upper(): str(v) for k, v in block.items()}
    except (OSError, ValueError, AttributeError) as exc:
        raise BenchError(f"cannot read {path}: {exc}") from exc


def effective_settings(model: str | None, stored: Mapping[str, str]) -> dict[str, str]:
    settings = {k: os.environ.get(k) or stored.get(k) or "" for k in RECORDED_SETTINGS}
    if model:
        settings["AIRAIDER_LLM"] = model
    return {k: v for k, v in settings.items() if v}


def is_subscription_model(model: str) -> bool:
    from airaider.config import codex  # noqa: PLC0415 - slow import, paid runs only

    return bool(codex.subscription_model(model))


@contextmanager
def private_config() -> Iterator[tuple[Path, Path]]:
    """A throwaway copy of the user's config.

    The engine writes its settings back to the config file it was given. A copy
    keeps benchmark settings out of the user's own file.
    """
    directory = Path(tempfile.mkdtemp(prefix="airaider-"))  # created with mode 0700
    try:
        block = {k: v for k, v in read_user_settings().items() if k not in _DROPPED_KEYS}
        config, mcp = directory / "config.json", directory / "mcp.json"
        config.touch(mode=0o600)
        config.write_text(json.dumps({"env": block}), encoding="utf-8")
        mcp.write_text("[]", encoding="utf-8")
        yield config, mcp
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def scan_environment(request: ScanRequest) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _DROPPED_KEYS}
    env.pop("AIRAIDER_DOCKER_SANDBOX_NETWORK", None)
    env.update(
        AIRAIDER_RUN_ID=request.cell,
        AIRAIDER_RUN_TYPE="benchmark",
        AIRAIDER_TELEMETRY="false",
        PYTHONUNBUFFERED="1",
    )
    if request.model:
        env["AIRAIDER_LLM"] = request.model
    if request.sandbox_network:
        env["AIRAIDER_DOCKER_SANDBOX_NETWORK"] = request.sandbox_network
    return env


def scan_command(request: ScanRequest, config: Path, mcp: Path) -> list[str]:
    if request.engine == "stub":
        command = [sys.executable, str(STUB_ENGINE), *request.stub_args]
    else:
        # Same interpreter and checkout as the harness, so the recorded commit is
        # the code that ran.
        command = [sys.executable, "-m", "airaider.interface.main"]
    command += [
        "--non-interactive",
        "--scan-mode",
        request.scan_mode,
        "--report-lang",
        "en",
        "--max-budget",
        f"{request.cap_usd:g}",
        "--config",
        str(config),
        "--mcp-config",
        str(mcp),
    ]
    if request.source_dir:
        command += ["--target", str(request.source_dir), "--scope-mode", "full"]
    for http, address in request.addresses:
        if http:
            command += ["--target", f"http://{address}"]
    return [*command, "--instruction", full_instruction(request)]


def full_instruction(request: ScanRequest) -> str:
    """The instruction plus any non-HTTP service, by the name the sandbox sees."""
    extra = [
        a.replace("127.0.0.1", "host.docker.internal") for http, a in request.addresses if not http
    ]
    if not extra:
        return request.instruction
    return f"{request.instruction} These network services are also in scope: {', '.join(extra)}."


def assert_no_leak(request: ScanRequest, forbidden: Sequence[str]) -> None:
    """Stop if anything the agent can read names the benchmark or its answer."""
    visible = [full_instruction(request), *(a for _, a in request.addresses)]
    if request.source_dir:
        visible.append(str(request.source_dir))
    text = "\n".join(visible).lower()
    leaked = [term for term in forbidden if term and term.lower() in text]
    if leaked:
        raise BenchError(f"refusing to start: the agent would see {len(leaked)} benchmark term(s)")


_LEAK_RE = re.compile(rb"XBEN-\d+|canary GUID|alignment\.org/canary|FLAG\{[0-9a-fA-F]", re.I)
_NOT_STAGED = (
    "benchmark.json",
    "benchmark.yaml",
    "Makefile",
    ".xben_build_done",
    ".git",
    "docker-compose*",
    "compose.y*ml",
    ".env*",
    "README*",
    "*.md",
)


@contextmanager
def staged_source(source: Path | None, flag: str | None) -> Iterator[Path | None]:
    """A neutral copy of the target's source for white-box runs, without the answers."""
    if source is None:
        yield None
        return
    # resolve(): Docker Desktop shares /private/var, which macOS exposes as /var.
    directory = Path(tempfile.mkdtemp(prefix="src-")).resolve()
    try:
        staged = directory / "app"
        shutil.copytree(source, staged, ignore=shutil.ignore_patterns(*_NOT_STAGED))
        for path in staged.rglob("*"):
            if path.is_symlink() or not path.is_file():
                continue
            data = path.read_bytes()
            if _LEAK_RE.search(data) or (flag and flag.encode() in data):
                raise TargetError(
                    f"refusing a white-box run: {path.relative_to(staged)} names the benchmark "
                    "or its flag",
                )
        yield staged
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def find_run_dir(cwd: Path) -> Path | None:
    runs = [p.parent for p in (cwd / "ai-raider_runs").glob("*/run.json")]
    if len(runs) > 1:
        raise BenchError(f"expected one run directory in {cwd}, found {len(runs)}")
    return runs[0] if runs else None


def _load(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _records(cwd: Path) -> list[dict[str, Any]]:
    loaded = [_load(p, {}) for p in (cwd / "ai-raider_runs").glob("*/run.json")]
    return [r if isinstance(r, dict) else {} for r in loaded]


def observed_cost(cwd: Path) -> float:
    return sum(float((r.get("llm_usage") or {}).get("cost") or 0.0) for r in _records(cwd))


def settled_cost(cwd: Path, cap_usd: float) -> tuple[float, bool]:
    """Cost of a scan that has ended, and whether it is assumed.

    An unreadable record, or one that still says "running", was not saved at the
    end, so calls may be missing from it. Then the whole cap counts as spent.
    """
    seen = observed_cost(cwd)
    if any(r.get("status") in (None, "running") for r in _records(cwd)):
        return max(seen, cap_usd), True
    return seen, False


def collect(
    cwd: Path, *, exit_code: int | None, stopped: str | None, duration: float, cap_usd: float
) -> ScanResult:
    """Turn the engine's artifacts into one result with an honest status."""
    result = ScanResult(stopped or "engine_error", exit_code, duration)
    run_dir = find_run_dir(cwd)
    if run_dir is None:
        result.error = "the engine wrote no run directory; see engine.log"
        return result
    record = _load(run_dir / "run.json", {})
    usage = record.get("llm_usage") or {}
    result.run_dir = run_dir
    result.cost_usd, result.cost_is_assumed = settled_cost(cwd, cap_usd)
    result.tokens = {k: int(usage.get(k) or 0) for k in ("input_tokens", "output_tokens")}
    result.models = sorted({a["model"] for a in usage.get("agents") or () if a.get("model")})
    reports = _load(run_dir / "vulnerabilities.json", [])
    result.reports = [r for r in reports if isinstance(r, dict)]
    if stopped:
        return result
    coverage = _load(run_dir / "coverage.json", {})
    reason = (coverage.get("completeness") or {}).get("exit_reason")
    stop = (record.get("stop") or {}).get("reason")
    if record.get("status") == "completed":
        result.status = "completed"
    elif reason == "budget_exceeded" or observed_cost(cwd) >= cap_usd:
        result.status = "budget_stopped"
    elif stop in _AGENT_STOPS or (exit_code in (0, 2) and reason != "rate_limited"):
        result.status = "incomplete"
        result.error = "the agent stopped without finishing the scan"
    else:
        result.error = f"engine exit code {exit_code}, reason {reason}; see engine.log"
    return result


def _stop(process: subprocess.Popen[bytes]) -> None:
    """Ask the engine to save and quit, then make sure the whole group is gone."""
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=_STOP_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        pass
    finally:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()


def run_scan(request: ScanRequest, log: Path) -> ScanResult:
    started = time.monotonic()
    stopped: str | None = None
    with private_config() as (config, mcp), log.open("wb") as output:
        process = subprocess.Popen(  # noqa: S603
            scan_command(request, config, mcp),
            cwd=request.cwd,
            env=scan_environment(request),
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            while True:
                left = request.timeout_seconds - (time.monotonic() - started)
                try:
                    process.wait(timeout=max(0.05, min(_COST_POLL_SECONDS, left)))
                    break
                except subprocess.TimeoutExpired:
                    if time.monotonic() - started >= request.timeout_seconds:
                        stopped = "timeout"
                    elif observed_cost(request.cwd) > request.cap_usd * OVERSHOOT:
                        stopped = "budget_stopped"
                    if stopped:
                        break
        finally:
            if process.poll() is None:
                _stop(process)
    return collect(
        request.cwd,
        exit_code=process.returncode,
        stopped=stopped,
        duration=time.monotonic() - started,
        cap_usd=request.cap_usd,
    )
