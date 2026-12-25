"""Plan and execute a suite: budget guard, resume, one record per scan."""

from __future__ import annotations

import fcntl
import importlib.metadata
import importlib.util
import platform
import random
import secrets
import shutil
import signal
import subprocess
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any

from benchmarks.harness import engine as eng
from benchmarks.harness.common import (
    REPO_ROOT,
    BenchError,
    now_iso,
    out,
    read_json,
    sha256_text,
    write_json,
)
from benchmarks.harness.stack import (
    Stack,
    TargetError,
    docker,
    docker_available,
    docker_info,
    remove_cell,
    shares_loopback,
)
from benchmarks.harness.suite import Suite, Target, load_suite


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Sequence


# Outcomes that count as a run of the engine, good or bad.
SCORED = ("completed", "budget_stopped", "timeout", "incomplete")
# Outcomes where another attempt is legitimate: the engine never really ran.
RETRYABLE = ("engine_error", "target_error", "interrupted")
MAX_ATTEMPTS = 3


def git_state() -> dict[str, Any]:
    def git(*args: str) -> str:
        done = subprocess.run(  # noqa: S603
            ["git", *args],  # noqa: S607
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        return done.stdout.strip() if done.returncode == 0 else ""

    status = git("status", "--porcelain", "--untracked-files=all")
    return {
        "commit": git("rev-parse", "HEAD"),
        "dirty": bool(status),
        # Tells two different sets of local edits apart when a run is resumed.
        "changes": sha256_text(status + git("diff", "HEAD")) if status else None,
    }


def tool_version() -> str:
    try:
        return importlib.metadata.version("ai-raider-agent")
    except importlib.metadata.PackageNotFoundError:
        return "unknown"


def engine_origin_ok() -> bool:
    """The installed engine is this checkout, so the recorded commit is true."""
    spec = importlib.util.find_spec("airaider")
    return bool(spec and spec.origin and Path(spec.origin).is_relative_to(REPO_ROOT))


def cell_id(target_id: str, repeat: int) -> str:
    return f"{target_id}.r{repeat}"


def build_plan(
    suite: Suite,
    *,
    targets: Sequence[Target],
    repeats: int,
    scan_mode: str,
    mode: str,
    hints: str,
    model: str | None,
    budget_usd: float,
    cap_usd: float | None,
    timeout_minutes: int | None,
    seed: int,
) -> dict[str, Any]:
    """Everything that defines a run. Stored once and never changed afterwards."""
    if mode == "white-box" and any(t.source_dir is None for t in targets):
        raise BenchError(f"suite {suite.name} has no source code for a white-box run")
    if hints == "description" and any(t.hint is None for t in targets):
        raise BenchError(f"suite {suite.name} has no challenge descriptions")
    cells = []
    for repeat in range(1, repeats + 1):
        # Whole repeats finish first, each in its own order, so a stopped run
        # still has complete repeats and no target is always scanned last.
        order = list(targets)
        random.Random(f"{seed}:{repeat}").shuffle(order)  # noqa: S311
        cells += [
            {
                "id": cell_id(t.id, repeat),
                "target": t.id,
                "repeat": repeat,
                "cap_usd": cap_usd or suite.cap(t),
                "timeout_minutes": timeout_minutes or suite.timeout(t),
            }
            for t in order
        ]
    stored = eng.read_user_settings() if suite.engine != "stub" else {}
    return {
        "schema": 1,
        "suite": suite.name,
        "suite_digest": suite.digest,
        "suite_pin": suite.pin,
        "kind": suite.kind,
        "engine": suite.engine,
        "mode": mode,
        "hints": hints,
        "scan_mode": scan_mode,
        "repeats": repeats,
        "seed": seed,
        "budget_usd": budget_usd,
        "settings": eng.effective_settings(model, stored) if suite.engine != "stub" else {},
        "instruction": (eng.FLAG_INSTRUCTION if suite.kind == "flag" else eng.FINDINGS_INSTRUCTION),
        "tool_version": tool_version(),
        "git": git_state(),
        "cells": cells,
    }


def worst_case(plan: dict[str, Any]) -> dict[str, float]:
    caps = sum(c["cap_usd"] for c in plan["cells"]) * eng.OVERSHOOT
    return {
        "sum_of_caps_usd": caps,
        "usd": min(caps, plan["budget_usd"]),
        "hours": sum(c["timeout_minutes"] for c in plan["cells"]) / 60,
    }


class RunStore:
    """Files of one benchmark run. A cell file is the only truth about its cell."""

    def __init__(self, root: Path) -> None:
        self.root = root

    @property
    def plan(self) -> dict[str, Any]:
        data = read_json(self.root / "plan.json")
        if not isinstance(data, dict) or data.get("schema") != 1:
            raise BenchError(f"{self.root} is not a benchmark run directory")
        return data

    def create(self, plan: dict[str, Any]) -> None:
        if (self.root / "plan.json").exists():
            raise BenchError(f"{self.root} already holds a run; use --resume to continue it")
        write_json(self.root / "plan.json", plan)

    def cell(self, cell: str) -> dict[str, Any]:
        path = self.root / "cells" / cell / "cell.json"
        return read_json(path) if path.exists() else {"id": cell, "attempts": []}

    def save_cell(self, record: dict[str, Any]) -> None:
        write_json(self.root / "cells" / record["id"] / "cell.json", record)

    def attempt_dir(self, cell: str, number: int) -> Path:
        return self.root / "cells" / cell / f"attempt-{number}"

    def spent(self) -> float:
        attempts = (a for c in self.plan["cells"] for a in self.cell(c["id"])["attempts"])
        return float(sum(a["cost_usd"] for a in attempts))

    @contextmanager
    def lock(self) -> Iterator[None]:
        self.root.mkdir(parents=True, exist_ok=True)
        with (self.root / ".lock").open("w") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise BenchError(f"another process is running {self.root}") from exc
            yield


def close_interrupted(store: RunStore) -> None:
    """Settle attempts a crash left open. Their money was spent, so it counts.

    A killed harness can leave the target and the engine's sandbox behind. They go
    first, so an engine that is still alive cannot keep working unwatched.
    """
    for cell in store.plan["cells"]:
        record = store.cell(cell["id"])
        for attempt in record["attempts"]:
            if attempt["status"] != "running":
                continue
            work = store.attempt_dir(cell["id"], attempt["number"]) / "work"
            remove_cell(attempt["uid"])
            cost, assumed = eng.settled_cost(work, cell["cap_usd"])
            attempt.update(
                status="interrupted",
                cost_usd=cost,
                cost_is_assumed=assumed,
                error="the harness stopped during this scan",
                finished=now_iso(),
            )
            store.save_cell(record)


def needs_run(record: dict[str, Any]) -> bool:
    attempts = record["attempts"]
    if not attempts:
        return True
    if any(a["status"] in SCORED for a in attempts):
        return False
    return len(attempts) < MAX_ATTEMPTS and attempts[-1]["status"] in RETRYABLE


def check_unchanged(plan: dict[str, Any], suite: Suite) -> None:
    """A resumed run must measure the same thing as before."""
    now = {
        "suite_digest": suite.digest,
        "tool_version": tool_version(),
        "git": git_state(),
    }
    if plan["engine"] != "stub":
        now["settings"] = eng.effective_settings(
            plan["settings"].get("AIRAIDER_LLM"), eng.read_user_settings()
        )
    changed = [k for k, v in now.items() if plan[k] != v]
    if changed:
        raise BenchError(
            f"cannot resume: {', '.join(changed)} changed since the run started. "
            "Restore it or start a new run.",
        )


def check_spend(plan: dict[str, Any], yes_spend: float | None, spent: float) -> None:
    if plan["engine"] == "stub":
        return
    needed = min(worst_case(plan)["sum_of_caps_usd"], plan["budget_usd"])
    if yes_spend is None:
        raise BenchError(
            f"this run calls a paid model and may cost up to ${needed:.2f} "
            f"(${spent:.2f} already spent). Confirm with --yes-spend {needed:.2f}",
        )
    if yes_spend + 0.005 < needed:
        raise BenchError(
            f"--yes-spend {yes_spend:.2f} is below the possible cost of ${needed:.2f}. "
            "Confirm the full amount or lower --budget.",
        )


def check_metered(store: RunStore) -> None:
    """Resuming must not buy one more unmetered scan each time."""
    for cell in store.plan["cells"]:
        if any(a.get("unmetered") for a in store.cell(cell["id"])["attempts"]):
            raise BenchError(
                "an earlier scan of this run used tokens but reported no cost, so the budget "
                "cannot be enforced. Pass --allow-unmetered to continue without a budget.",
            )


def check_paid_engine(plan: dict[str, Any], *, allow_unmetered: bool) -> None:
    model = plan["settings"].get("AIRAIDER_LLM")
    if not model:
        raise BenchError("no model configured; pass --model or set AIRAIDER_LLM")
    if not engine_origin_ok():
        raise BenchError("the installed airaider package is not this checkout; run uv sync")
    if not allow_unmetered and eng.is_subscription_model(model):
        raise BenchError(
            f"{model} runs on a subscription and reports no cost, so no budget can be "
            "enforced. Pass --allow-unmetered to accept that.",
        )


def forbidden_terms(suite: Suite, target: Target, flag: str | None) -> list[str]:
    terms = [target.id, target.name, suite.title, flag or ""]
    if target.ground_truth:
        terms += [text for e in target.ground_truth.entries for text in (e.id, e.title)]
    return [t for t in terms if t]


def _scan_target(
    plan: dict[str, Any],
    suite: Suite,
    target: Target,
    cell: dict[str, Any],
    attempt: dict[str, Any],
    directory: Path,
    *,
    loopback: bool,
) -> None:
    flag = f"FLAG{{{secrets.token_hex(32)}}}" if suite.kind == "flag" else None
    work = directory / "work"
    work.mkdir(parents=True)
    source = target.source_dir if plan["mode"] == "white-box" else None
    instruction = plan["instruction"]
    if plan["hints"] == "description":
        instruction = f"{instruction} Context: {target.hint}"
    with (
        eng.staged_source(source, flag) as staged,
        Stack(target, attempt["uid"], directory, flag=flag) as stack,
    ):
        attempt["images"] = stack.images
        request = eng.ScanRequest(
            engine=plan["engine"],
            addresses=tuple(stack.addresses(loopback=loopback)),
            instruction=instruction,
            scan_mode=plan["scan_mode"],
            cap_usd=cell["cap_usd"],
            timeout_seconds=cell["timeout_minutes"] * 60,
            cwd=work,
            cell=attempt["uid"],
            model=plan["settings"].get("AIRAIDER_LLM"),
            source_dir=staged,
            sandbox_network=None if loopback else stack.network_name(),
            stub_args=("--stub-repeat", str(cell["repeat"])) if plan["engine"] == "stub" else (),
        )
        eng.assert_no_leak(request, forbidden_terms(suite, target, flag))
        attempt["scan_started"] = now_iso()
        result = eng.run_scan(request, directory / "engine.log")
        # Recorded before the teardown, which may fail: the money is spent either way.
        attempt.update(
            status=result.status,
            exit_code=result.exit_code,
            duration_seconds=round(result.duration_seconds, 1),
            cost_usd=result.cost_usd,
            cost_is_assumed=result.cost_is_assumed,
            tokens=result.tokens,
            models=result.models,
            unmetered=result.unmetered,
            run_dir=str(result.run_dir.relative_to(directory)) if result.run_dir else None,
            error=result.error,
            # Random for every scan and useless afterwards; kept so scoring can be repeated.
            flag=flag,
        )


def run_cell(
    store: RunStore, plan: dict[str, Any], suite: Suite, cell: dict[str, Any], *, loopback: bool
) -> dict[str, Any]:
    target = next(t for t in suite.targets if t.id == cell["target"])
    record = store.cell(cell["id"])
    attempt: dict[str, Any] = {
        "number": len(record["attempts"]) + 1,
        "uid": secrets.token_hex(6),
        "status": "running",
        "started": now_iso(),
        "cost_usd": 0.0,
        "duration_seconds": 0.0,
    }
    record["attempts"].append(attempt)
    store.save_cell(record)
    directory = store.attempt_dir(cell["id"], attempt["number"])
    shutil.rmtree(directory, ignore_errors=True)
    try:
        _scan_target(plan, suite, target, cell, attempt, directory, loopback=loopback)
    except TargetError as exc:
        if attempt["status"] != "running":
            raise BenchError(
                f"{cell['id']} was scanned and recorded, but its target could not be removed: "
                f"{exc}. Run the cleanup command, then --resume.",
            ) from exc
        attempt.update(status="target_error", error=str(exc))
    except BaseException as exc:
        if attempt["status"] == "running":
            cost, assumed = eng.settled_cost(directory / "work", cell["cap_usd"])
            attempt.update(
                status="interrupted",
                cost_usd=cost,
                cost_is_assumed=assumed,
                error=type(exc).__name__,
            )
        raise
    finally:
        attempt["finished"] = now_iso()
        store.save_cell(record)
    return attempt


@contextmanager
def _sigterm_as_interrupt() -> Iterator[None]:
    """Let SIGTERM unwind the stack, so targets are torn down like on Ctrl-C."""

    def handler(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt

    previous = signal.signal(signal.SIGTERM, handler)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


def sandbox_image(plan: dict[str, Any]) -> dict[str, Any] | None:
    if plan["engine"] == "stub":
        return None
    from airaider.config.settings import RuntimeSettings  # noqa: PLC0415 - paid runs only

    name = plan["settings"].get("AIRAIDER_IMAGE") or RuntimeSettings().image
    try:
        image_id = docker("image", "inspect", name, "--format", "{{.Id}}")
    except TargetError as exc:
        raise BenchError(f"the engine's sandbox image {name} is not available: {exc}") from exc
    return {"name": name, "id": image_id}


def execute(
    store: RunStore,
    *,
    yes_spend: float | None,
    allow_unmetered: bool = False,
    on_cell: Callable[[dict[str, Any], dict[str, Any]], None] | None = None,
) -> str:
    """Run every open cell. Returns ``finished``, ``budget`` or ``open``."""
    plan = store.plan
    suite = load_suite(plan["suite"])
    check_unchanged(plan, suite)
    check_spend(plan, yes_spend, store.spent())
    if plan["engine"] != "stub":
        check_paid_engine(plan, allow_unmetered=allow_unmetered)
        if not allow_unmetered:
            check_metered(store)
    # Retries can cost more than one attempt per scan, so the confirmed amount is a
    # limit of its own and not only a question at the start.
    limit = min(plan["budget_usd"], (yes_spend or 0.0) + 0.005)
    if not docker_available():
        raise BenchError("the Docker daemon is not reachable; start Docker and run again")
    info = docker_info()
    loopback = shares_loopback(info["os"])
    with store.lock(), _sigterm_as_interrupt():
        close_interrupted(store)
        write_json(
            store.root / "host.json",
            {
                "docker": info,
                "system": platform.system(),
                "machine": platform.machine(),
                "sandbox_image": sandbox_image(plan),
                "target_access": ("loopback" if loopback else "shared-network"),
            },
        )
        for index, cell in enumerate(plan["cells"], 1):
            if not needs_run(store.cell(cell["id"])):
                continue
            spent = store.spent()
            if plan["engine"] != "stub" and (
                spent + cell["cap_usd"] * eng.OVERSHOOT > limit + 1e-9
            ):
                out(f"stopping: ${spent:.2f} spent, the next scan could pass ${limit:.2f}")
                return "budget"
            out(f"[{index}/{len(plan['cells'])}] {cell['id']} (${spent:.2f} spent)")
            attempt = run_cell(store, plan, suite, cell, loopback=loopback)
            out(
                f"    {attempt['status']} in {attempt['duration_seconds']:.0f}s, "
                f"${attempt['cost_usd']:.4f}"
                + (f" - {attempt['error'][:300]}" if attempt.get("error") else "")
            )
            if on_cell:
                on_cell(cell, attempt)
            if attempt.get("unmetered") and plan["engine"] != "stub" and not allow_unmetered:
                raise BenchError(
                    "the engine used tokens but reported no cost, so the budget cannot be "
                    "enforced; stopped. Pass --allow-unmetered to continue without a budget.",
                )
        open_cells = [c for c in plan["cells"] if needs_run(store.cell(c["id"]))]
    return "open" if open_cells else "finished"
