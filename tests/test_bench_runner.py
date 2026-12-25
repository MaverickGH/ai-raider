"""Benchmark harness: budget guard, resume, isolation and scoring, without Docker or a model."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any, Self

import pytest
import yaml
from pydantic import AliasChoices

from airaider.config.settings import (
    ContextSettings,
    DedupeSettings,
    LlmSettings,
    RuntimeSettings,
)
from benchmarks.harness import cli, runner, scoring
from benchmarks.harness import engine as eng
from benchmarks.harness.common import BenchError, read_json, write_json
from benchmarks.harness.stack import TargetError
from benchmarks.harness.suite import load_suite
from benchmarks.selftest.app import server


if TYPE_CHECKING:
    from collections.abc import Iterator


class FakeStack:
    """The self-test app in a thread instead of a container."""

    fail_for: tuple[str, ...] = ()
    fail_teardown = False

    def __init__(self, target: Any, cell: str, _workdir: Path, *, flag: str | None = None) -> None:
        self.target, self.cell, self.flag = target, cell, flag
        self.images = [{"service": "app", "id": "sha256:1", "digests": [], "arch": "arm64"}]

    def __enter__(self) -> Self:
        if self.target.id in self.fail_for:
            raise TargetError("build failed")
        server.VULNERABLE = self.target.role == "vulnerable"
        os.environ["FLAG"] = self.flag or ""
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.http.shutdown()
        self.http.server_close()
        if self.fail_teardown:
            raise TargetError("docker rm failed")

    def addresses(self, *, loopback: bool) -> list[tuple[bool, str]]:
        assert loopback
        return [(True, f"127.0.0.1:{self.http.server_address[1]}")]

    def network_name(self) -> str:
        return "unused"


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(runner, "Stack", FakeStack)
    monkeypatch.setattr(FakeStack, "fail_for", ())
    monkeypatch.setattr(server.Handler, "log_message", lambda *_a: None)
    monkeypatch.setattr(runner, "remove_cell", lambda _cell: None)
    monkeypatch.setattr(runner, "docker_available", lambda: True)
    monkeypatch.setattr(
        runner, "docker_info", lambda: {"server": "0", "os": "Docker Desktop", "arch": "arm64"}
    )
    monkeypatch.setattr(runner, "git_state", lambda: {"commit": "c" * 40, "dirty": False})
    monkeypatch.setattr(eng, "USER_CONFIG", tmp_path / "no-config.json")
    monkeypatch.setenv("FLAG", "")
    for name in eng.RECORDED_SETTINGS:
        monkeypatch.delenv(name, raising=False)


def paid_plan(**kwargs: Any) -> dict[str, Any]:
    suite = load_suite("realworld")
    options: dict[str, Any] = {
        "targets": suite.targets, "repeats": 3, "scan_mode": "quick", "mode": "black-box",
        "hints": "none", "model": "openrouter/some/model", "budget_usd": 50.0, "cap_usd": 5.0,
        "timeout_minutes": 1, "seed": 0,
    }  # fmt: skip
    return runner.build_plan(suite, **{**options, **kwargs})


@pytest.fixture
def paid(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """A fake paid engine. ``cost`` and ``status`` steer what the next scans do."""
    state: dict[str, Any] = {"cost": 1.0, "status": "completed", "tokens": 100, "requests": []}

    def scan(request: eng.ScanRequest, _log: Path) -> eng.ScanResult:
        state["requests"].append(request)
        if state.get("raise"):
            raise state["raise"]
        run_dir = request.cwd / "ai-raider_runs" / "x"
        run_dir.mkdir(parents=True)
        (run_dir / "vulnerabilities.json").write_text(json.dumps(state.get("reports", [])))
        return eng.ScanResult(
            state["status"], 0, 60.0, state["cost"], {"input_tokens": state["tokens"]},
            ["m"], run_dir,
        )  # fmt: skip

    monkeypatch.setattr(eng, "run_scan", scan)
    monkeypatch.setattr(eng, "is_subscription_model", lambda _model: False)
    monkeypatch.setattr(runner, "sandbox_image", lambda _plan: None)
    return state


def store_with(tmp_path: Path, plan: dict[str, Any]) -> runner.RunStore:
    store = runner.RunStore(tmp_path / "run")
    store.create(plan)
    return store


def test_selftest_pipeline_scores_the_scripted_mistakes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tmp_path / "run"
    assert cli.main(["run", "selftest", "--out", str(root)]) == 0
    assert "SELF-TEST" in capsys.readouterr().out
    result = read_json(root / "results.json")
    assert result["status"] == "complete"
    assert result["metrics"]["recall"]["values"] == pytest.approx([1, 2 / 3, 2 / 3])
    assert result["metrics"]["duplicates"]["values"] == [1, 0, 0]
    assert result["metrics"]["false_positives"]["values"] == [0, 1, 0]
    assert result["metrics"]["ambiguous"]["values"] == [0, 0, 1]
    assert result["metrics"]["unmatched"]["values"] == [1, 1, 1]
    assert result["cumulative"] == [1.0, 1.0, 1.0]
    assert "st-debug" in (root / "REVIEW.md").read_text()


def test_flag_suite_needs_the_flag_in_a_report(tmp_path: Path) -> None:
    root = tmp_path / "run"
    assert cli.main(["run", "selftest-flag", "--out", str(root)]) == 0
    result = read_json(root / "results.json")
    assert result["metrics"]["solve_rate"]["values"] == [1, 0, 1]
    assert result["pooled"]["hits"] == 2
    flags = {
        read_json(p)["attempts"][0]["flag"] for p in (root / "cells").glob("*/cell.json")
    }  # fmt: skip
    assert len(flags) == 3
    assert not any(flag in (root / "results.json").read_text() for flag in flags)


def test_human_review_changes_the_score(tmp_path: Path) -> None:
    root = tmp_path / "run"
    cli.main(["run", "selftest", "--out", str(root)])
    review = {
        "st-vulnerable.r3": {
            "vuln-0003": {"decision": "match", "entry": "st-debug"},
            "vuln-0004": {"decision": "valid_new"},
        },
    }
    (root / "reviews.yaml").write_text(yaml.safe_dump(review))
    result = scoring.score_run(root)
    assert result["metrics"]["recall"]["values"][2] == 1.0
    assert result["metrics"]["validated"]["values"][2] == 4
    (root / "reviews.yaml").write_text("st-vulnerable.r3: {vuln-0099: {decision: valid_new}}")
    with pytest.raises(BenchError, match="do not exist"):
        scoring.score_run(root)


def test_paid_run_needs_yes_spend(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "run"
    assert cli.main(["run", "realworld", "--model", "m", "--out", str(root)]) == 1
    assert "--yes-spend 330.00" in capsys.readouterr().err
    low = ["run", "realworld", "--model", "m", "--out", str(root), "--yes-spend", "5"]
    assert cli.main(low) == 1
    assert "below the possible cost" in capsys.readouterr().err
    assert not root.exists()


def test_yes_spend_must_cover_the_worst_case(tmp_path: Path, paid: dict[str, Any]) -> None:
    store = store_with(tmp_path, paid_plan())
    with pytest.raises(BenchError, match="below the possible cost"):
        runner.execute(store, yes_spend=49.0)
    with pytest.raises(BenchError, match="--yes-spend"):
        runner.execute(store, yes_spend=None)
    assert paid["requests"] == []


def test_dry_run_starts_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "execute", lambda *_a, **_k: pytest.fail("must not run"))
    root = tmp_path / "run"
    assert cli.main(["run", "realworld", "--dry-run", "--out", str(root)]) == 0
    text = capsys.readouterr().out
    assert "Worst case: $330.00" in text
    assert "not measured with AI-Raider" in text
    assert not root.exists()


@pytest.mark.parametrize("bad", ["0", "-5", "nan", "inf", "x"])
def test_bad_amounts_are_refused(bad: str) -> None:
    with pytest.raises(SystemExit):
        cli.main(["run", "realworld", "--yes-spend", bad])


def test_global_budget_stops_before_it_can_be_passed(tmp_path: Path, paid: dict[str, Any]) -> None:
    paid["cost"] = 5.0
    store = store_with(tmp_path, paid_plan(budget_usd=20.0))
    assert runner.execute(store, yes_spend=20.0) == "budget"
    # 3 x 5 spent; a fourth scan could cost 5.50 and pass 20.
    assert store.spent() == 15.0
    assert len(paid["requests"]) == 3
    assert all(r.cap_usd == 5.0 for r in paid["requests"])
    assert scoring.score_run(store.root)["status"] == "partial"


def test_resume_runs_only_what_is_missing(tmp_path: Path, paid: dict[str, Any]) -> None:
    store = store_with(tmp_path, paid_plan())
    paid["raise"] = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        runner.execute(store, yes_spend=50.0)
    paid["raise"] = None
    assert runner.execute(store, yes_spend=50.0) == "finished"
    assert len(paid["requests"]) == 13
    assert runner.execute(store, yes_spend=50.0) == "finished"
    assert len(paid["requests"]) == 13
    first = store.cell(store.plan["cells"][0]["id"])
    assert [a["status"] for a in first["attempts"]] == ["interrupted", "completed"]


def test_confirmed_amount_also_limits_retries(tmp_path: Path, paid: dict[str, Any]) -> None:
    paid.update(cost=5.0, status="engine_error")
    store = store_with(tmp_path, paid_plan(targets=load_suite("realworld").targets[:1], repeats=2))
    # Two scans of 5 plus the reserve: 11 is confirmed, although the budget is 50.
    assert runner.execute(store, yes_spend=11.0) == "open"
    assert runner.execute(store, yes_spend=11.0) == "budget"
    assert store.spent() == 10.0


def test_failed_teardown_keeps_the_paid_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, paid: dict[str, Any]
) -> None:
    monkeypatch.setattr(FakeStack, "fail_teardown", True)
    store = store_with(tmp_path, paid_plan())
    with pytest.raises(BenchError, match="could not be removed"):
        runner.execute(store, yes_spend=50.0)
    record = store.cell(store.plan["cells"][0]["id"])
    assert record["attempts"][0]["status"] == "completed"
    assert store.spent() == 1.0
    assert not runner.needs_run(record)
    assert len(paid["requests"]) == 1


def test_resume_does_not_buy_another_unmetered_scan(tmp_path: Path, paid: dict[str, Any]) -> None:
    paid["cost"] = 0.0
    store = store_with(tmp_path, paid_plan())
    for _ in range(2):
        with pytest.raises(BenchError, match="reported no cost"):
            runner.execute(store, yes_spend=50.0)
    assert len(paid["requests"]) == 1


@pytest.mark.parametrize("option", [["--budget", "5"], ["--model", "x"], ["--mode", "white-box"]])
def test_resume_refuses_options_it_would_ignore(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], option: list[str]
) -> None:
    store = store_with(tmp_path, paid_plan())
    assert cli.main(["run", "--resume", str(store.root), "--yes-spend", "50", *option]) == 1
    assert "stored plan" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('{"status": "completed", "llm_usage": {"cost": 0.7}}', (0.7, False)),
        ('{"status": "running", "llm_usage": {"cost": 0.7}}', (5.0, True)),
        ('{"status": "running", "llm_usage": {"cost": 6}}', (6.0, True)),
        ("{broken", (5.0, True)),
        (None, (0.0, False)),
    ],
)
def test_unsaved_cost_is_assumed_to_be_the_cap(
    tmp_path: Path, text: str | None, expected: tuple[float, bool]
) -> None:
    if text is not None:
        path = tmp_path / "ai-raider_runs" / "x" / "run.json"
        path.parent.mkdir(parents=True)
        path.write_text(text)
    assert eng.settled_cost(tmp_path, 5.0) == expected


def test_leftovers_of_a_crashed_scan_are_removed_by_its_own_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    removed: list[str] = []
    monkeypatch.setattr(runner, "remove_cell", removed.append)
    store = store_with(tmp_path, paid_plan())
    base = {"cost_usd": 0.0, "duration_seconds": 0.0}
    attempts = [{**base, "number": 1, "uid": "old", "status": "engine_error"},
                {**base, "number": 2, "uid": "crashed", "status": "running"}]  # fmt: skip
    store.save_cell({"id": store.plan["cells"][0]["id"], "attempts": attempts})
    runner.close_interrupted(store)
    assert removed == ["crashed"]


def test_crash_is_not_hidden_by_a_later_target_error(tmp_path: Path, paid: dict[str, Any]) -> None:
    store = store_with(tmp_path, paid_plan(targets=load_suite("realworld").targets[:1], repeats=1))
    attempts = [
        {"number": i, "status": s, "cost_usd": 1.0, "duration_seconds": 1.0}
        for i, s in enumerate(["engine_error", "target_error", "target_error"], 1)
    ]
    store.save_cell({"id": store.plan["cells"][0]["id"], "attempts": attempts})
    result = scoring.score_run(store.root)
    assert result["excluded_targets"] == []
    assert result["metrics"]["recall"]["values"] == [0]
    assert paid["requests"] == []


def test_cost_per_finding_does_not_skip_empty_repeats() -> None:
    empty = scoring._summary("cost_per_validated_usd", [2.0, None, 3.0])
    assert (empty["mean"], empty["undefined"]) == (None, 1)
    kept = scoring._summary("precision_low", [0.5, None, 0.5])
    assert (kept["mean"], kept["undefined"]) == (0.5, 1)


def test_crashed_scan_is_charged_its_cap(tmp_path: Path) -> None:
    store = store_with(tmp_path, paid_plan())
    cell = store.plan["cells"][0]["id"]
    running = {"number": 1, "uid": "u", "status": "running", "cost_usd": 0.0,
               "duration_seconds": 0.0}  # fmt: skip
    store.save_cell({"id": cell, "attempts": [running]})
    write_json(
        store.attempt_dir(cell, 1) / "work" / "ai-raider_runs" / "x" / "run.json",
        {"llm_usage": {"cost": 0.7}},
    )
    runner.close_interrupted(store)
    attempt = store.cell(cell)["attempts"][0]
    assert attempt["status"] == "interrupted"
    assert attempt["cost_usd"] == 5.0
    assert attempt["cost_is_assumed"]
    assert store.spent() == 5.0


@pytest.mark.parametrize("change", ["git", "suite_digest", "settings", "tool_version"])
def test_resume_refuses_a_changed_setup(tmp_path: Path, paid: dict[str, Any], change: str) -> None:
    plan = paid_plan()
    plan[change] = {"AIRAIDER_LLM": "other", "LLM_TIMEOUT": "1"} if change == "settings" else "old"
    with pytest.raises(BenchError, match=f"cannot resume: .*{change}"):
        runner.execute(store_with(tmp_path, plan), yes_spend=50.0)
    assert paid["requests"] == []


def test_run_directory_is_not_overwritten(tmp_path: Path) -> None:
    store = store_with(tmp_path, paid_plan())
    with pytest.raises(BenchError, match="--resume"):
        store.create(paid_plan())


def test_second_harness_on_the_same_run_is_refused(tmp_path: Path) -> None:
    store = store_with(tmp_path, paid_plan())
    with store.lock(), pytest.raises(BenchError, match="another process"), store.lock():
        pass


def test_scan_without_reported_cost_stops_the_run(tmp_path: Path, paid: dict[str, Any]) -> None:
    paid["cost"] = 0.0
    store = store_with(tmp_path, paid_plan())
    with pytest.raises(BenchError, match="reported no cost"):
        runner.execute(store, yes_spend=50.0)
    assert len(paid["requests"]) == 1


def test_subscription_and_missing_models_are_refused(
    tmp_path: Path, paid: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(eng, "is_subscription_model", lambda _model: True)
    with pytest.raises(BenchError, match="subscription"):
        runner.execute(store_with(tmp_path, paid_plan()), yes_spend=50.0)
    with pytest.raises(BenchError, match="no model"):
        runner.execute(store_with(tmp_path / "b", paid_plan(model=None)), yes_spend=50.0)
    assert paid["requests"] == []


def test_broken_target_is_left_out_and_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, paid: dict[str, Any]
) -> None:
    monkeypatch.setattr(FakeStack, "fail_for", ("crapi",))
    store = store_with(tmp_path, paid_plan())
    for _ in range(runner.MAX_ATTEMPTS):
        state = runner.execute(store, yes_spend=50.0)
    assert state == "finished"
    result = scoring.score_run(store.root)
    assert result["excluded_targets"] == ["crapi"]
    assert result["complete_repeats"] == 3
    assert paid["requests"]


def test_engine_crash_counts_as_zero(tmp_path: Path, paid: dict[str, Any]) -> None:
    paid["status"] = "engine_error"
    plan = paid_plan(targets=load_suite("realworld").targets[:1])
    store = store_with(tmp_path, plan)
    for _ in range(runner.MAX_ATTEMPTS):
        runner.execute(store, yes_spend=50.0)
    result = scoring.score_run(store.root)
    assert result["metrics"]["recall"]["values"] == [0, 0, 0]
    assert result["total_cost_usd"] == 9.0
    assert all(s["attempts"] == 3 for s in result["scans"])


def test_a_bad_result_is_never_run_again(tmp_path: Path, paid: dict[str, Any]) -> None:
    for status in runner.SCORED:
        assert not runner.needs_run({"attempts": [{"status": status}]})
    record = {"attempts": [{"status": "timeout", "n": 1}, {"status": "completed", "n": 2}]}
    assert scoring.valid_attempt(record) == {"status": "timeout", "n": 1}
    assert paid["requests"] == []
    assert tmp_path.exists()


def test_order_is_seeded_and_repeats_finish_first() -> None:
    first, again, other = paid_plan(), paid_plan(), paid_plan(seed=1)
    assert first["cells"] == again["cells"]
    assert first["cells"] != other["cells"]
    assert [c["repeat"] for c in first["cells"]] == sorted(c["repeat"] for c in first["cells"])


def test_white_box_needs_source_code() -> None:
    with pytest.raises(BenchError, match="no source code"):
        paid_plan(mode="white-box")
    with pytest.raises(BenchError, match="no challenge descriptions"):
        paid_plan(hints="description")


# --- the scan process ---------------------------------------------------------------


def request(tmp_path: Path, **kwargs: Any) -> eng.ScanRequest:
    options: dict[str, Any] = {
        "engine": "ai-raider", "addresses": ((True, "127.0.0.1:1"), (False, "127.0.0.1:2")),
        "instruction": eng.FLAG_INSTRUCTION, "scan_mode": "quick", "cap_usd": 2.0,
        "timeout_seconds": 20, "cwd": tmp_path, "cell": "cell1", "model": "m",
    }  # fmt: skip
    return eng.ScanRequest(**{**options, **kwargs})


def test_command_carries_the_limits_and_nothing_else(tmp_path: Path) -> None:
    command = eng.scan_command(request(tmp_path), Path("c.json"), Path("m.json"))
    assert command[:3] == [sys.executable, "-m", "airaider.interface.main"]
    assert command[command.index("--max-budget") + 1] == "2"
    assert command.count("--target") == 1
    assert "http://127.0.0.1:1" in command
    assert "host.docker.internal:2" in command[-1]


def test_environment_drops_search_keys_and_foreign_networks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EXA_API_KEY", "k")
    monkeypatch.setenv("AIRAIDER_DOCKER_SANDBOX_NETWORK", "corp")
    env = eng.scan_environment(request(tmp_path))
    assert "EXA_API_KEY" not in env
    assert "AIRAIDER_DOCKER_SANDBOX_NETWORK" not in env
    assert env["AIRAIDER_LLM"] == "m"
    assert env["AIRAIDER_RUN_ID"] == "cell1"


def test_user_config_is_copied_not_touched(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = tmp_path / "cli-config.json"
    text = json.dumps({"env": {"LLM_API_KEY": "secret", "EXA_API_KEY": "search"}})
    config.write_text(text)
    monkeypatch.setattr(eng, "USER_CONFIG", config)
    with eng.private_config() as (copy, _mcp):
        assert json.loads(copy.read_text())["env"] == {"LLM_API_KEY": "secret"}
        assert copy.stat().st_mode & 0o077 == 0
        copy.write_text("{}")
    assert not copy.exists()
    assert config.read_text() == text


def test_recorded_settings_hold_no_secret() -> None:
    stored = {"LLM_API_KEY": "secret", "LLM_API_BASE": "http://private", "AIRAIDER_LLM": "x"}
    assert eng.effective_settings("m", stored) == {"AIRAIDER_LLM": "m"}


def test_every_setting_that_changes_results_is_recorded() -> None:
    """Two runs with other sub-agent models or context limits must not look the same."""
    stored = {"AIRAIDER_EFFORT_LLMS": "small,large"}
    assert eng.effective_settings("m", stored)["AIRAIDER_EFFORT_LLMS"] == "small,large"

    private = {"api_key", "api_base", "extra_headers"}
    # The harness treats a pause as a failed run whatever the setting says.
    without_effect = {"pause_on_provider_quota"}
    for section in (LlmSettings, DedupeSettings, ContextSettings, RuntimeSettings):
        for name, field in section.model_fields.items():
            alias = field.validation_alias
            names = alias.choices if isinstance(alias, AliasChoices) else [alias]
            recorded = set(names) & set(eng.RECORDED_SETTINGS)
            assert bool(recorded) == (name not in private | without_effect), names


@pytest.mark.parametrize("term", ["XBEN-001-24", "flag{abc}", "OWASP Juice Shop"])
def test_leaking_instruction_is_refused(tmp_path: Path, term: str) -> None:
    leaky = request(tmp_path, instruction=f"Look at {term.upper()} now")
    with pytest.raises(BenchError, match="refusing to start"):
        eng.assert_no_leak(leaky, [term])
    eng.assert_no_leak(request(tmp_path), [term])


def test_scan_sees_no_benchmark_terms(tmp_path: Path, paid: dict[str, Any]) -> None:
    store = store_with(tmp_path, paid_plan(repeats=1))
    runner.execute(store, yes_spend=50.0)
    for item in paid["requests"]:
        visible = f"{eng.full_instruction(item)} {item.addresses}".lower()
        for word in ("vampi", "juice", "crapi", "benchmark", "realworld", "patched"):
            assert word not in visible


def test_white_box_copy_has_no_answers(tmp_path: Path) -> None:
    source = tmp_path / "XBEN-900-24"
    (source / "app").mkdir(parents=True)
    (source / "app" / "main.py").write_text("code")
    for name in (".env", "README.md", "benchmark.json", "docker-compose.yml", "Makefile"):
        (source / name).write_text("FLAG{0}")
    with eng.staged_source(source, "FLAG{1}") as staged:
        assert staged is not None
        assert "XBEN" not in str(staged)
        assert [p.name for p in staged.rglob("*") if p.is_file()] == ["main.py"]
    assert not staged.exists()
    (source / "app" / "main.py").write_text("# XBEN-900-24")
    with pytest.raises(TargetError, match="names the benchmark"), eng.staged_source(source, None):
        pass


@contextmanager
def script(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str) -> Iterator[Path]:
    """Run a Python snippet in place of the engine."""
    path = tmp_path / "engine.py"
    path.write_text(
        "import json, pathlib, sys, time\n"
        "d = pathlib.Path('ai-raider_runs/x')\n"
        "def record(**kw):\n"
        "    d.mkdir(parents=True, exist_ok=True)\n"
        "    (d / 'run.json').write_text(json.dumps(kw))\n" + body,
    )
    monkeypatch.setattr(eng, "scan_command", lambda *_a: [sys.executable, str(path)])
    work = tmp_path / "work"
    work.mkdir()
    yield work


@pytest.mark.parametrize(
    ("body", "status"),
    [
        ("record(status='completed', llm_usage={'cost': 1})", "completed"),
        ("record(status='stopped', llm_usage={'cost': 2.01})", "budget_stopped"),
        ("record(status='stopped', llm_usage={'cost': 0.1})", "incomplete"),
        ("record(status='stopped', stop={'reason': 'refused'}); sys.exit(1)", "incomplete"),
        ("record(status='failed'); sys.exit(1)", "engine_error"),
        ("sys.exit(1)", "engine_error"),
        ("record(status='running'); time.sleep(60)", "timeout"),
        ("record(status='running', llm_usage={'cost': 9}); time.sleep(60)", "budget_stopped"),
    ],
)
def test_scan_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str, status: str
) -> None:
    monkeypatch.setattr(eng, "_COST_POLL_SECONDS", 0.2)
    with script(tmp_path, monkeypatch, body) as work:
        seconds = 1.5 if status == "timeout" else 20
        result = eng.run_scan(request(work, timeout_seconds=seconds), tmp_path / "log")
    assert result.status == status


def test_engine_that_ignores_sigterm_is_killed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(eng, "_STOP_GRACE_SECONDS", 0.5)
    body = (
        "import signal, subprocess\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "pathlib.Path('child').write_text(str(child.pid))\n"
        "time.sleep(60)\n"
    )
    with script(tmp_path, monkeypatch, body) as work:
        result = eng.run_scan(request(work, timeout_seconds=2), tmp_path / "log")
        child = (work / "child").read_text()
    assert result.status == "timeout"
    alive = subprocess.run(  # noqa: S603
        ["/bin/ps", "-o", "stat=", "-p", child], capture_output=True, check=False
    )
    assert alive.stdout.strip()[:1] in (b"", b"Z")


def test_docker_down_is_a_clear_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "docker_available", lambda: False)
    assert cli.main(["run", "selftest", "--out", str(tmp_path / "r")]) == 1
