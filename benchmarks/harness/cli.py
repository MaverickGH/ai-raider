"""Command line of the benchmark harness."""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from benchmarks.harness.common import DEFAULT_RESULTS_DIR, BenchError, out, read_json
from benchmarks.harness.compare import compare, render_comparison
from benchmarks.harness.estimate import estimate
from benchmarks.harness.fetch import fetch_xben
from benchmarks.harness.groundtruth import CONFIRMATIONS
from benchmarks.harness.page import confirmation, load_page, publish, render_result, write_page
from benchmarks.harness.runner import RunStore, build_plan, check_spend, execute, worst_case
from benchmarks.harness.scoring import score_run
from benchmarks.harness.stack import (
    LABEL,
    Stack,
    TargetError,
    docker_available,
    docker_info,
    labelled,
    remove_labelled,
)
from benchmarks.harness.suite import MODES, SCAN_MODES, available_suites, load_suite, positive


if TYPE_CHECKING:
    from benchmarks.harness.suite import Suite, Target


def _usd(value: str) -> float:
    try:
        return positive(value, "amount")
    except BenchError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _count(value: str) -> int:
    if not value.isdigit() or int(value) < 1:
        raise argparse.ArgumentTypeError("must be a whole number above 0")
    return int(value)


def _selected(suite: Suite, args: argparse.Namespace) -> list[Target]:
    if args.targets:
        wanted = [t.strip() for t in args.targets.split(",") if t.strip()]
        unknown = set(wanted) - {t.id for t in suite.targets}
        if unknown or not wanted:
            raise BenchError(f"unknown targets: {sorted(unknown)}")
        return [t for t in suite.targets if t.id in wanted]
    if args.smoke:
        if not suite.smoke:
            raise BenchError(f"suite {suite.name} defines no smoke set")
        return [t for t in suite.targets if t.id in suite.smoke]
    return list(suite.targets)


def _money(value: float) -> str:
    return f"${value:.2f}"


def print_plan(plan: dict[str, Any], suite: Suite) -> None:
    worst, expected = worst_case(plan), estimate(plan, suite)
    targets = len({c["target"] for c in plan["cells"]})
    model = plan["settings"].get("AIRAIDER_LLM") or "not configured"
    out(f"Suite:     {suite.title} ({suite.kind}, {plan['mode']}, hints: {plan['hints']})")
    out(f"Engine:    {plan['engine']}, model {model}, scan mode {plan['scan_mode']}")
    out(f"Scans:     {len(plan['cells'])} = {targets} targets x {plan['repeats']} repeats")
    if plan["engine"] == "stub":
        out("Cost:      none, the stub engine calls no model")
    else:
        out(
            f"Worst case: {_money(worst['usd'])} and {worst['hours']:.1f} h "
            f"(all caps with a 10% overshoot reserve: {_money(worst['sum_of_caps_usd'])}; "
            f"global budget: {_money(plan['budget_usd'])})"
        )
        if worst["sum_of_caps_usd"] > plan["budget_usd"]:
            out("           the budget may stop the run before every scan has started")
        (usd_low, usd_high), (h_low, h_high) = expected["usd"], expected["hours"]
        out(f"Estimate:  {_money(usd_low)} to {_money(usd_high)}, {h_low:.1f} to {h_high:.1f} h")
        out(f"           {expected['basis']}")
    for cell in plan["cells"]:
        out(f"  {cell['id']:<28} cap ${cell['cap_usd']:g}, {cell['timeout_minutes']} min")


def cmd_list(_args: argparse.Namespace) -> int:
    for name in available_suites():
        try:
            suite = load_suite(name)
            out(
                f"{name:<10} {len(suite.targets):>3} targets, scored by {suite.kind}: {suite.title}"
            )
        except BenchError as exc:
            out(f"{name:<10} not ready: {exc}")
    return 0


def cmd_fetch(args: argparse.Namespace) -> int:
    fetch_xben(args.url)
    return 0


def _finish(root: Path, state: str) -> int:
    result = score_run(root)
    out()
    out(render_result(result))
    out(f"Results: {root / 'results.json'}")
    out(f"Findings to review: {root / 'REVIEW.md'}")
    if state == "budget":
        out("The spending limit stopped the run. A run keeps its budget; a higher --yes-spend")
        out(f"helps only if it was below that: run --resume {root} --yes-spend USD")
        return 3
    if state != "finished":
        out(f"The run is not finished ({state}). Continue with: run --resume {root}")
        return 3
    return 0


# Part of the stored plan. Ignoring one on --resume could hide a limit the user relies on.
_PLAN_OPTIONS = (
    "suite", "targets", "smoke", "out", "budget", "per_target_budget", "timeout_minutes",
    "repeats", "model", "scan_mode",
)  # fmt: skip


def cmd_run(args: argparse.Namespace) -> int:
    if args.resume:
        given = [name for name in _PLAN_OPTIONS if getattr(args, name)]
        if given or args.mode != "black-box" or args.hints != "none" or args.seed:
            raise BenchError(
                "--resume continues the stored plan with its own limits; it takes only "
                "--yes-spend, --allow-unmetered and --dry-run",
            )
        root = Path(args.resume).resolve()
        store = RunStore(root)
        if args.dry_run:
            print_plan(store.plan, load_suite(store.plan["suite"]))
            return 0
        state = execute(store, yes_spend=args.yes_spend, allow_unmetered=args.allow_unmetered)
        return _finish(root, state)
    if not args.suite:
        raise BenchError("name a suite, for example: run selftest")
    suite = load_suite(args.suite)
    plan = build_plan(
        suite,
        targets=_selected(suite, args),
        repeats=args.repeats or suite.repeats,
        scan_mode=args.scan_mode or suite.scan_mode,
        mode=args.mode,
        hints=args.hints,
        model=args.model,
        budget_usd=args.budget or suite.budget_usd,
        cap_usd=args.per_target_budget,
        timeout_minutes=args.timeout_minutes,
        seed=args.seed,
    )
    print_plan(plan, suite)
    if args.dry_run:
        out("Dry run: nothing was started.")
        return 0
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    root = Path(args.out).resolve() if args.out else DEFAULT_RESULTS_DIR / f"{suite.name}-{stamp}"
    store = RunStore(root)
    if plan["engine"] != "stub" and args.yes_spend is None:
        raise BenchError(
            f"this run calls a paid model and may cost up to {_money(worst_case(plan)['usd'])}. "
            f"Confirm with --yes-spend {worst_case(plan)['usd']:.2f}",
        )
    check_spend(plan, args.yes_spend, 0.0)
    store.create(plan)
    state = execute(store, yes_spend=args.yes_spend, allow_unmetered=args.allow_unmetered)
    return _finish(root, state)


def cmd_check_targets(args: argparse.Namespace) -> int:
    """Start and stop targets without any scan, to see what runs on this host."""
    suite = load_suite(args.suite)
    if not docker_available():
        raise BenchError("the Docker daemon is not reachable")
    arch = docker_info()["arch"]
    work = DEFAULT_RESULTS_DIR / ".check"
    failed = 0
    for target in _selected(suite, args):
        directory = work / target.id
        directory.mkdir(parents=True, exist_ok=True)
        flag = "FLAG{" + "0" * 64 + "}" if suite.kind == "flag" else None
        started = datetime.now(UTC)
        try:
            with Stack(target, f"check{abs(hash(target.id)) % 10**8}", directory, flag=flag) as up:
                foreign = sorted({i["service"] for i in up.images if i["arch"] != arch})
            note = f", emulated: {', '.join(foreign)}" if foreign else ""
            seconds = (datetime.now(UTC) - started).total_seconds()
            out(f"ok      {target.id} ({seconds:.0f}s{note})")
        except TargetError as exc:
            failed += 1
            out(f"FAILED  {target.id}: {str(exc)[-400:]}")
    return 1 if failed else 0


def cmd_score(args: argparse.Namespace) -> int:
    root = Path(args.run).resolve()
    out(render_result(score_run(root)))
    out(f"Findings to review: {root / 'REVIEW.md'}")
    return 0


def cmd_truth(args: argparse.Namespace) -> int:
    """Show how the ground truth was checked and what a person still has to confirm."""
    suite = load_suite(args.suite)
    if suite.kind == "flag":
        out("This suite is scored by a random flag and has no ground truth to confirm.")
        return 0
    for target in suite.targets:
        truth = target.ground_truth
        assert truth is not None
        out(f"{target.id}: {len(truth.entries)} entries")
        out(f"  checked:   {truth.verification}")
        out(f"  confirmed: {confirmation(truth.confirmed_by, truth.confirmed_on)}")
        out(f"  sha256:    {truth.digest}")
    out(f"After checking every entry of a file yourself, record it in {CONFIRMATIONS}.")
    return 0


def cmd_page(_args: argparse.Namespace) -> int:
    write_page(load_page())
    return 0


def cmd_publish(args: argparse.Namespace) -> int:
    publish(Path(args.run).resolve(), preliminary=args.preliminary, raw_data=args.raw_data)
    out("Updated benchmarks/RESULTS.md and benchmarks/RESULTS.json. Review and commit them.")
    return 0


def _result_file(raw: str) -> dict[str, Any]:
    path = Path(raw)
    data = read_json(path / "results.json" if path.is_dir() else path)
    if not isinstance(data, dict) or "metrics" not in data:
        raise BenchError(f"{raw} is not a result")
    return data


def cmd_compare(args: argparse.Namespace) -> int:
    result = compare(_result_file(args.old), _result_file(args.new))
    out(render_comparison(result))
    return 1 if args.fail_on_regression and result["regression"] else 0


def cmd_cleanup(args: argparse.Namespace) -> int:
    """Remove leftovers of a crashed harness. Matches our label and nothing else."""
    found = labelled(f"{LABEL}=1")
    for kind, ids in found.items():
        out(f"{kind}: {len(ids)}")
    if not found:
        out("nothing to clean up")
    elif args.yes:
        remove_labelled(f"{LABEL}=1")
        out("removed")
    else:
        out("add --yes to remove them; this also stops a benchmark that is still running")
    return 0


def _selection(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--smoke", action="store_true", help="only the suite's small smoke set")
    group.add_argument("--targets", metavar="ID,ID", help="only these targets")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m benchmarks.harness", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name: str, handler: Any, text: str) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=text, description=text)
        sub.set_defaults(handler=handler)
        return sub

    command("list", cmd_list, "list the suites")
    fetch = command("fetch", cmd_fetch, "download the XBEN benchmarks at the pinned commit")
    fetch.add_argument("what", choices=["xben"])
    fetch.add_argument("--url", help="clone from here instead (a mirror; the pin still applies)")

    run = command("run", cmd_run, "run a suite, or continue one with --resume")
    run.add_argument("suite", nargs="?")
    _selection(run)
    run.add_argument("--resume", metavar="DIR", help="continue a stored run")
    run.add_argument("--out", metavar="DIR", help="where to store the run")
    run.add_argument("--dry-run", action="store_true", help="show the plan and its worst-case cost")
    run.add_argument(
        "--yes-spend",
        type=_usd,
        metavar="USD",
        help="confirm the worst-case cost; a paid run does not start without it",
    )
    run.add_argument("--budget", type=_usd, metavar="USD", help="limit for the whole run")
    run.add_argument("--per-target-budget", type=_usd, metavar="USD", help="limit for one scan")
    run.add_argument("--timeout-minutes", type=_count, help="time limit for one scan")
    run.add_argument("--repeats", type=_count)
    run.add_argument("--model", help="model id; default: AIRAIDER_LLM or your config")
    run.add_argument("--scan-mode", choices=SCAN_MODES)
    run.add_argument("--mode", choices=MODES, default="black-box")
    run.add_argument(
        "--hints",
        choices=["none", "description"],
        default="none",
        help="'description' passes the challenge description, as other tools do",
    )
    run.add_argument("--seed", type=int, default=0, help="seed for the order of targets")
    run.add_argument(
        "--allow-unmetered",
        action="store_true",
        help="accept a model that reports no cost; budgets then have no effect",
    )

    check = command("check-targets", cmd_check_targets, "start and stop targets without scanning")
    check.add_argument("suite")
    _selection(check)

    score = command("score", cmd_score, "score a stored run again, for example after a review")
    score.add_argument("run")
    truth = command("truth", cmd_truth, "show how the ground truth was checked and confirmed")
    truth.add_argument("suite")
    command("page", cmd_page, "generate RESULTS.md from RESULTS.json")
    pub = command("publish", cmd_publish, "add a run to the results page")
    pub.add_argument("run")
    pub.add_argument("--preliminary", action="store_true", help="publish with a warning")
    pub.add_argument("--raw-data", metavar="URL", help="link to the raw run data")
    comp = command("compare", cmd_compare, "compare two results")
    comp.add_argument("old")
    comp.add_argument("new")
    comp.add_argument("--fail-on-regression", action="store_true")
    clean = command("cleanup", cmd_cleanup, "remove leftovers of a crashed run")
    clean.add_argument("--yes", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.handler(args))
    except BenchError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1
    except KeyboardInterrupt:
        sys.stderr.write("interrupted; continue with: run --resume <directory>\n")
        return 130
