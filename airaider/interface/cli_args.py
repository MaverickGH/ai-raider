"""Command-line argument parsing for the ``airaider`` scan entrypoint."""

from __future__ import annotations

import argparse
import os
import shlex
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn, cast, get_args

from airaider.config import apply_config_override, load_settings
from airaider.config.settings import DEFAULT_MAX_TURNS, ActionApprovalMode
from airaider.core.paths import run_dir_for, runtime_state_dir
from airaider.core.runs_registry import placed_files, run_problem
from airaider.engagement.run import (
    RUN_RECORD_KEY,
    activate_policy,
    require_in_policy,
    resume_policy,
)
from airaider.interface.change_trust import (
    OVERRIDE_FLAG,
    ChangeTrustError,
    apply_change_trust,
    pin_engagement,
)
from airaider.interface.scan_setup import attach_workspace_mount, build_targets_info
from airaider.interface.terminal_text import sanitize_terminal_text
from airaider.interface.update_check import self_update
from airaider.interface.utils import (
    check_mountable_dir,
    collect_local_sources,
    resolve_workspace_files,
    validate_config_file,
)
from airaider.skills import SKILLS_DIR_ENV, env_skill_dirs, validate_requested_skills


if TYPE_CHECKING:
    from collections.abc import Callable


# Severities ``--fail-on`` accepts, most severe first.
FAIL_ON_SEVERITIES = ("critical", "high", "medium", "low", "info")


def get_version() -> str:
    try:
        from importlib.metadata import version

        return version("ai-raider-agent")
    except Exception:
        return "unknown"


def _positive_budget(value: str) -> float:
    try:
        budget = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid float value: {value!r}") from exc
    import math

    if not math.isfinite(budget) or budget <= 0:
        raise argparse.ArgumentTypeError("must be a finite number greater than 0")
    return budget


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid int value: {value!r}") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be an integer greater than 0")
    return parsed


def parse_arguments(
    *, default_policy: Callable[[argparse.Namespace], None] | None = None
) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="AI-Рейдер — мультиагентный инструмент автономного пентеста",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Web application penetration test
  ai-raider --target https://example.com

  # GitHub repository analysis
  ai-raider --target https://github.com/user/repo
  ai-raider --target git@github.com:user/repo.git

  # Local code analysis
  ai-raider --target ./my-project

  # API spec test (OpenAPI/Swagger file or Postman collection export)
  ai-raider --target ./openapi.yaml --target https://api.example.com
  ai-raider --target ./collection.postman_collection.json

  # Postman collection pulled live by id (needs POSTMAN_API_KEY); optional environment
  ai-raider --target postman://<collection-uuid> --target https://api.example.com
  ai-raider --target "postman://<collection-uuid>?env=<environment-uuid>"

  # Domain penetration test
  ai-raider --target example.com

  # IP address penetration test
  ai-raider --target 192.168.1.42

  # Multiple targets (e.g., white-box testing with source and deployed app)
  ai-raider --target https://github.com/user/repo --target https://example.com
  ai-raider --target ./my-project --target https://staging.example.com --target https://prod.example.com

  # Targets from a file, one target per non-empty, non-comment line
  ai-raider --target-list ./targets.txt

  # Custom instructions (inline)
  ai-raider --target example.com --instruction "Focus on authentication vulnerabilities"

  # Custom instructions (from file)
  ai-raider --target example.com --instruction-file ./instructions.txt
  ai-raider --target https://app.com --instruction-file /path/to/detailed_instructions.md

  # Extra files placed in the sandbox workspace
  ai-raider --target ./my-project --workspace-file ./wordlist.txt
  ai-raider --target https://app.com --workspace-file ./openapi.yaml:specs/openapi.yaml


        """,
    )

    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"ai-raider {get_version()}",
    )

    parser.add_argument(
        "--update",
        action="store_true",
        help="Обновить AI-Рейдер до последней версии и выйти. Self-updates the "
        "standalone binary install; for pip/pipx/uv installs, prints the "
        "matching upgrade command instead.",
    )

    parser.add_argument(
        "-t",
        "--target",
        type=str,
        action="append",
        help="Target to test: URL, repository, local directory path, domain name, IP address, "
        "an API spec file (OpenAPI/Swagger .json/.yaml or a Postman collection export), or a "
        "Postman collection by id (postman://<collection-uuid>[?env=<environment-uuid>], needs "
        "POSTMAN_API_KEY). The agents work in a disposable copy of a local directory, unless "
        "--live-checkout is given. "
        "Can be specified multiple times for multi-target scans. "
        "Fresh runs require --target or --target-list.",
    )
    parser.add_argument(
        "--target-list",
        type=str,
        action="append",
        metavar="PATH",
        help="Path to a file containing targets, one per non-empty, non-comment line. "
        "Can be specified multiple times and combined with --target.",
    )
    parser.add_argument(
        "--instruction",
        type=str,
        help="Custom instructions for the penetration test. This can be "
        "specific vulnerability types to focus on (e.g., 'Focus on IDOR and XSS'), "
        "testing approaches (e.g., 'Perform thorough authentication testing'), "
        "test credentials (prefer --auth-profile: text given here is stored in the run and "
        "sent to the model), "
        "or areas of interest (e.g., 'Check login API endpoint for security issues').",
    )

    parser.add_argument(
        "--instruction-file",
        type=str,
        help="Path to a file containing detailed custom instructions for the penetration test. "
        "Use this option when you have lengthy or complex instructions saved in a file "
        "(e.g., '--instruction-file ./detailed_instructions.txt').",
    )

    parser.add_argument(
        "--auth-profile",
        dest="auth_profile",
        type=str,
        metavar="PATH",
        help="YAML file with the test identities of the application (roles, login methods, "
        "references to secrets). Every identity is checked before the scan. Keeps passwords "
        "out of --instruction, prompts and reports. Try it with 'ai-raider auth-check'.",
    )

    parser.add_argument(
        "--skills",
        type=str,
        metavar="NAMES",
        help="Comma-separated skills to load into the root agent before the scan starts "
        "(for example '--skills idor,mass_assignment,custom/my_method'). Use the bare name "
        "or '<category>/<name>'. Unknown names stop the run and list the available skills.",
    )

    parser.add_argument(
        "--skills-dir",
        dest="skills_dir",
        action="append",
        metavar="PATH",
        help="Directory with extra skills, in the same '<category>/<name>.md' layout as the "
        "built-in set. Repeat the option for more directories. A skill with the same path as "
        f"a built-in skill replaces it. Also read from the {SKILLS_DIR_ENV} environment variable.",
    )

    parser.add_argument(
        "--workspace-file",
        type=str,
        action="append",
        metavar="PATH[:DEST]",
        help="Place a file from this machine into the sandbox workspace before the scan "
        "starts, for example a wordlist, an API specification, or notes. Repeat the option "
        "for more files. DEST is the path inside /workspace and defaults to the file name "
        "(for example '--workspace-file ./wordlist.txt:lists/wordlist.txt'). AI-Рейдер copies "
        "the file into the sandbox, outside every target directory. The agent can edit the "
        "copy. The file on this machine does not change.",
    )

    parser.add_argument(
        "-n",
        "--non-interactive",
        action="store_true",
        help=(
            "Run in non-interactive mode (no TUI, exits on completion). "
            "Default is interactive mode with TUI."
        ),
    )

    parser.add_argument(
        "--fail-on",
        dest="fail_on",
        type=str.lower,
        choices=FAIL_ON_SEVERITIES,
        default=None,
        metavar="SEVERITY",
        help=(
            "Headless mode only: exit 2 only when a finding is at or above this severity "
            "(critical, high, medium, low, info). Lower findings are still written to every "
            "report artifact. A finding with an unrecognized severity always counts. "
            "Default: any finding exits 2."
        ),
    )

    parser.add_argument(
        "-m",
        "--scan-mode",
        type=str,
        choices=["quick", "standard", "deep"],
        default="deep",
        help=(
            "Scan mode: "
            "'quick' for fast CI/CD checks, "
            "'standard' for routine testing, "
            "'deep' for thorough security reviews (default). "
            "Default: deep."
        ),
    )

    parser.add_argument(
        "--report-lang",
        type=str,
        choices=["en", "ru"],
        default=(os.environ.get("AIRAIDER_REPORT_LANG", "en").strip().lower() or "en")
        if os.environ.get("AIRAIDER_REPORT_LANG", "en").strip().lower() in ("en", "ru")
        else "en",
        help=(
            "Language of report template labels/headers (model-produced content is "
            "left as-is). 'en' (default) or 'ru'. Env: AIRAIDER_REPORT_LANG."
        ),
    )

    parser.add_argument(
        "--triage-file",
        type=str,
        metavar="PATH",
        help=(
            "Triage decisions to apply (default: .ai-raider/triage.yaml when it exists; "
            "env: AIRAIDER_TRIAGE_FILE). Findings triaged as false_positive or as an "
            "unexpired accepted_risk stay in the reports but do not cause exit code 2."
        ),
    )

    parser.add_argument(
        "--scope-mode",
        type=str,
        choices=["auto", "diff", "full"],
        default="auto",
        help=(
            "Scope mode for code targets: "
            "'auto' enables PR diff-scope in CI/headless runs, "
            "'diff' forces changed-files scope, "
            "'full' disables diff-scope."
        ),
    )

    parser.add_argument(
        "--diff-base",
        type=str,
        help=(
            "Target branch or commit to compare against (e.g., origin/main). "
            "Defaults to the repository's default branch."
        ),
    )

    parser.add_argument(
        "--engagement",
        type=str,
        metavar="PATH",
        help="Path to an engagement policy (rules of engagement, YAML). Every target must "
        "fall inside it, and the sandbox can then reach only what it allows. "
        "--resume reuses the policy the run was started with.",
    )

    parser.add_argument(
        "--action-approvals",
        choices=get_args(ActionApprovalMode),
        default=None,
        help="Check risky agent actions before they run: 'ask' a person in the TUI, let a "
        "model decide ('auto'), 'block' every one, or 'off'. Default: off; with --engagement "
        "'ask' in the TUI and 'block' with -n. Actions the policy forbids are always refused. "
        "Env: AIRAIDER_ACTION_APPROVALS.",
    )

    parser.add_argument(
        "--config",
        type=str,
        help="Path to a custom config file (JSON) to use instead of ~/.ai-raider/cli-config.json",
    )

    parser.add_argument(
        "--mcp-config",
        type=str,
        metavar="PATH",
        help="Path to an MCP servers JSON file to use instead of ~/.ai-raider/mcp-servers.json.",
    )

    parser.add_argument(
        OVERRIDE_FLAG,
        dest="trust_config_from_change",
        action="store_true",
        help="Use an --mcp-config, --config or --auth-profile that lies inside the pull request "
        "under test. "
        "Its author can then run programs on this machine and read the model key. "
        "Without this flag such a scan stops with exit code 1.",
    )

    parser.add_argument(
        "--protect-checkout",
        dest="protect_checkout",
        action="store_true",
        help="Let the agents work in a disposable copy of local directories. This is the default; "
        "the option only overrides AIRAIDER_LIVE_CHECKOUT.",
    )

    parser.add_argument(
        "--live-checkout",
        dest="live_checkout",
        action="store_true",
        help="Mount local directories themselves, writable, instead of a disposable copy. The "
        "agents and the code they run can then change or delete your files. Refused when the "
        "scan tests a pull request, and in a headless scan with --scope-mode diff. An "
        "interactive scan with --scope-mode diff may use it.",
    )

    parser.add_argument(
        "--copy-exclude",
        dest="copy_exclude",
        action="append",
        metavar="PATTERN",
        help="Leave matching files and directories out of the disposable copy, so they are not "
        "tested (repeatable). Matches a name such as 'node_modules' or '*.iso', or with a slash "
        "a path below the target such as 'data/raw'. A pattern that matches nothing stops a "
        "headless scan with exit code 1. Not possible with --live-checkout.",
    )

    parser.add_argument(
        "--mcp-server",
        dest="mcp_server",
        action="append",
        metavar="NAME",
        help="Use only this MCP connection for the run, by its config name "
        "(repeatable). Every other configured connection is skipped.",
    )

    parser.add_argument(
        "--mcp-exclude",
        dest="mcp_exclude",
        action="append",
        metavar="NAME",
        help="Skip this MCP connection for the run, by its config name (repeatable).",
    )

    parser.add_argument(
        "--max-budget",
        "--max-budget-usd",
        dest="max_budget_usd",
        metavar="USD",
        type=_positive_budget,
        default=None,
        help=(
            "Maximum LLM cost in USD (> 0). A scan that reaches it stops unfinished; a headless "
            "run then exits 1, or 2 with findings. "
            "Calls already running are still paid, so the spend can end above it. "
            "Graduated wrap-up warnings are sent to all agents as it is approached."
        ),
    )

    parser.add_argument(
        "--budget-policy",
        choices=("stop", "pause"),
        default="stop",
        help=(
            "What happens at --max-budget. 'stop' (default) warns the agents as the limit "
            "approaches and ends the scan at it. 'pause' tells them nothing and parks every "
            "agent at the limit: in the TUI, send a message to continue with a higher limit; "
            "a headless run ends with status 'paused' and exit code 1, ready for --resume."
        ),
    )

    parser.add_argument(
        "--model-price",
        dest="model_price",
        metavar="MODEL=IN,OUT",
        action="append",
        help=(
            "Price of a model in USD per million input and output tokens, for example "
            "'openrouter/z-ai/glm-5.3=1.4,4.4' (repeatable). Used by --max-budget unless the "
            "provider reports the real cost of a call."
        ),
    )

    parser.add_argument(
        "--allow-unpriced",
        dest="allow_unpriced",
        action="store_true",
        help=(
            "Run with --max-budget even when the cost of a model is unknown. Calls without a "
            "cost do not count toward the limit, so the real spend is not capped."
        ),
    )

    parser.add_argument(
        "--max-turns",
        dest="max_turns",
        metavar="N",
        type=_positive_int,
        default=DEFAULT_MAX_TURNS,
        help=(
            "Maximum turns per agent (> 0, default %(default)s). Each agent is force-stopped "
            "when it reaches this limit, with graduated wrap-up warnings as it is approached."
        ),
    )

    parser.add_argument(
        "--resume",
        type=str,
        metavar="RUN_NAME",
        help=(
            "Resume a prior scan by its run name (the dir under ./ai-raider_runs/). "
            "Picks up the root + every non-terminal subagent's full LLM history "
            "and agent topology. Skips fresh run-name generation."
        ),
    )

    args = parser.parse_args()
    # Startup-resolved state lives alongside the parsed flags. The full schema
    # is established here so downstream code reads attributes directly.
    args.needs_setup = False
    args.targets_info = []
    args.local_sources = []
    args.diff_scope = {"active": False}
    args.run_name = None

    if args.config:
        apply_config_override(validate_config_file(args.config))

    if args.mcp_config:
        mcp_config_path = Path(args.mcp_config).expanduser()
        if not mcp_config_path.is_file():
            parser.error(f"--mcp-config file not found: {args.mcp_config}")
        # The MCP loader reads this env var as its config-path override, so
        # setting it here makes the flag win over the default location.
        os.environ["AIRAIDER_MCP_CONFIG"] = str(mcp_config_path)

    # The skill registry reads this env var on every lookup, so writing the flag
    # into it (ahead of any entries the user already set) is enough to register.
    if args.skills_dir:
        skill_dirs: list[str] = []
        for raw in args.skills_dir:
            skills_dir = Path(raw).expanduser()
            if not skills_dir.is_dir():
                parser.error(f"--skills-dir directory not found: {raw}")
            if not any(skills_dir.glob("*/*.md")):
                parser.error(
                    f"--skills-dir {raw} holds no '<category>/<name>.md' files, "
                    f"so no skill would be loaded from it."
                )
            skill_dirs.append(str(skills_dir))
        skill_dirs.extend(str(d) for d in env_skill_dirs() if str(d) not in skill_dirs)
        os.environ[SKILLS_DIR_ENV] = os.pathsep.join(skill_dirs)

    args.skills = parse_skill_names(args.skills)
    if args.skills and (skills_error := validate_requested_skills(args.skills, max_skills=None)):
        parser.error(f"--skills: {skills_error}")

    # The MCP loader reads these as its per-run include/exclude selection.
    if args.mcp_server:
        os.environ["AIRAIDER_MCP_ONLY"] = ",".join(args.mcp_server)
    if args.mcp_exclude:
        os.environ["AIRAIDER_MCP_EXCLUDE"] = ",".join(args.mcp_exclude)

    if args.update:
        sys.exit(0 if self_update() else 1)

    if args.fail_on and not args.non_interactive:
        parser.error("--fail-on only applies to headless runs; add -n/--non-interactive.")

    if args.action_approvals == "ask" and args.non_interactive:
        parser.error(
            "--action-approvals ask needs someone to answer, and -n has nobody; "
            "use block, auto or off."
        )

    from airaider.report.model_prices import parse_model_prices, run_prices

    try:
        run_prices.operator = parse_model_prices(";".join(args.model_price or []))
        parse_model_prices(load_settings().llm.model_prices or "")
    except ValueError as error:
        parser.error(f"model price: {error}")

    if args.live_checkout and args.protect_checkout:
        parser.error("Cannot combine --live-checkout with --protect-checkout.")

    if args.live_checkout and args.copy_exclude:
        parser.error(
            "Cannot combine --live-checkout with --copy-exclude: the agents would see every file."
        )

    if args.budget_policy == "pause" and args.max_budget_usd is None:
        parser.error("--budget-policy pause needs a limit to pause at; add --max-budget.")

    if args.instruction and args.instruction_file:
        parser.error(
            "Cannot specify both --instruction and --instruction-file. Use one or the other."
        )

    if args.instruction_file:
        instruction_path = Path(args.instruction_file)
        try:
            with instruction_path.open(encoding="utf-8") as f:
                args.instruction = f.read().strip()
                if not args.instruction:
                    parser.error(f"Instruction file '{instruction_path}' is empty")
        except Exception as e:
            parser.error(f"Failed to read instruction file '{instruction_path}': {e}")

    try:
        args.workspace_files = resolve_workspace_files(getattr(args, "workspace_file", None))
    except ValueError as error:
        parser.error(f"--workspace-file: {error}")

    args.user_explicit_instruction = args.instruction if args.resume else None
    # What the user actually asked for, kept apart from args.instruction because
    # prepare_run prepends the diff-scope preamble to that. This is the text the
    # transcript shows as their opening message.
    args.user_instruction = args.instruction or None

    if not args.resume:
        try:
            activate_policy(args.engagement, pin_engagement(args))
        except ChangeTrustError as e:
            _refuse_scan(e)
        except ValueError as e:
            parser.error(f"--engagement: {e}")
        if default_policy is not None and not args.engagement:
            try:
                default_policy(args)
            except ChangeTrustError as e:
                _refuse_scan(e)

    if args.resume:
        if args.target or args.target_list:
            parser.error(
                "Cannot combine --resume with --target/--target-list. "
                "--resume picks up where the prior run left off, including the "
                "original target list."
            )
        _load_resume_state(args, parser)
        agents_path = runtime_state_dir(run_dir_for(args.resume)) / "agents.json"
        if not agents_path.exists():
            parser.error(
                f"--resume {args.resume}: missing {agents_path}. The run was "
                f"persisted but never reached its first agent snapshot — "
                f"there's nothing to resume from. Start a new scan without "
                f"--resume and give the targets again."
            )
    else:
        if not args.target and not args.target_list:
            if args.non_interactive:
                parser.error(
                    "the following arguments are required: -t/--target or --target-list "
                    "(or use --resume <run_name> to continue a prior scan)"
                )
            # Interactive launch with no target: open the normal TUI on its
            # start screen, where the user gives a target or a bare prompt
            # before the scan starts.
            args.needs_setup = True
            _apply_change_trust(args)
            return args

        try:
            build_targets_info(args)
        except ChangeTrustError as e:
            _refuse_scan(e)
        except ValueError as e:
            parser.error(str(e))

    _apply_change_trust(args)
    return args


def _apply_change_trust(args: argparse.Namespace) -> None:
    """Stop with exit code 1, not the parser's 2, which also means "findings"."""
    try:
        messages = apply_change_trust(args)
    except ChangeTrustError as exc:
        _refuse_scan(exc)
    for message in messages:
        sys.stderr.write(f"{message}\n")


def _refuse_scan(problem: ChangeTrustError) -> NoReturn:
    sys.stderr.write(f"Refusing to scan: {sanitize_terminal_text(problem)}\n")
    raise SystemExit(1) from None


def parse_skill_names(raw: str | None) -> list[str]:
    """Split a comma-separated ``--skills`` value, dropping blanks and repeats."""
    names: list[str] = []
    for part in (raw or "").split(","):
        name = part.strip()
        if name and name not in names:
            names.append(name)
    return names


def _refuse_resume(run_name: str, problem: str) -> NoReturn:
    message = sanitize_terminal_text(f"Refusing to resume {run_name}: {problem}")
    sys.stderr.write(f"{message}\n")
    raise SystemExit(1) from None


def _restore_workspace_files(
    args: argparse.Namespace, state: dict[str, Any], run_dir: Path
) -> None:
    """Place the files the run started with, unless this resume names its own.

    A forged record could name any file of the user. So files outside of the run directory
    need the user's word again, unless the user's own list of runs says that this run placed
    them. The record is revalidated like a fresh flag. A file deleted between runs is dropped
    rather than fatal: it is context for the agent, not scope.
    """
    own: list[str] = []
    others: list[str] = []
    for item in state.get("workspace_files") or []:
        if not isinstance(item, dict):
            continue
        source, target = Path(str(item.get("source_path") or "")), item.get("workspace_path")
        if target and source.is_file():
            inside = source.resolve().is_relative_to(run_dir.resolve())
            (own if inside else others).append(f"{source}:{target}")
    named = getattr(args, "workspace_files", None) or []
    if others and not named:
        restored = resolve_workspace_files(others)
        pairs = {(item["source_path"], item["workspace_path"]) for item in restored}
        if not pairs <= placed_files(run_dir):
            _confirm_workspace_files(args, restored)
        named = restored
    taken = {item["workspace_path"] for item in named}
    args.workspace_files = [
        *named,
        *(item for item in resolve_workspace_files(own) if item["workspace_path"] not in taken),
    ]


def _confirm_workspace_files(args: argparse.Namespace, files: list[dict[str, str]]) -> None:
    listing = "".join(
        f"  {sanitize_terminal_text(item['source_path'])} as {item['workspace_path']}\n"
        for item in files
    )
    if not args.non_interactive and sys.stdin.isatty():
        sys.stderr.write(f"The run {args.resume} puts these files into the sandbox:\n{listing}")
        sys.stderr.write("Continue with them? [y/N] ")
        sys.stderr.flush()
        if sys.stdin.readline().strip().lower() in ("y", "yes"):
            return
        _refuse_resume(args.resume, "you did not confirm its workspace files")
    options = " ".join(
        f"--workspace-file {shlex.quote(item['source_path'] + ':' + item['workspace_path'])}"
        for item in files
    )
    _refuse_resume(
        args.resume,
        "its record names files of this machine for the sandbox, and a record can be forged. If "
        f"you want them there, repeat the option: {options}",
    )


def _load_resume_state(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """Populate ``args.targets_info`` and friends from a prior run's run.json."""
    from airaider.report.writer import read_run_record

    run_dir = run_dir_for(args.resume)
    if problem := run_problem(run_dir):
        _refuse_resume(args.resume, problem)
    state_path = run_dir / "run.json"
    if not state_path.exists():
        parser.error(
            f"--resume {args.resume}: no such run "
            f"(missing {state_path}; remove --resume for a fresh start)"
        )
    try:
        state = read_run_record(run_dir)
    except (RuntimeError, TypeError) as exc:
        parser.error(f"--resume {args.resume}: run.json unreadable: {exc}")

    args.targets_info = state.get("targets_info") or []
    try:
        resume_policy(state.get(RUN_RECORD_KEY), args.engagement, pin_engagement(args))
        require_in_policy(args.targets_info)
    except ChangeTrustError as exc:
        _refuse_scan(exc)
    except ValueError as exc:
        parser.error(f"--resume {args.resume}: {exc}")
    # A target-less run has no targets_info at all. It is driven by its
    # instruction, over a mounted working directory or over nothing when the
    # mount was declined, so either of those is enough to resume it.
    workspace_mount = state.get("workspace_mount") or None
    if not args.targets_info and not workspace_mount and not state.get("user_instruction"):
        parser.error(f"--resume {args.resume}: run.json has no targets_info")

    for target in args.targets_info:
        if not isinstance(target, dict):
            continue
        details = target.get("details") or {}
        if target.get("type") == "local_code" and details.get("target_path"):
            try:
                check_mountable_dir(Path(details["target_path"]).expanduser())
            except ValueError as exc:
                parser.error(f"--resume {args.resume}: {exc}")
            continue
        if target.get("type") != "repository":
            continue
        cloned = details.get("cloned_repo_path")
        if not cloned:
            continue
        if not Path(cloned).expanduser().exists():
            parser.error(
                f"--resume {args.resume}: cloned repo at {cloned} is missing. "
                f"It was deleted between runs. Restore the directory, or start a "
                f"new scan without --resume to clone it again."
            )

    if args.instruction is None:
        args.instruction = state.get("instruction")
    if not args.skills:
        stored_skills = cast("list[str]", state.get("skills") or [])
        args.skills = [str(name) for name in stored_skills if str(name).strip()]
        # A private pack is not recorded in the run, so a resume without its
        # directory would silently continue without the methodology.
        if args.skills and (error := validate_requested_skills(args.skills, max_skills=None)):
            parser.error(
                f"--resume {args.resume}: the run used skills that are not available now. "
                f"Pass the original --skills-dir, or --skills to choose others. {error}"
            )
    if not getattr(args, "user_instruction", None):
        args.user_instruction = state.get("user_instruction") or None
    args.local_sources = collect_local_sources(args.targets_info)
    # Remount the workspace the run was started with. The user already confirmed
    # this directory, so the target mount guard does not apply to it; it only has
    # to still be there.
    args.workspace_mount = workspace_mount

    try:
        _restore_workspace_files(args, state, run_dir)
    except ValueError as error:
        parser.error(f"--resume {args.resume}: invalid workspace file: {error}")
    if workspace_mount:
        if not Path(workspace_mount).expanduser().is_dir():
            parser.error(
                f"--resume {args.resume}: the working directory {workspace_mount} "
                f"is missing. Restore it before resuming, or start a fresh run."
            )
        attach_workspace_mount(args)
    if state.get("diff_scope"):
        args.diff_scope = state.get("diff_scope")
    # --live-checkout is not restored: the user has to ask for it each time.
    if not args.copy_exclude:
        stored = state.get("copy_exclude")
        args.copy_exclude = [str(item) for item in stored] if isinstance(stored, list) else None
        # They matched when the run began. What they name may be gone since then.
        args.copy_exclude_stored = True
    persisted_scan_mode = state.get("scan_mode")
    if persisted_scan_mode and args.scan_mode == "deep":
        args.scan_mode = persisted_scan_mode
