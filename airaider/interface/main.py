#!/usr/bin/env python3
"""
AI-Рейдер — интерфейс агента (форк Strix)
"""

import argparse
import asyncio
import contextlib
import functools
import signal
import sys
import threading
import traceback
from collections.abc import Callable
from pathlib import Path
from types import TracebackType
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from airaider.authn.redaction import redact
from airaider.config import codex, load_settings, persist_current
from airaider.core.paths import run_dir_for
from airaider.interface.budget_check import (
    UnpricedModelError,
    check_budget_prices,
    wait_for_reported_costs,
)
from airaider.interface.cli_args import FAIL_ON_SEVERITIES, parse_arguments
from airaider.interface.environment import (
    check_docker_installed,
    pull_docker_image,
    validate_environment,
)
from airaider.interface.interactive import (
    InteractiveSetupUnavailableError,
    run_tui,
)
from airaider.interface.pause_notice import is_paused, pause_notice, stop_notice
from airaider.interface.scan_setup import (
    ModelConnectionError,
    preflight_model_connection,
    prepare_run,
    telemetry_start,
    unenforced_scope_warning,
)
from airaider.interface.terminal_text import sanitize_terminal_text
from airaider.interface.update_check import (
    is_binary_install,
    notify_update,
    prompt_update_if_available,
    restart_after_update,
    start_background_check,
)
from airaider.interface.utils import (
    build_final_stats_text,
)
from airaider.llm.warmup import start_import_warmup, wait_for_import_warmup
from airaider.report.i18n import t
from airaider.report.severity import UNKNOWN, severity_of
from airaider.telemetry import posthog, report_error, scarf, set_scan_phase
from airaider.telemetry.logging import configure_dependency_logging


BEDROCK_MODEL_PREFIX = "bedrock/"
BEDROCK_MISSING_MODULE_ERROR = "No module named 'boto3'"
BEDROCK_EXTRA_HINT = (
    'Bedrock support is optional. Install it with: pipx install "ai-raider-agent[bedrock]"'
)
VERTEX_MODEL_MARKER = "vertex"
VERTEX_MISSING_MODULE_ERROR = "No module named 'google"
VERTEX_EXTRA_HINT = (
    'Vertex AI support is optional. Install it with: pipx install "ai-raider-agent[vertex]"'
)


import logging  # noqa: E402


logger = logging.getLogger(__name__)

_ROOT_SUBCOMMAND_HELP = """
Additional commands:
  ai-raider auth ...           Manage model-subscription sign-in
  ai-raider auth-check ...     Try the test accounts of an --auth-profile file
  ai-raider view [RUN]         View a completed or running scan
  ai-raider findings ...       List findings and record triage decisions
  ai-raider compare OLD NEW    Compare the findings of two runs
  ai-raider retest RUN         Verify the findings of a run again
  ai-raider audit ...          Verify or export the audit log of a run
  ai-raider report ...         Sign, verify or render the report of a run
  ai-raider completions SHELL  Generate zsh, bash, or fish tab completion
"""


def _exception_messages(exc: BaseException) -> tuple[str, ...]:
    messages: list[str] = []
    seen: set[int] = set()
    stack: list[BaseException] = [exc]
    while stack:
        current = stack.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        messages.append(str(current))
        if current.__cause__ is not None:
            stack.append(current.__cause__)
        if current.__context__ is not None:
            stack.append(current.__context__)
    return tuple(messages)


def _provider_import_hint(exc: BaseException, model: str) -> str | None:
    """Return an install hint when *exc* is a missing provider dependency.

    Bedrock and Vertex AI ship as optional extras: Bedrock needs ``boto3`` and
    Vertex AI needs ``google-auth``. When either is absent, litellm may raise an
    ``ImportError``/``ModuleNotFoundError`` directly or wrap it in a connection
    error. Map the missing module back to the matching extra so the user knows
    what to install. Returns ``None`` for any unrelated error.
    """
    model_name = model.lower()
    messages = _exception_messages(exc)
    if any(
        BEDROCK_MISSING_MODULE_ERROR in message for message in messages
    ) and model_name.startswith(BEDROCK_MODEL_PREFIX):
        return BEDROCK_EXTRA_HINT
    if (
        any(VERTEX_MISSING_MODULE_ERROR in message for message in messages)
        and VERTEX_MODEL_MARKER in model_name
    ):
        return VERTEX_EXTRA_HINT
    return None


def _subscription_error_hint(exc: BaseException) -> str | None:
    """Return an actionable hint for a known ChatGPT-subscription error, or None."""
    if not codex.subscription_model(load_settings().llm.model):
        return None
    joined = " ".join(_exception_messages(exc)).lower()
    if "not supported when using codex with a chatgpt account" in joined:
        return (
            "This model isn't available on your ChatGPT subscription. "
            "Set AIRAIDER_LLM to a model your plan includes (e.g. chatgpt/gpt-5.4)."
        )
    if (
        "error code: 401" in joined
        or "http 401" in joined
        or "unauthorized" in joined
        or "invalid_grant" in joined
    ):
        return (
            "Your ChatGPT sign-in has expired or was revoked. Sign in again:\n"
            "  ai-raider auth login chatgpt"
        )
    return None


async def warm_up_llm(show_model_warning: bool = True) -> None:
    from agents.models.interface import ModelTracing

    from airaider.config.models import (
        RECOMMENDED_MODEL_NAMES,
        configure_sdk_model_defaults,
        is_known_openai_bare_model,
        is_recommended_or_frontier_model,
    )
    from airaider.core.inputs import make_model_settings

    console = Console()
    logger.info("Warming up LLM connection")

    raw_model = ""
    try:
        settings = load_settings()
        configure_sdk_model_defaults(settings)
        llm = settings.llm
        raw_model = (llm.model or "").strip()
        if (
            raw_model
            and "/" not in raw_model
            and not is_known_openai_bare_model(raw_model)
            and not llm.api_base
        ):
            warn_text = Text()
            warn_text.append("UNKNOWN MODEL NAME", style="bold yellow")
            warn_text.append("\n\n", style="white")
            warn_text.append(f"'{raw_model}'", style="bold cyan")
            warn_text.append(
                " is not a known OpenAI model. Bare names route to OpenAI by default.\n"
                "If you meant a non-OpenAI provider, use the '",
                style="white",
            )
            warn_text.append("<provider>/<model>", style="bold cyan")
            warn_text.append(
                "' form, e.g. 'anthropic/claude-opus-4-7', 'deepseek/deepseek-v4-pro'.",
                style="white",
            )
            console.print(
                Panel(
                    warn_text,
                    title="[bold white]AI-Рейдер",
                    title_align="left",
                    border_style="yellow",
                    padding=(1, 2),
                ),
            )
            sys.exit(1)

        if show_model_warning and raw_model and not is_recommended_or_frontier_model(raw_model):
            warn_text = Text()
            warn_text.append("MODEL QUALITY WARNING", style="bold yellow")
            warn_text.append("\n\n", style="white")
            warn_text.append(f"'{raw_model}'", style="bold cyan")
            warn_text.append(
                " is not a recommended frontier model for AI-Рейдер.\n"
                "Security scans work best with:\n",
                style="white",
            )
            for recommended_model in RECOMMENDED_MODEL_NAMES:
                warn_text.append(f"• {recommended_model}\n", style="bold cyan")
            warn_text.append(
                "\nYou can continue, but weaker models may miss vulnerabilities "
                "or produce lower-quality findings.",
                style="white",
            )
            console.print(
                Panel(
                    warn_text,
                    title="[bold white]AI-Рейдер",
                    title_align="left",
                    border_style="yellow",
                    padding=(1, 2),
                ),
            )

        await preflight_model_connection(raw_model, settings=settings)
        logger.info("LLM warm-up succeeded for model %s", (llm.model or "").strip())

        if settings.dedupe.model:
            from airaider.report.dedupe import resolve_dedupe_model

            dedupe_model = settings.dedupe.model.strip()
            raw_model = dedupe_model
            deduper = resolve_dedupe_model(settings.dedupe, dedupe_model)
            # A dedicated dedupe model may route to another provider, which must
            # never receive the main endpoint's headers; it has its own
            # DEDUPE_LLM_EXTRA_HEADERS.
            deduper_settings = make_model_settings(
                None,
                model_name=dedupe_model,
                request_timeout=llm.timeout,
                prompt_cache=False,
                extra_headers=settings.dedupe.extra_headers,
                has_tools=False,
            )
            await asyncio.wait_for(
                deduper.get_response(
                    system_instructions="You are a helpful assistant.",
                    input="Reply with just 'OK'.",
                    model_settings=deduper_settings,
                    tools=[],
                    output_schema=None,
                    handoffs=[],
                    tracing=ModelTracing.DISABLED,
                    previous_response_id=None,
                    conversation_id=None,
                    prompt=None,
                ),
                timeout=llm.timeout,
            )
            await wait_for_reported_costs([dedupe_model])
            logger.info("LLM warm-up succeeded for dedupe model %s", dedupe_model)

    except ModelConnectionError:
        logger.debug("Model route warm-up failed", exc_info=True)
        raise
    except Exception as exc:
        logger.debug("LLM warm-up failed", exc_info=True)
        raise ModelConnectionError(raw_model, exc) from exc


def _authentication_text(record: dict[str, Any]) -> Text:
    """Why a finished scan is still not a clean one: test identities that did not work."""
    from airaider.report.authentication import (
        gap_lines,
        is_incomplete,
        problem_lines,
        warning_texts,
    )

    text = Text()
    if is_incomplete(record):
        text.append(t("auth_incomplete"), style="bold #eab308")
        text.append(f"\n{t('auth_incomplete_text')}")
    for title, lines in (
        ("", problem_lines(record)),
        (t("auth_gaps_title"), gap_lines(record)),
        (t("auth_same_title"), warning_texts(record)),
    ):
        if lines and title:
            text.append(f"{chr(10) if text.plain else ''}{title}:")
        for line in lines:
            text.append(f"\n- {sanitize_terminal_text(redact(line))}")
    return text


def display_completion_message(args: argparse.Namespace, results_path: Path) -> None:
    from airaider.report.state import get_global_report_state

    console = Console()
    report_state = get_global_report_state()

    scan_completed = False
    if report_state:
        scan_completed = report_state.run_record.get("status") == "completed"
    paused = bool(report_state and is_paused(report_state.run_record))

    completion_text = Text()
    if scan_completed:
        completion_text.append("Penetration test completed", style="bold #22c55e")
    elif paused and report_state:
        completion_text.append("SCAN PAUSED", style="bold #eab308")
        completion_text.append(f"\n\n{pause_notice(args, report_state.run_record)}")
    else:
        completion_text.append("SESSION ENDED", style="bold #eab308")
        if report_state and (notice := stop_notice(report_state.run_record)):
            completion_text.append(f"\n\n{notice}")

    warnings = _authentication_text(report_state.run_record if report_state else {})
    if warnings.plain:
        completion_text.append("\n\n")
        completion_text.append_text(warnings)

    target_text = Text()
    target_text.append("Target", style="dim")
    target_text.append("  ")
    if len(args.targets_info) == 1:
        target_text.append(args.targets_info[0]["original"], style="bold white")
    else:
        target_text.append(f"{len(args.targets_info)} targets", style="bold white")
        for target_info in args.targets_info:
            target_text.append("\n        ")
            target_text.append(target_info["original"], style="white")

    stats_text = build_final_stats_text(report_state)

    panel_parts: list[Text | str] = [completion_text, "\n\n", target_text]

    if stats_text.plain:
        panel_parts.extend(["\n", stats_text])

    results_text = Text()
    results_text.append("\n")
    results_text.append("Output", style="dim")
    results_text.append("  ")
    results_text.append(str(results_path), style="#60a5fa")
    panel_parts.extend(["\n", results_text])

    view_text = Text()
    view_text.append("\n")
    view_text.append("View", style="dim")
    view_text.append("    ")
    view_text.append(f"ai-raider view {args.run_name}", style="#22c55e")
    panel_parts.extend(["\n", view_text])

    if not scan_completed and not paused:
        resume_text = Text()
        resume_text.append("\n")
        resume_text.append("Resume", style="dim")
        resume_text.append("  ")
        resume_text.append(f"ai-raider --resume {args.run_name}", style="#22c55e")
        panel_parts.extend(["\n", resume_text])

    panel_content = Text.assemble(*panel_parts)

    border_style = "#22c55e" if scan_completed and not warnings.plain else "#eab308"

    panel = Panel(
        panel_content,
        title="[bold white]AI-Рейдер",
        title_align="left",
        border_style=border_style,
        padding=(1, 2),
    )

    console.print("\n")
    console.print(panel)
    console.print()
    console.print("[dim]AI-Рейдер · автономный AI-пентест · только по разрешённым целям[/]")
    console.print()
    if not args.non_interactive:
        notify_update(console)


def findings_fail_build(reports: list[dict[str, Any]], fail_on: str | None) -> bool:
    """Whether headless findings should exit 2 under the ``--fail-on`` threshold.

    With no threshold any finding fails. Otherwise a finding fails when its
    severity is at or above the threshold. A severity outside the known scale
    fails too, so a gate never passes on a value it cannot rank. ``none`` is a
    known level below ``info`` and only fails without a threshold.
    """
    if not reports:
        return False
    if fail_on is None:
        return True
    threshold = FAIL_ON_SEVERITIES.index(fail_on)
    for report in reports:
        if str(report.get("severity") or "").strip().lower() == "none":
            continue
        severity = severity_of(report)
        if severity == UNKNOWN:
            return True
        if FAIL_ON_SEVERITIES.index(severity) <= threshold:
            return True
    return False


def _print_error_panel(title: str, message: str) -> None:
    console = Console()
    error_text = Text()
    error_text.append(title, style="bold red")
    error_text.append("\n\n", style="white")
    error_text.append(message, style="white")
    panel = Panel(
        error_text,
        title="[bold white]AI-Рейдер",
        title_align="left",
        border_style="red",
        padding=(1, 2),
    )
    console.print("\n")
    console.print(panel)
    console.print()


def _print_model_connection_error(exc: BaseException, model_name: str) -> None:
    console = Console()
    error_text = Text()
    sub_hint = _subscription_error_hint(exc)
    if sub_hint is not None:
        border_style = "yellow"
        error_text.append("MODEL NOT AVAILABLE ON SUBSCRIPTION", style="bold yellow")
        error_text.append("\n\n", style="white")
        error_text.append(f"{sub_hint}\n", style="white")
        error_text.append(f"\nDetails: {exc}", style="dim white")
    else:
        border_style = "red"
        error_text.append("LLM CONNECTION FAILED", style="bold red")
        error_text.append("\n\n", style="white")
        error_text.append("Could not establish connection to the language model.\n", style="white")
        error_text.append("Please check your configuration and try again.\n", style="white")
        hint = _provider_import_hint(exc, model_name)
        if hint is not None:
            error_text.append(f"\n{hint}\n", style="bold yellow")
        error_text.append(f"\nError: {exc}", style="dim white")

    panel = Panel(
        error_text,
        title="[bold white]AI-Рейдер",
        title_align="left",
        border_style=border_style,
        padding=(1, 2),
    )
    console.print("\n")
    console.print(panel)
    console.print()


def _finish_step(step: Callable[[], list[str]]) -> None:
    """Run one step after the scan. A problem in it must not change how the scan ended."""
    try:
        messages = step()
    except Exception as exc:
        logger.exception("a step after the scan failed")
        messages = [redact(f"WARNING: a step after the scan failed: {exc}")]
    for message in messages:
        # The terminal may be closed by now.
        with contextlib.suppress(OSError, ValueError):
            Console().print(message, markup=False, highlight=False, soft_wrap=True)


def _print_masked_traceback(
    kind: type[BaseException], exc: BaseException, trace: TracebackType | None
) -> None:
    """The last output of a crash. A provider's error can quote what an agent sent."""
    sys.stderr.write(redact("".join(traceback.format_exception(kind, exc, trace))))


def _stop_on_signals() -> None:
    """End in an orderly way when the terminal closes, so that the disposable copy is deleted."""

    def stop(_number: int, _frame: object) -> None:
        for name in signals:
            # One is enough; another one would interrupt the cleanup.
            signal.signal(name, signal.SIG_IGN)
        sys.exit(1)

    signals = [
        number
        for name in ("SIGTERM", "SIGHUP")
        if (number := getattr(signal, name, None)) is not None
        # As under nohup.
        and signal.getsignal(number) != signal.SIG_IGN
    ]
    if threading.current_thread() is threading.main_thread():
        for number in signals:
            signal.signal(number, stop)


def _bootstrap_scan(args: argparse.Namespace) -> None:
    """Warm up the model and prepare the run for a non-interactive scan.

    Interactive launches skip this: the model preflight and run preparation
    happen inside the TUI so the interface paints immediately instead of
    waiting on a model round trip.
    """
    set_scan_phase("preflight")
    try:
        asyncio.run(warm_up_llm(show_model_warning=True))
    except ModelConnectionError as exc:
        report_error("model_connection_failed", exc)
        _print_model_connection_error(exc, exc.model_name)
        sys.exit(1)
    try:
        for note in check_budget_prices(args):
            Console().print(note, markup=False)
    except UnpricedModelError as exc:
        report_error("budget_not_enforceable")
        _print_error_panel("BUDGET CANNOT BE ENFORCED", str(exc))
        sys.exit(1)
    persist_current()
    try:
        prepare_run(args)
        if getattr(args, "retest_session", None) is not None:
            from airaider.interface.retest_cli import begin_retest

            begin_retest(args)
    except ValueError as e:
        report_error("scan_preparation_failed", e)
        _print_error_panel("SCAN PREPARATION FAILED", str(e))
        sys.exit(1)
    telemetry_start(args)


def warn_unenforced_scope(targets_info: list[dict[str, Any]]) -> None:
    if warning := unenforced_scope_warning(targets_info):
        Console(stderr=True).print(warning, style="yellow", markup=False, soft_wrap=True)


def _load_triage(args: argparse.Namespace) -> None:
    """Load triage decisions before anything runs; a bad file stops the scan."""
    from airaider.interface.triage_guard import load_configured_triage
    from airaider.report.triage import TriageError

    try:
        load_configured_triage(args)
    except TriageError as exc:
        _print_error_panel("TRIAGE FILE NOT USABLE", str(exc))
        sys.exit(1)


def _scan_exit_code(report_state: Any, fail_on: str | None = None) -> int:
    """Exit code of a headless scan that ended without an error.

    1 when network enforcement was lost, whatever else happened: the targets were out of
    reach, so neither the findings nor their absence describe them. Otherwise
    2 when a finding fails the build, 3 when a retest left a verdict open, 1 when the
    scan did not finish for any reason, a test identity did not work or the approval judge
    failed, 0 only for a finished scan; the first that applies wins. Triage decides which
    findings count at all, and ``--fail-on`` then asks how severe they are.
    A withdrawn report is no longer among the findings, so it never counts.
    """
    from airaider.engagement.restrictions import unjudged_actions
    from airaider.engagement.run import enforcement_was_lost
    from airaider.interface.retest_cli import EXIT_INCONCLUSIVE
    from airaider.report.authentication import is_incomplete
    from airaider.report.lifecycle import (
        active_triage,
        findings_counting_for_exit,
        proves_absence,
    )
    from airaider.report.retest import VERDICT_INCONCLUSIVE, active_retest

    if enforcement_was_lost(report_state.run_record):
        return 1
    triage = active_triage()
    # Only a completed run can prove a fix, so a paused retest leaves its claims open.
    completed = proves_absence(report_state.run_record)
    retest = active_retest(report_state.run_name)
    counting = findings_counting_for_exit(list(report_state.vulnerability_reports), triage)
    if retest is not None:
        reproduced = retest.still_vulnerable(completed=completed)
        counting += findings_counting_for_exit(reproduced, triage)
    if findings_fail_build(counting, fail_on):
        return 2
    if retest is not None and any(
        result["verdict"] == VERDICT_INCONCLUSIVE for result in retest.results(completed=completed)
    ):
        return EXIT_INCONCLUSIVE
    # An unfinished scan must never look like a clean one, whatever its status is called,
    # nor a finished one that lost its login or could not check its actions. Actions that a rule
    # or the judge stopped are what the tester asked for, so they do not fail the scan.
    faulty = is_incomplete(report_state.run_record) or unjudged_actions(report_state.run_record)
    return 0 if completed and not faulty else 1


def main() -> None:
    configure_dependency_logging()

    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

    if len(sys.argv) == 2 and sys.argv[1] in ("-h", "--help"):
        try:
            parse_arguments()
        except SystemExit as exc:
            Console().print(_ROOT_SUBCOMMAND_HELP.strip(), markup=False)
            raise SystemExit(exc.code) from None

    # `ai-raider view [<run>]` is a viewer-only subcommand, dispatched before the
    # scan argument parser (which requires a target) and before any scan setup.
    if len(sys.argv) > 1 and sys.argv[1] == "view":
        from airaider.interface.viewer.cli import run_view

        run_view(sys.argv[2:])
        return

    # `ai-raider auth …` manages model-subscription sign-in and exits; it needs no
    # target, Docker, or scan setup.
    if len(sys.argv) > 1 and sys.argv[1] == "auth":
        from airaider.interface.auth_cli import run_auth

        sys.exit(run_auth(sys.argv[2:]))

    # `ai-raider auth-check` logs in to the application under test, not to a model.
    if len(sys.argv) > 1 and sys.argv[1] == "auth-check":
        from airaider.authn.cli import run_auth_check

        sys.exit(run_auth_check(sys.argv[2:]))

    # `ai-raider findings` and `ai-raider compare` only read and annotate finished runs.
    if len(sys.argv) > 1 and sys.argv[1] in ("findings", "compare"):
        from airaider.interface.findings_cli import run_compare, run_findings

        command = run_findings if sys.argv[1] == "findings" else run_compare
        sys.exit(command(sys.argv[2:]))

    # `ai-raider audit` only reads the audit log of a run.
    if len(sys.argv) > 1 and sys.argv[1] == "audit":
        from airaider.interface.audit_cli import run_audit

        sys.exit(run_audit(sys.argv[2:]))

    if len(sys.argv) > 1 and sys.argv[1] == "report":
        from airaider.interface.report_cli import run_report

        sys.exit(run_report(sys.argv[2:]))

    # Generate native shell completion scripts before scan argument parsing.
    if len(sys.argv) > 1 and sys.argv[1] in ("completion", "completions"):
        from airaider.interface.completions import run_completions

        sys.exit(run_completions(sys.argv[2:]))

    start_import_warmup()

    if len(sys.argv) > 1 and sys.argv[1] == "retest":
        # A retest is a scan whose arguments come from an earlier run.
        from airaider.interface.retest_cli import parse_retest_arguments

        args = parse_retest_arguments(sys.argv[2:])
    else:
        args = parse_arguments()

    _load_triage(args)

    from airaider.report.i18n import set_report_lang

    set_report_lang(getattr(args, "report_lang", "en"))
    warn_unenforced_scope(args.targets_info)

    start_background_check()
    if not args.non_interactive and prompt_update_if_available(Console()):
        if is_binary_install() and sys.platform != "win32":
            restart_after_update()
        sys.exit(0)

    check_docker_installed()
    pull_docker_image()
    validate_environment()

    # Everything below imports the scan engine; do not race the warm-up thread.
    wait_for_import_warmup()

    from airaider.interface.retest_cli import activate_retest

    activate_retest(args)

    from airaider.authn.run import activate_auth

    # From here on the scan knows secrets.
    sys.excepthook = _print_masked_traceback
    activate_auth(args)

    if getattr(args, "retest_login_failed", None):
        from airaider.interface.retest_cli import EXIT_INCONCLUSIVE, record_untested

        record_untested(args)
        sys.exit(EXIT_INCONCLUSIVE)

    _stop_on_signals()
    if args.non_interactive:
        _bootstrap_scan(args)

    from airaider.interface.checkout_copy import finish_checkout_copies
    from airaider.interface.live_checkout import check_live_checkout, check_runs_dir
    from airaider.report.state import get_global_report_state

    exit_reason = "user_exit"
    try:
        if args.non_interactive:
            from airaider.interface.cli import run_cli

            asyncio.run(run_cli(args))
            # Headless runs have no user to quit: the agent either finished
            # (already beaconed as finished_by_tool) or stopped on its own.
            exit_reason = "agent_stopped"
        else:
            asyncio.run(run_tui(args))
    except InteractiveSetupUnavailableError as exc:
        exit_reason = "error"
        report_error("interactive_setup_unavailable", exc)
        _print_error_panel("INTERACTIVE SETUP UNAVAILABLE", str(exc))
        sys.exit(1)
    except KeyboardInterrupt:
        exit_reason = "interrupted"
    except Exception as exc:
        exit_reason = "error"
        report_error("unhandled_exception", exc)
        raise
    finally:
        # The sandbox is gone by now, so its copy of the checkout can be read and removed.
        with contextlib.suppress(KeyboardInterrupt):
            for step in (
                finish_checkout_copies,
                check_live_checkout,
                functools.partial(check_runs_dir, args.run_name),
            ):
                _finish_step(step)
        report_state = get_global_report_state()
        if report_state:
            status = {"interrupted": "interrupted", "error": "failed"}.get(
                exit_reason,
                "stopped",
            )
            report_state.cleanup(status=status)
            if (
                args.non_interactive
                and exit_reason == "error"
                and (notice := stop_notice(report_state.run_record))
            ):
                Console().print(notice, markup=False, highlight=False)
            # Best-effort beacons on the way out. They reach the network, so a
            # second Ctrl-C lands here; abandon them rather than trading a clean
            # exit for a traceback.
            with contextlib.suppress(KeyboardInterrupt, Exception):
                posthog.end(report_state, exit_reason=exit_reason)
                scarf.end(report_state, exit_reason=exit_reason)

    if not args.run_name:
        # Setup mode where the user quit before starting a scan: nothing ran.
        notify_update(Console())
        return

    results_path = run_dir_for(args.run_name)

    display_completion_message(args, results_path)

    if args.non_interactive:
        report_state = get_global_report_state()
        if report_state and (exit_code := _scan_exit_code(report_state, args.fail_on)):
            sys.exit(exit_code)


if __name__ == "__main__":
    main()
