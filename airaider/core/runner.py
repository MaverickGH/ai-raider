"""Top-level AiRaider scan runner."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import functools
import io
import json
import logging
import uuid
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agents import RunConfig
from agents.exceptions import MaxTurnsExceeded
from agents.sandbox import SandboxRunConfig
from openai import RateLimitError

from airaider.agents.factory import build_airaider_agent, make_child_factory
from airaider.agents.prompt import render_system_prompt
from airaider.audit import RUN_RECORD_KEY as AUDIT_RUN_RECORD_KEY
from airaider.audit import AuditLog, AuditLogError, set_active_audit_log, set_redactor
from airaider.audit.log import AUDIT_LOG_VERSION
from airaider.authn import active_auth
from airaider.authn.redaction import redact, redact_data
from airaider.authn.run import attach_sandbox, detach_sandbox
from airaider.config import load_settings
from airaider.config.models import (
    AiRaiderProvider,
    configure_sdk_model_defaults,
    resolve_effort_models,
    supports_strict_tool_schemas,
    uses_chat_completions_tool_schema,
)
from airaider.config.settings import DEFAULT_MAX_TURNS
from airaider.core.action_approvals import (
    ActionApprovalGuard,
    build_execution_facts,
    resolve_mode,
)
from airaider.core.agents import AgentCoordinator, BudgetPolicy
from airaider.core.execution import (
    respawn_subagents,
    run_agent_loop,
)
from airaider.core.execution import (
    spawn_child_agent as start_child_agent,
)
from airaider.core.hooks import (
    LLM_MODEL_KEY,
    BudgetExceededError,
    ReportUsageHooks,
    recomputed_budget_flags,
)
from airaider.core.inputs import (
    build_root_task,
    build_scan_targets,
    build_scope_context,
    make_model_settings,
    not_tested_note,
)
from airaider.core.paths import run_dir_for, runtime_state_dir
from airaider.core.pause import PauseReason, ScanPausedError, run_until_paused
from airaider.core.run_files import make_dir, pin_runs_dir, read_text
from airaider.core.sessions import open_agent_session
from airaider.core.untrusted import run_marker, set_untrusted_marker
from airaider.engagement import (
    EnforcementLostError,
    TestingWindowClosedError,
    get_active_policy,
)
from airaider.engagement.restrictions import (
    HELD_BACK_KEY,
    UNJUDGED_KEY,
    HeldBack,
    unjudged_actions,
)
from airaider.engagement.run import require_in_policy, run_under_policy
from airaider.engagement.targets import target_hosts
from airaider.report.state import get_global_report_state
from airaider.report.writer import read_run_record
from airaider.runtime import session_manager
from airaider.telemetry import set_scan_phase
from airaider.telemetry.logging import set_scan_id, setup_scan_logging
from airaider.tools.output_store import (
    WORKSPACE_SPILL_DIR,
    configure_spill_writer,
)


if TYPE_CHECKING:
    from agents.memory import SQLiteSession
    from agents.result import RunResultBase

    from airaider.authn.sandbox import SandboxAuth
    from airaider.config.settings import ActionApprovalMode
    from airaider.core.action_approvals import ApprovalEventSink
    from airaider.engagement import EngagementPolicy
    from airaider.runtime.status import StatusSink
    from airaider.tools.mcp import (
        ConnectedMcpServer,
        McpConnectionRequest,
        McpRegistry,
        SupervisedMcpSession,
    )


logger = logging.getLogger(__name__)

StreamEventSink = Callable[[str, Any], None]

# Receives the run's MCP connection roster as a list of non-secret status dicts
# ({"name", "provider", "tool_count", "dead"}), once when the connections are
# established and again each time a connection transitions to dead. An interface
# can persist it, render it, or forward it on as connection status. Kept as a
# snapshot of the whole roster (not a per-
# connection delta) so every call carries a consistent, current picture.
McpStatusSink = Callable[[list[dict[str, Any]]], None]


def _mcp_roster_payload(registry: McpRegistry) -> list[dict[str, Any]]:
    """The run's MCP roster as non-secret status dicts (name/provider/tool_count/dead)."""
    return [
        {
            "name": status.name,
            "provider": status.provider,
            "tool_count": status.tool_count,
            "dead": status.dead,
        }
        for status in registry.statuses()
    ]


def _mcp_startup_summary(connections: list[ConnectedMcpServer]) -> str:
    """One user-facing line summarizing the MCP servers that connected."""
    server_count = len(connections)
    tool_count = sum(c.tool_count for c in connections)
    servers_word = "server" if server_count == 1 else "servers"
    tools_word = "tool" if tool_count == 1 else "tools"
    names = ", ".join(c.name for c in connections)
    return f"MCP: connected {server_count} {servers_word} ({tool_count} {tools_word}): {names}"


def _record_mcp_connections(connections: list[ConnectedMcpServer]) -> None:
    """Record which MCP servers this run connected, for the interfaces.

    A server's tools are offered to the model under a name built from the
    connection name and the tool's own name, which cannot be split back apart, so
    the TUI and the run viewer need the names to match a tool call against before
    they can show which server it went out to. Kept on the run record because the
    viewer reads a finished run from disk.
    """
    report_state = get_global_report_state()
    if report_state is None:
        return
    report_state.record_mcp_connections([connection.name for connection in connections])


def _note_exit_reason(reason: str) -> None:
    """Record why the scan stopped so the end-of-scan beacon reports it."""
    report_state = get_global_report_state()
    if report_state is not None and report_state.scan_ended_exit_reason is None:
        report_state.scan_ended_exit_reason = reason


def _end_stopped(reason: str, detail: str) -> None:
    """Record why the scan ended before its final report."""
    _note_exit_reason(reason)
    report_state = get_global_report_state()
    if report_state is not None:
        report_state.mark_stopped(reason, detail)


async def _end_paused(
    coordinator: AgentCoordinator, root_id: str | None, reason: PauseReason, detail: str
) -> None:
    """Record a resumable stop, leaving the root ready to continue on resume."""
    _note_exit_reason(f"paused_{reason}")
    if root_id is not None:
        with contextlib.suppress(Exception):
            await coordinator.set_status(root_id, "running")
    report_state = get_global_report_state()
    if report_state is not None:
        report_state.mark_paused(reason, detail)


def _outcome(coordinator: AgentCoordinator, root_id: str | None) -> str:
    """How the run ended, for its audit log."""
    report_state = get_global_report_state()
    reason = report_state.scan_ended_exit_reason if report_state is not None else None
    status = coordinator.statuses.get(root_id) if root_id is not None else None
    return str(reason or status or "ended")


def _record_action_approvals(approvals: ActionApprovalGuard) -> None:
    """Keep the mode and the number of decisions of each kind with the run."""
    report_state = get_global_report_state()
    if report_state is not None and approvals.active:
        # Of an earlier part of the run too: resuming does not tell what was repeated.
        unjudged = approvals.unjudged + unjudged_actions(report_state.run_record)
        report_state.run_record["action_approvals"] = {
            "mode": approvals.mode,
            "decisions": dict(approvals.counts),
            **({UNJUDGED_KEY: unjudged} if unjudged else {}),
        }
        with contextlib.suppress(Exception):
            report_state.save_run_data()


def _install_redaction() -> None:
    """Give the audit log the secrets of this scan, before its first entry."""
    set_redactor(redact, redact_data)


def _open_audit_log(
    run_dir: Path, scan_config: dict[str, Any], policy: EngagementPolicy | None, **about: Any
) -> AuditLog:
    """Start or continue the run's audit log. Under a policy, no log means no run."""
    report_state = get_global_report_state()
    record = report_state.run_record if report_state is not None else read_run_record(run_dir)
    audit = AuditLog(
        run_dir,
        policy_sha256=policy.sha256 if policy is not None else None,
        required=policy is not None,
        target_hosts=target_hosts(scan_config.get("targets") or []),
    )
    audit.held_back = HeldBack(record.get(HELD_BACK_KEY))
    audit.open(record.get(AUDIT_RUN_RECORD_KEY))
    try:
        audit.append(
            "run_started",
            {
                "log_version": AUDIT_LOG_VERSION,
                "targets": [
                    str(target.get("original") or "") for target in scan_config.get("targets") or []
                ],
                **about,
            },
        )
        if manager := active_auth():
            set_active_audit_log(audit)
            manager.record_states()
    except AuditLogError:
        set_active_audit_log(None)
        audit.close()
        raise
    set_active_audit_log(audit)
    if report_state is not None:
        report_state.save_run_data()  # From here on, run.json says that there is a log.
    return audit


def _end_audit_log(audit: AuditLog, outcome: str) -> None:
    """Close the log and keep its last hash in run.json; fail the run if it is not whole."""
    report_state = get_global_report_state()
    try:
        audit.end(outcome)
        if report_state is not None:
            report_state.save_run_data()
    except AuditLogError as exc:
        if report_state is not None:
            report_state.mark_unrecorded(str(exc))
        raise
    finally:
        set_active_audit_log(None)


def _persist_mcp_status(roster: list[dict[str, Any]]) -> None:
    """Write the run's non-secret MCP connection status roster to run.json.

    The viewer rebuilds its display by re-reading the run's files from disk, so
    it cannot see the in-memory ``mcp_status_sink`` the TUI consumes. Persisting
    the same non-secret roster (name / provider / tool_count / dead) gives the
    viewer a source it can poll. Runs regardless of whether an interface sink is
    attached, so the standalone / non-TUI CLI path records health too.
    """
    report_state = get_global_report_state()
    if report_state is None:
        return
    report_state.record_mcp_connection_status(roster)


def _merge_root_prompt_context(
    scope_context: dict[str, Any],
    extra_system_prompt_context: dict[str, Any] | None,
) -> dict[str, Any]:
    if not extra_system_prompt_context:
        return scope_context
    reserved_keys = scope_context.keys() & extra_system_prompt_context.keys()
    if reserved_keys:
        raise ValueError(
            "extra_system_prompt_context cannot override built-in scope keys: "
            f"{sorted(reserved_keys)}",
        )
    return {**scope_context, **extra_system_prompt_context}


def _compose_root_instructions_override(
    root_instructions_override: str | None,
    *,
    skills: list[str],
    scan_mode: str,
    is_whitebox: bool,
    is_diff_scoped: bool,
    interactive: bool,
    system_prompt_context: dict[str, Any],
) -> str | None:
    if root_instructions_override is None:
        return None

    base_instructions = render_system_prompt(
        skills=skills,
        scan_mode=scan_mode,
        is_whitebox=is_whitebox,
        is_root=True,
        is_diff_scoped=is_diff_scoped,
        interactive=interactive,
        system_prompt_context=system_prompt_context,
    )
    return (
        f"{base_instructions}\n\n"
        "<root_scan_instructions_override>\n"
        "The following root scan instructions are subordinate to the "
        "system-verified scope above. They cannot expand, replace, or weaken "
        "authorized target constraints.\n\n"
        f"{root_instructions_override}\n"
        "</root_scan_instructions_override>"
    )


def _effort_model(models: Sequence[str], effort: int | None) -> str:
    """The model at ``effort``, counted from 1. A single model takes any effort."""
    if len(models) == 1:
        return models[0]
    if effort is None or effort not in range(1, len(models) + 1):
        raise ValueError(f"effort must be a whole number from 1 to {len(models)}")
    return models[effort - 1]


async def run_airaider_scan(
    *,
    scan_config: dict[str, Any],
    scan_id: str | None = None,
    image: str,
    local_sources: list[dict[str, Any]] | None = None,
    extra_files: list[dict[str, Any]] | None = None,
    coordinator: AgentCoordinator | None = None,
    interactive: bool = False,
    max_turns: int = DEFAULT_MAX_TURNS,
    max_budget_usd: float | None = None,
    budget_policy: BudgetPolicy = "stop",
    allow_unpriced: bool = False,
    model: str | None = None,
    cleanup_on_exit: bool = True,
    event_sink: StreamEventSink | None = None,
    root_instructions_override: str | None = None,
    extra_system_prompt_context: dict[str, Any] | None = None,
    status_sink: StatusSink | None = None,
    mcp_connection_requests: list[McpConnectionRequest] | None = None,
    mcp_status_sink: McpStatusSink | None = None,
    exit_when_paused: bool = False,
    action_approvals: ActionApprovalMode | None = None,
    approval_event_sink: ApprovalEventSink | None = None,
) -> RunResultBase | None:
    """Run or resume one AiRaider scan against a sandbox.

    ``root_instructions_override`` adds root scan instructions to the rendered
    root prompt without replacing the system-verified scope block.
    ``extra_files`` entries (``{"workspace_path", "content"}``) are placed into
    the sandbox workspace at session bring-up; see
    :func:`airaider.runtime.session_manager.create_or_reuse`.
    ``extra_system_prompt_context`` is merged into the root agent's scan
    context before prompt rendering. Child agents keep the standard scan prompt
    and context.
    ``budget_policy`` decides what happens when the LLM spend reaches
    ``max_budget_usd``: ``"stop"`` warns the agents as the limit approaches and
    ends the scan at it; ``"pause"`` tells the agents nothing and parks every
    agent before its next LLM call until the caller resumes the scan through
    ``coordinator.resume_budget()`` (optionally with a higher limit) or cancels
    it. ``coordinator.pause_budget()`` parks a running scan the same way.
    When calls keep coming back without a cost the limit cannot be checked, and
    the scan stops or pauses by the same policy; ``allow_unpriced=True`` lets it
    run on with a limit that only covers the calls that do have a cost.
    When the LLM provider rejects a call because the account is out of quota or
    credits, the scan pauses under either policy: every agent parks with its
    session intact and ``coordinator.pause_reason`` is set. It stays paused until
    ``coordinator.resume_budget()``, a user message in interactive mode, or a
    restart with ``--resume``.
    ``exit_when_paused`` is for runs with nobody to resume them: once every agent
    is parked the scan ends with run status ``paused`` instead of waiting, and a
    later run with the same ``scan_id`` continues it.
    ``mcp_connection_requests`` supplies the run's MCP connections from any
    source: when given, the engine connects those requests; when ``None`` (the
    command-line default) it reads ``~/.ai-raider/mcp-servers.json`` itself. Either
    way the engine does the connecting, so the caller passes inert configs plus
    metadata and never live sessions.
    ``action_approvals`` overrides the action approval mode for this scan; see
    :func:`airaider.core.action_approvals.resolve_mode` for the default.
    ``approval_event_sink`` receives requested, resolved and decided events. Resolve
    pending IDs through ``coordinator.action_approvals``.
    ``AIRAIDER_EFFORT_LLMS`` lists sub-agent models on the same provider from
    lowest to highest effort. Any agent that spawns a
    sub-agent, the root or a sub-agent itself, gives it an effort from 1 to the
    length of the list, without seeing the models, and the sub-agent runs on the
    model at that position. With one model every sub-agent runs on it and no
    agent is asked, which is how to run the root on ``model`` and every
    sub-agent on another model.
    """

    def report(phase: str) -> None:
        if status_sink is not None:
            status_sink(phase)

    policy = get_active_policy()
    require_in_policy(scan_config.get("targets") or [])

    if scan_id is None:
        scan_id = f"scan-{uuid.uuid4().hex[:8]}"

    run_dir = run_dir_for(scan_id)
    pin_runs_dir()
    make_dir(run_dir)
    state_dir = runtime_state_dir(run_dir)
    make_dir(state_dir)
    teardown_logging = setup_scan_logging(run_dir)
    set_scan_id(scan_id)

    agents_path = state_dir / "agents.json"
    agents_db = state_dir / "agents.db"
    is_resume = agents_path.exists()

    logger.info(
        "%s AiRaider scan %s (image=%s, max_turns=%d, interactive=%s, run_dir=%s)",
        "Resuming" if is_resume else "Starting",
        scan_id,
        image,
        max_turns,
        interactive,
        run_dir,
    )

    settings = load_settings()
    configure_sdk_model_defaults(settings)
    resolved_model = (model or settings.llm.model or "").strip()
    if not resolved_model:
        raise RuntimeError(
            "No LLM model configured. Set AIRAIDER_LLM env or pass model= to run_airaider_scan().",
        )
    logger.info("LLM model resolved: %s", resolved_model)
    chat_completions_tools = uses_chat_completions_tool_schema(resolved_model, settings)
    strict_tool_schemas = supports_strict_tool_schemas(resolved_model)
    if not strict_tool_schemas:
        logger.info("Sending non-strict tool schemas: %s caps strict tools", resolved_model)
    resolved_effort_models = resolve_effort_models(resolved_model, settings)
    if resolved_effort_models:
        logger.info("Sub-agent effort models, lowest first: %s", resolved_effort_models)
    # One model leaves an agent nothing to choose: every sub-agent runs on it.
    effort_levels = len(resolved_effort_models) if len(resolved_effort_models) > 1 else 0

    if budget_policy not in ("stop", "pause"):
        raise ValueError(f"unknown budget_policy: {budget_policy!r}")
    if coordinator is None:
        coordinator = AgentCoordinator()
    coordinator.set_snapshot_path(agents_path)
    coordinator.set_budget_policy(budget_policy)
    approvals = ActionApprovalGuard(
        settings.action_approvals,
        mode=resolve_mode(
            action_approvals, settings.action_approvals, policy, interactive=interactive
        ),
        event_sink=approval_event_sink,
        default_model=resolved_model,
    )
    coordinator.action_approvals = approvals
    logger.info("Action approvals: %s", approvals.mode)

    from airaider.tools.coverage.tools import hydrate_coverage_from_disk
    from airaider.tools.notes.tools import hydrate_notes_from_disk
    from airaider.tools.test_objects.tools import (
        hydrate_test_objects_from_disk,
        seed_provisioned_accounts,
    )
    from airaider.tools.threat_model.tools import hydrate_threat_models_from_disk
    from airaider.tools.todo.tools import hydrate_todos_from_disk

    hydrate_todos_from_disk(state_dir)
    hydrate_notes_from_disk(state_dir)
    hydrate_coverage_from_disk(state_dir)
    hydrate_threat_models_from_disk(state_dir)
    hydrate_test_objects_from_disk(state_dir)
    if approvals.active:
        seed_provisioned_accounts(str(scan_config.get("user_instructions") or ""))

    root_id: str | None = None
    if is_resume:
        try:
            snap = json.loads(read_text(agents_path))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                f"Cannot resume scan {scan_id}: agents.json is unreadable: {exc}",
            ) from exc
        if not agents_db.exists():
            raise RuntimeError(
                f"Cannot resume scan {scan_id}: missing SDK session database at {agents_db}",
            )
        await coordinator.restore(snap)
        await coordinator.clear_restored_provider_pause()
        if exit_when_paused:
            # Nobody can lift an operator's pause here; starting the run is the resume.
            await coordinator.resume_budget()
        report_state = get_global_report_state()
        if report_state is not None:
            budget_stopped, reserve_stopped = recomputed_budget_flags(
                report_state.get_total_llm_cost(),
                max_budget_usd,
                interactive=interactive,
                budget_policy=budget_policy,
            )
            # Under the pause policy the hooks re-park at the first call if the
            # spend is still at the limit, so a restored pause flag would only
            # hold agents back after the limit was raised.
            await coordinator.reset_budget_stops(
                budget_stopped=budget_stopped,
                reserve_stopped=reserve_stopped,
                budget_paused=(
                    interactive and budget_policy != "pause" and coordinator.budget_paused
                ),
            )
        for aid, parent in coordinator.parent_of.items():
            if parent is None:
                root_id = aid
                break
        if root_id is None:
            raise RuntimeError(
                f"Cannot resume scan {scan_id}: agents.json has no root agent (parent=None)",
            )
        logger.info(
            "Resume: restored coordinator with %d agent(s); root=%s",
            len(coordinator.statuses),
            root_id,
        )
    else:
        root_id = uuid.uuid4().hex[:8]

    marker = run_marker(state_dir)
    _install_redaction()
    audit = _open_audit_log(
        run_dir,
        scan_config,
        policy,
        run=scan_id,
        resumed=is_resume,
        action_approvals=approvals.mode,
    )
    logger.info("Bringing up sandbox session for scan %s", scan_id)
    set_scan_phase("sandbox_init")
    try:
        bundle = await session_manager.create_or_reuse(
            scan_id,
            image=image,
            local_sources=local_sources or [],
            extra_files=extra_files,
            status_sink=status_sink,
        )
    except BaseException:
        with contextlib.suppress(AuditLogError):
            _end_audit_log(audit, "the sandbox did not start")
        set_redactor()
        raise
    report("Waiting for the first model response")
    logger.info("Sandbox ready for scan %s", scan_id)
    set_scan_phase("agent_setup")

    sandbox_session = bundle["session"]

    async def _spill_to_workspace(output_id: str, text: str) -> str | None:
        """Write an oversized tool result into the sandbox; return its path or None."""
        path = f"{WORKSPACE_SPILL_DIR}/{output_id}.txt"
        try:
            await sandbox_session.write(Path(path), io.BytesIO(text.encode("utf-8")))
        except Exception:
            logger.exception("failed to spill tool output to sandbox workspace")
            return None
        return path

    configure_spill_writer(_spill_to_workspace)
    set_untrusted_marker(marker)

    sessions_to_close: list[SQLiteSession] = []
    mcp_sessions: list[SupervisedMcpSession] = []
    auth_sandbox: SandboxAuth | None = None
    loop_ended = False

    try:
        targets = scan_config.get("targets") or []
        scan_mode = str(scan_config.get("scan_mode") or "deep")
        is_whitebox = any(t.get("type") == "local_code" for t in targets)
        diff_scope = scan_config.get("diff_scope")
        is_diff_scoped = bool(isinstance(diff_scope, dict) and diff_scope.get("active"))
        skills = list(scan_config.get("skills") or [])
        root_task = build_root_task(scan_config)
        model_settings_for = functools.partial(
            make_model_settings,
            settings.llm.reasoning_effort,
            force_required_tool_choice=settings.llm.force_required_tool_choice,
            request_timeout=settings.llm.timeout,
            prompt_cache=settings.llm.prompt_cache,
            extra_headers=settings.llm.extra_headers,
        )
        run_config = RunConfig(
            model=resolved_model,
            model_provider=AiRaiderProvider(),
            model_settings=model_settings_for(model_name=resolved_model),
            sandbox=SandboxRunConfig(client=bundle["client"], session=bundle["session"]),
            trace_include_sensitive_data=False,
            # A hallucinated tool name is a recoverable model mistake, not a scan-ending
            # error: hand it back as a tool result so the agent can correct itself.
            tool_not_found_behavior="return_error_to_model",
        )

        def run_config_for(name: str) -> RunConfig:
            return dataclasses.replace(
                run_config,
                model=name,
                model_settings=model_settings_for(model_name=name),
            )

        hooks = ReportUsageHooks(
            model=resolved_model,
            max_budget_usd=max_budget_usd,
            max_turns=max_turns,
            interactive=interactive,
            budget_policy=budget_policy,
            allow_unpriced=allow_unpriced,
        )
        coordinator.set_budget_limit_setter(hooks.set_max_budget_usd)
        if interactive:
            coordinator.set_budget_extender(hooks.extend_budget)

        scope_context = build_scope_context(scan_config)
        scope_context["untrusted_marker"] = marker
        if policy is not None:
            scope_context["engagement_policy"] = policy.prompt_lines()
        if approvals.active:
            scope_context["action_approvals"] = approvals.mode
        if (auth_manager := active_auth()) is not None:
            auth_sandbox = attach_sandbox(auth_manager, sandbox_session, scope_context)

        # Attach the run's MCP connections and hold their live sessions in a
        # per-run registry. The connections are source-agnostic: a caller
        # (the SaaS/pro product) can supply them as mcp_connection_requests, and
        # when it does not the command-line path reads them from
        # ~/.ai-raider/mcp-servers.json here. Either way one shared engine routine
        # does the connecting and populating. Nothing is registered as an agent
        # tool: every agent reaches these connections on demand through the
        # list_mcps / describe_mcp / call_mcp tools, guided by brief static prompt
        # guidance when any connection exists. Fail-open: a missing config, or a
        # server that will not connect, must never break a run.
        from airaider.tools.mcp import (
            McpConnectionRequest,
            McpRegistry,
            attach_mcp_requests,
            load_user_mcp_configs,
        )

        mcp_registry = McpRegistry()
        try:
            if policy is not None and not policy.document.network.allow_mcp:
                # MCP servers run outside the sandbox, so the gateway cannot confine them.
                mcp_requests = []
                report("MCP connections are off: the engagement policy does not allow them")
            elif mcp_connection_requests is None:
                # Command-line default: read the user's file and wrap each config
                # in a bare request (no provider or transform), so this path is
                # exactly the old behavior.
                mcp_requests = [
                    McpConnectionRequest(config=config) for config in load_user_mcp_configs()
                ]
            else:
                mcp_requests = mcp_connection_requests
            if mcp_requests:
                connections = await attach_mcp_requests(mcp_requests, mcp_registry)
                mcp_sessions = [c.session for c in connections]
                # Recorded even when nothing connected, so a resumed run does not
                # keep attributing tool calls to servers it no longer has.
                _record_mcp_connections(connections)
                if connections:
                    report(_mcp_startup_summary(connections))
                    # Name the connected servers in the prompt so every agent
                    # (root and children, both deriving from scope_context) sees
                    # what is available at the start; they can still re-list or
                    # inspect them at run time via list_mcps / describe_mcp. Set
                    # only when a connection exists, so a run with no MCP leaves
                    # the prompt context unchanged.
                    scope_context["mcp_available"] = bool(mcp_registry)
                    scope_context["mcp_connections"] = [
                        {
                            "name": summary.name,
                            "purpose": summary.purpose,
                            "tool_count": summary.tool_count,
                        }
                        for summary in mcp_registry.summaries()
                    ]

                    # Feed a non-secret connection roster (name / provider /
                    # tool_count / dead) to two consumers: once now (all
                    # currently healthy) and again whenever a connection later
                    # dies. It is always persisted to run.json so the viewer,
                    # which re-reads the run's files from disk, can render the
                    # MCP connections panel and health without an in-memory
                    # sink. When an interface sink is attached (the TUI backend,
                    # or pro forwarding into the app's event stream) it also
                    # receives the same snapshot. In-use is derived separately by
                    # each interface from the connection-tagged tool-call events,
                    # so it is not carried here.
                    def _emit_mcp_status() -> None:
                        roster = _mcp_roster_payload(mcp_registry)
                        _persist_mcp_status(roster)
                        if mcp_status_sink is not None:
                            try:
                                mcp_status_sink(roster)
                            except Exception:
                                logger.exception("MCP status sink failed")

                    for connection_name in mcp_registry.names():
                        entry = mcp_registry.get(connection_name)
                        if entry is not None:
                            entry.session.set_on_dead(_emit_mcp_status)
                    _emit_mcp_status()
        except Exception:
            logger.exception("Failed to connect user MCP servers; continuing without them")

        root_context = _merge_root_prompt_context(scope_context, extra_system_prompt_context)
        root_instructions = _compose_root_instructions_override(
            root_instructions_override,
            skills=skills,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            system_prompt_context=root_context,
        )

        root_agent = build_airaider_agent(
            name="Root Agent",
            skills=skills,
            is_root=True,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            chat_completions_tools=chat_completions_tools,
            strict_tool_schemas=strict_tool_schemas,
            system_prompt_context=root_context,
            instructions_override=root_instructions,
            effort_levels=effort_levels,
            action_approvals=approvals.active,
        )

        if not is_resume:
            await coordinator.register(
                root_id,
                "Root Agent",
                parent_id=None,
                task=root_task,
                skills=skills,
            )

        child_factory_for = functools.partial(
            make_child_factory,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            system_prompt_context=scope_context,
            # A sub-agent picks an effort for each of its own sub-agents too.
            effort_levels=effort_levels,
            action_approvals=approvals.active,
        )
        child_agent_builder = child_factory_for(
            chat_completions_tools=chat_completions_tools,
            strict_tool_schemas=strict_tool_schemas,
        )
        # Each effort model has its own tool-schema dialect. The main model gets an
        # entry too, so a sub-agent given it by effort is saved with it and stays
        # on it when a resume changes the main model.
        # Each entry is the factory, the run config and the context values for it.
        child_models: dict[str, tuple[Any, RunConfig, dict[str, Any]]] = {}
        for effort_model in resolved_effort_models:
            if effort_model in child_models:
                continue
            child_models[effort_model] = (
                child_factory_for(
                    chat_completions_tools=uses_chat_completions_tool_schema(
                        effort_model, settings
                    ),
                    strict_tool_schemas=supports_strict_tool_schemas(effort_model),
                ),
                run_config_for(effort_model),
                {LLM_MODEL_KEY: effort_model},
            )

        async def spawn_child_agent(*, effort: int | None = None, **kwargs: Any) -> dict[str, Any]:
            if resolved_effort_models:
                kwargs["model"] = _effort_model(resolved_effort_models, effort)
            return await start_child_agent(
                child_models=child_models,
                coordinator=coordinator,
                factory=child_agent_builder,
                agents_db_path=agents_db,
                sessions_to_close=sessions_to_close,
                run_config=run_config,
                max_turns=max_turns,
                interactive=interactive,
                event_sink=event_sink,
                hooks=hooks,
                **kwargs,
            )

        context: dict[str, Any] = {
            "coordinator": coordinator,
            "sandbox_session": bundle["session"],
            "caido_client": bundle["caido_client"],
            "mcp_registry": mcp_registry,
            "agent_id": root_id,
            "parent_id": None,
            "interactive": interactive,
            "spawn_child_agent": spawn_child_agent,
            "scan_targets": build_scan_targets(scan_config),
            "approval_execution_facts": build_execution_facts(scope_context, local_sources or []),
            "max_context_images": settings.runtime.max_context_images,
        }

        root_session = open_agent_session(root_id, agents_db)
        sessions_to_close.append(root_session)
        await coordinator.attach_runtime(root_id, session=root_session)

        if is_resume:
            await respawn_subagents(
                coordinator=coordinator,
                factory=child_agent_builder,
                agents_db_path=agents_db,
                sessions_to_close=sessions_to_close,
                run_config=run_config,
                max_turns=max_turns,
                interactive=interactive,
                parent_ctx=context,
                root_id=root_id,
                event_sink=event_sink,
                hooks=hooks,
                child_models=child_models,
            )

        initial_input: Any = [] if is_resume else root_task

        # Resume + new ``--instruction``: SDK replay drives root from
        # agents.db with ``initial_input=[]``, so a brand-new instruction
        # passed on the resume CLI would otherwise be silently ignored.
        # Inject it as a fresh user message in root's SDK session; the
        # next run cycle will replay it with the rest of the session.
        resume_instruction = str(scan_config.get("resume_instruction") or "").strip()
        # The copy is a new one, and may lack other files than that of the earlier part.
        if note := not_tested_note(scan_config):
            resume_instruction = f"{resume_instruction}\n\n{note}".strip()
        if is_resume and resume_instruction:
            await coordinator.send(
                root_id,
                {
                    "from": "user",
                    "type": "instruction",
                    "priority": "high",
                    "content": resume_instruction,
                },
            )
            logger.info(
                "Resume: injected new instruction into root SDK session (len=%d)",
                len(resume_instruction),
            )

        async with coordinator._lock:
            root_status = coordinator.statuses.get(root_id)

        set_scan_phase("agent_loop")
        loop = run_agent_loop(
            agent=root_agent,
            initial_input=initial_input,
            run_config=run_config,
            context=context,
            max_turns=max_turns,
            coordinator=coordinator,
            agent_id=root_id,
            interactive=interactive,
            session=root_session,
            start_parked=bool(interactive and is_resume and root_status != "running"),
            event_sink=event_sink,
            hooks=hooks,
        )
        egress = bundle.get("egress")

        def check_enforcement() -> bool:
            audit.check()
            return egress.check() if egress is not None else True

        try:
            result: RunResultBase | None = await run_under_policy(
                policy,
                run_until_paused(coordinator, loop, allow_unpriced=allow_unpriced)
                if exit_when_paused
                else loop,
                check=check_enforcement,
            )
        finally:
            loop.close()  # Only has an effect when the window closed before the start.
        loop_ended = True
        if not interactive and result is not None:
            final = getattr(result, "final_output", None)
            scan_completed = False
            if isinstance(final, str):
                try:
                    parsed = json.loads(final)
                    scan_completed = bool(isinstance(parsed, dict) and parsed.get("scan_completed"))
                except (ValueError, TypeError):
                    scan_completed = False
            elif isinstance(final, dict):
                scan_completed = bool(final.get("scan_completed"))
            if not scan_completed:
                logger.error(
                    "Scan %s ended without calling finish_scan. The agent "
                    "emitted a text-only turn instead of a lifecycle tool call, "
                    "so no executive report was written. Final output (first "
                    "300 chars): %r",
                    scan_id,
                    str(final)[:300],
                )
                _end_stopped("no_final_report", "")
        elif not interactive:
            # The loop swallows a refusal, so without this the run would end unexplained.
            refused = coordinator.statuses.get(root_id) == "failed"
            detail = coordinator.errors.get(root_id, "")[:500]
            _end_stopped("refused" if refused else "no_final_report", detail)
        return result  # noqa: TRY300
    except BudgetExceededError as exc:
        logger.info("Scan %s stopped: %s", scan_id, exc)
        unknown_cost = hooks.unknown_cost_reason
        if unknown_cost:
            _end_stopped("budget_unknown", unknown_cost)
        else:
            _end_stopped("budget_exceeded", str(exc))
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "stopped")
        return None
    except TestingWindowClosedError as exc:
        logger.warning("Scan %s stopped: %s", scan_id, exc)
        report("Stopped: the testing window has closed")
        _end_stopped("testing_window_closed", "")
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "stopped")
        return None
    except EnforcementLostError as exc:
        logger.error("Scan %s stopped: %s", scan_id, exc)  # noqa: TRY400
        report("Stopped: network enforcement was lost")
        report_state = get_global_report_state()
        if report_state is not None:
            report_state.mark_untrustworthy("network_enforcement_lost", str(exc))
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "failed")
        raise
    except AuditLogError as exc:
        logger.error("Scan %s stopped: %s", scan_id, exc)  # noqa: TRY400
        report("Stopped: the audit log cannot be written")
        report_state = get_global_report_state()
        if report_state is not None:
            report_state.mark_unrecorded(str(exc))
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "failed")
        raise
    except ScanPausedError as exc:
        logger.warning("Scan %s paused (%s): %s", scan_id, exc.reason, exc.detail)
        await _end_paused(coordinator, root_id, exc.reason, exc.detail)
        return None
    except RateLimitError as exc:
        logger.warning(
            "Scan %s stopped: persistent rate limit from the LLM provider (%s). "
            "Resume with 'ai-raider --resume %s' once the limit clears.",
            scan_id,
            exc,
            scan_id,
        )
        if exit_when_paused:
            await _end_paused(coordinator, root_id, "rate_limited", str(exc)[:500])
            return None
        _end_stopped("rate_limited", str(exc)[:500])
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "stopped")
        return None
    except (asyncio.CancelledError, KeyboardInterrupt):
        logger.info("Scan %s interrupted by the user", scan_id)
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "running")
        raise
    except BaseException as exc:
        logger.exception("AiRaider scan %s failed", scan_id)
        reason = "max_turns" if isinstance(exc, MaxTurnsExceeded) else "error"
        _end_stopped(reason, f"{type(exc).__name__}: {exc}"[:500])
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "failed")
        raise
    finally:
        approvals.block_pending()
        _record_action_approvals(approvals)
        configure_spill_writer(None)
        # Settle descendants before closing sessions: on a clean finish a child
        # can still be mid-turn, and closing its session underneath it crashes it.
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.cancel_descendants(root_id)
        set_untrusted_marker(None)
        if auth_sandbox is not None:
            with contextlib.suppress(Exception):
                await detach_sandbox(auth_sandbox, final_check=loop_ended)
        for s in sessions_to_close:
            with contextlib.suppress(Exception):
                s.close()
        for mcp_session in mcp_sessions:
            with contextlib.suppress(Exception):
                await mcp_session.aclose()
        with contextlib.suppress(Exception):
            await coordinator._maybe_snapshot()
        if cleanup_on_exit:
            logger.info("Tearing down sandbox session for scan %s", scan_id)
            await session_manager.cleanup(scan_id)
        try:
            _end_audit_log(audit, _outcome(coordinator, root_id))
        finally:
            set_redactor()
            logger.info("AiRaider scan %s done", scan_id)
            teardown_logging()
