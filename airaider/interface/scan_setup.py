"""Scan bootstrap shared by the CLI entry point and the TUI setup flow.

Target resolution, run preparation, model preflight, and start-of-run
telemetry live here so ``airaider.interface.main`` (the CLI) and
``airaider.interface.tui.runtime`` (interactive setup) depend on one module
instead of each other. Everything raises ordinary exceptions; rendering
errors and exiting the process is the caller's job.
"""

from __future__ import annotations

import asyncio
import logging
import unicodedata
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from rich.console import Console

from airaider.config import Settings, codex, load_settings
from airaider.core.paths import run_dir_for, runtime_state_dir
from airaider.core.run_files import pin_runs_dir
from airaider.engagement import get_active_policy
from airaider.engagement.run import add_run_record, repository_probe, require_in_policy
from airaider.engagement.targets import UNENFORCED_SCOPE_WARNING, has_remote_target
from airaider.interface.budget_check import wait_for_reported_costs
from airaider.interface.change_trust import (
    pin_target_lists,
    refuse_escaping_targets,
    restrict_api_specs,
)
from airaider.interface.utils import (
    CHANGED_FILES_PATH,
    assign_workspace_subdirs,
    clone_repository,
    collect_local_sources,
    dedupe_local_targets,
    derive_local_base_name,
    generate_run_name,
    infer_target_type,
    is_whitebox_scan,
    read_target_list_file,
    resolve_diff_scope_context,
    rewrite_localhost_targets,
    stage_api_specs,
    write_fetched_collection,
)
from airaider.report.not_tested import add_not_tested
from airaider.telemetry import posthog, scarf
from airaider.utils.api_spec import (
    SpecParseError,
    fetch_postman_collection,
    fetch_postman_environment,
    load_spec,
    spec_base_urls,
    spec_title,
)


if TYPE_CHECKING:
    import argparse

logger = logging.getLogger(__name__)

HOST_GATEWAY_HOSTNAME = "host.docker.internal"


class ModelConnectionError(RuntimeError):
    """An ordinary model preflight failure, annotated with its model route."""

    def __init__(self, model_name: str, cause: BaseException) -> None:
        super().__init__(str(cause))
        self.model_name = model_name


def _first_non_ascii(value: str) -> tuple[int, str] | None:
    for position, char in enumerate(value):
        if ord(char) > 0x7F:
            return position, char
    return None


def _header_candidates(
    prefix: str, model: str | None, api_key: str | None, extra_headers: dict[str, str] | None
) -> list[tuple[str, str]]:
    candidates: list[tuple[str, str]] = []
    if api_key and not codex.subscription_model(model):
        candidates.append((f"{prefix}LLM_API_KEY", api_key))
    for header, value in (extra_headers or {}).items():
        candidates.append((f"{prefix}LLM_EXTRA_HEADERS header name {header!r}", header))
        candidates.append((f"{prefix}LLM_EXTRA_HEADERS value for {header!r}", value))
    return candidates


def check_header_safe_credentials(settings: Settings) -> None:
    """Reject credential settings that cannot travel as HTTP header values.

    httpx encodes header values as ASCII, so a smart quote, non-breaking space
    or byte-order mark pasted into an API key otherwise surfaces as a bare
    ``UnicodeEncodeError`` from inside the client. Name the setting and the
    character instead; the value itself is neither printed nor rewritten.
    """
    llm = settings.llm
    dedupe = settings.dedupe
    candidates = _header_candidates("", llm.model, llm.api_key, llm.extra_headers)
    if dedupe.model:
        candidates += _header_candidates(
            "DEDUPE_", dedupe.model, (dedupe.api_key or "").strip(), dedupe.extra_headers
        )
    for setting, value in candidates:
        found = _first_non_ascii(value)
        if found is None:
            continue
        position, char = found
        raise ValueError(
            f"{setting} contains a character that cannot be sent in an HTTP header: "
            f"U+{ord(char):04X} ({unicodedata.name(char, 'unnamed character')}) "
            f"at position {position + 1} of {len(value)}. Re-enter the value without it."
        )


async def preflight_model_connection(
    model_name: str,
    *,
    settings: Settings | None = None,
) -> None:
    """Verify the configured model route before starting a scan."""

    from airaider.config.models import (
        configure_sdk_model_defaults,
        resolve_effort_models,
    )

    resolved_settings = load_settings() if settings is None else settings
    check_header_safe_credentials(resolved_settings)
    configure_sdk_model_defaults(resolved_settings)
    try:
        effort_models = resolve_effort_models(model_name, resolved_settings)
    except ValueError as exc:
        raise ModelConnectionError(model_name, exc) from exc

    async def _preflight(name: str) -> None:
        try:
            await _preflight_request(name, resolved_settings)
        except Exception as exc:
            raise ModelConnectionError(name, exc) from exc

    names = {model_name, *effort_models}
    await asyncio.gather(*(_preflight(name) for name in names))
    await wait_for_reported_costs(names)


async def _preflight_request(model_name: str, resolved_settings: Settings) -> None:
    from agents.models.interface import ModelTracing

    from airaider.config.models import AiRaiderProvider
    from airaider.core.inputs import make_model_settings

    model = AiRaiderProvider().get_model(model_name)
    request_settings = make_model_settings(
        None,
        model_name=model_name,
        request_timeout=resolved_settings.llm.timeout,
        prompt_cache=False,
        extra_headers=resolved_settings.llm.extra_headers,
        has_tools=False,
    )
    await asyncio.wait_for(
        model.get_response(
            system_instructions="You are a helpful assistant.",
            input="Reply with just 'OK'.",
            model_settings=request_settings,
            tools=[],
            output_schema=None,
            handoffs=[],
            tracing=ModelTracing.DISABLED,
            previous_response_id=None,
            conversation_id=None,
            prompt=None,
        ),
        timeout=resolved_settings.llm.timeout,
    )


def build_targets_info(args: argparse.Namespace) -> None:
    """Populate ``args.targets_info`` from target/target-list inputs.

    Raises :class:`ValueError` with a user-facing message on any bad input so
    callers can surface it via ``parser.error`` (CLI) or a console panel (home
    page).
    """
    args.targets_info = []
    # First, because recognizing a target can already contact its host.
    pin_target_lists(args)
    targets = list(args.target or [])
    for target_list_path in args.target_list or []:
        targets.extend(read_target_list_file(target_list_path))
    refuse_escaping_targets(args, targets)

    for target in targets:
        try:
            target_type, target_dict = infer_target_type(target, is_git_repo=repository_probe())
        except ValueError as e:
            raise ValueError(f"Invalid target '{target}': {e}") from None

        if target_type == "local_code":
            display_target = target_dict.get("target_path", target)
        else:
            display_target = target

        if target_type == "api_spec":
            _resolve_api_spec(target, target_dict)

        args.targets_info.append(
            {"type": target_type, "details": target_dict, "original": display_target}
        )

    args.targets_info = dedupe_local_targets(args.targets_info)
    restrict_api_specs(args)

    assign_workspace_subdirs(args.targets_info)
    rewrite_localhost_targets(args.targets_info, HOST_GATEWAY_HOSTNAME)
    require_in_policy(args.targets_info)


def unenforced_scope_warning(targets_info: list[dict[str, Any]]) -> str | None:
    """Return what the operator should know about scope enforcement before the run."""
    policy = get_active_policy()
    if policy is not None:
        return "\n".join(policy.warnings()) or None
    if has_remote_target(targets_info):
        return UNENFORCED_SCOPE_WARNING
    return None


def _resolve_api_spec(target: str, details: dict[str, Any]) -> None:
    """Read the spec up front so bad input fails before the run starts.

    Records the declared base URLs (the only thing scope authorization can take
    from a spec) and, for a ``postman://`` target, downloads the collection to a
    local file so the sandbox never needs the Postman API key.
    """
    try:
        if details.get("source") == "postman_api":
            collection_uid = str(details["collection_uid"])
            api_key = load_settings().integrations.postman_api_key or ""
            raw = fetch_postman_collection(collection_uid, api_key)
            environment_uid = str(details.get("environment_uid") or "")
            extra_variables = (
                fetch_postman_environment(environment_uid, api_key) if environment_uid else None
            )
            details["target_spec"] = write_fetched_collection(raw, collection_uid)
        else:
            raw = load_spec(str(details["target_spec"]))
            extra_variables = None
        base_urls = spec_base_urls(raw, extra_variables=extra_variables)
    except SpecParseError as exc:
        raise ValueError(f"Invalid API spec '{target}': {exc}") from None

    details["spec_title"] = spec_title(raw)
    details["base_urls"] = base_urls


def prepare_run(args: argparse.Namespace) -> None:
    """Resolve the run name, clone repos, compute diff-scope, and persist state.

    Shared by the CLI startup path and the interactive TUI setup phase (once the
    user has supplied a target via ``/target``). Mutates *args* in place and
    raises :class:`ValueError` on any preparation failure.
    """
    args.run_name = args.resume or generate_run_name(args.targets_info)

    pin_runs_dir()

    if args.resume:
        _pin_triage(args)
        _protect_checkout(args)
        _guard_live_checkout(args)
        _record_runs_dir(args)
        return

    for target_info in args.targets_info:
        if target_info["type"] == "repository":
            repo_url = target_info["details"]["target_repo"]
            dest_name = target_info["details"].get("workspace_subdir")
            cloned_path = clone_repository(repo_url, args.run_name, dest_name)
            target_info["details"]["cloned_repo_path"] = cloned_path

    args.local_sources = collect_local_sources(args.targets_info)
    args.local_sources.extend(stage_api_specs(args.targets_info, args.run_name))
    diff_scope = resolve_diff_scope_context(
        local_sources=args.local_sources,
        scope_mode=args.scope_mode,
        diff_base=args.diff_base,
        non_interactive=args.non_interactive,
    )
    args.diff_scope = diff_scope.metadata
    if diff_scope.complete_list:
        _attach_changed_files(args, diff_scope.complete_list)
    if diff_scope.instruction_block:
        if args.instruction:
            args.instruction = f"{diff_scope.instruction_block}\n\n{args.instruction}"
        else:
            args.instruction = diff_scope.instruction_block
    _pin_triage(args)

    attach_workspace_mount(args)
    _protect_checkout(args)
    _guard_live_checkout(args)
    _record_runs_dir(args)
    _persist_run_record(args)


def _attach_changed_files(args: argparse.Namespace, names: str) -> None:
    """Hand the agents the whole list of a change too large for the instruction."""
    from airaider.report.writer import atomic_write_text

    path = runtime_state_dir(run_dir_for(args.run_name)) / "changed-files.txt"
    atomic_write_text(path, names)
    present = list(getattr(args, "workspace_files", None) or [])
    if any(item["workspace_path"] == CHANGED_FILES_PATH for item in present):
        raise ValueError(f"--workspace-file cannot use the reserved path {CHANGED_FILES_PATH}")
    present.append({"source_path": str(path.resolve()), "workspace_path": CHANGED_FILES_PATH})
    args.workspace_files = present
    _tell(
        args,
        [
            f"WARNING: the change touches {names.count(chr(10))} files, too many to name each in "
            "the instruction. The agents get the full list as a file. Large changes are reviewed "
            "less thoroughly; consider a higher budget or smaller changes."
        ],
    )


def _pin_triage(args: argparse.Namespace) -> None:
    """Drop triage decisions the change under test could have written itself."""
    from airaider.interface.triage_guard import pin_triage

    _tell(args, pin_triage(args))


def _protect_checkout(args: argparse.Namespace) -> None:
    """Keep the agents away from the user's directories, unless the user wants them there."""
    from airaider.interface.checkout_copy import protect_checkout

    args.live_checkout = _wants_live_checkout(args)
    if args.live_checkout and getattr(args, "copy_exclude", None):
        raise ValueError(
            "--copy-exclude needs the disposable copy. In a live checkout the agents can read "
            "every file. Leave out --copy-exclude, or --live-checkout and AIRAIDER_LIVE_CHECKOUT"
        )
    if not args.live_checkout:
        _tell(args, protect_checkout(args))


def _wants_live_checkout(args: argparse.Namespace) -> bool:
    from airaider.interface.change_trust import is_change_scan, refuse_live_checkout

    if is_change_scan(args):
        refuse_live_checkout(args)
        return False
    if getattr(args, "protect_checkout", False):
        return False
    return bool(getattr(args, "live_checkout", False) or load_settings().runtime.live_checkout)


def _guard_live_checkout(args: argparse.Namespace) -> None:
    """The agents write to the directories that are not copied; the host must not act on that."""
    from airaider.interface.live_checkout import guard_live_checkout

    _tell(args, guard_live_checkout(args))


def _record_runs_dir(args: argparse.Namespace) -> None:
    """Note this run outside of the checkout, so that a later command can notice a forged one."""
    from airaider.core.runs_registry import record_run, registry_path

    files = None if args.live_checkout else (getattr(args, "workspace_files", None) or [])
    resumed = bool(getattr(args, "resume", None))
    try:
        _tell(args, record_run(args.run_name, copy_files=files, resumed=resumed))
    except OSError as exc:
        if args.live_checkout:
            raise ValueError(
                f"--live-checkout needs {registry_path()}, to notice forged runs later: {exc}"
            ) from exc
        logger.warning("the runs directory is not recorded: %s", exc)


def _tell(args: argparse.Namespace, messages: list[str]) -> None:
    for message in messages:
        logger.info("%s", message)
        if not args.non_interactive:
            # The terminal interface shows them once the run is prepared.
            args.notices = [*(getattr(args, "notices", None) or []), message]
        else:
            Console().print(message, markup=False, highlight=False, soft_wrap=True)


def attach_workspace_mount(args: argparse.Namespace) -> None:
    """Expose ``args.workspace_mount`` to the sandbox without making it a target.

    A workspace mount is a directory the agent works in, not something to test:
    it stays out of ``targets_info``, so it carries no authorized scope, and it
    is attached after diff-scope resolution so it contributes no diff context.
    The instruction is the only source of truth for what to do with it.
    """
    mount = getattr(args, "workspace_mount", None)
    if not mount:
        return
    args.workspace_subdir = derive_local_base_name(mount)
    local_sources = list(getattr(args, "local_sources", None) or [])
    local_sources.append(
        {
            "source_path": mount,
            "workspace_subdir": args.workspace_subdir,
            "protect_metadata": True,
        }
    )
    args.local_sources = local_sources


def telemetry_start(args: argparse.Namespace) -> None:
    model = load_settings().llm.model
    kwargs = {
        "model": model,
        "auth_mode": codex.auth_mode(model),
        "scan_mode": args.scan_mode,
        "is_whitebox": is_whitebox_scan(args.targets_info),
        "interactive": not args.non_interactive,
        "has_instructions": bool(args.instruction),
    }
    posthog.start(**kwargs)
    scarf.start(**kwargs)


def _persist_run_record(args: argparse.Namespace) -> None:
    from airaider.report.writer import write_run_record

    run_dir = run_dir_for(args.run_name)
    run_record = {
        "run_id": args.run_name,
        "run_name": args.run_name,
        "status": "running",
        "start_time": datetime.now(UTC).isoformat(),
        "end_time": None,
        "auth_mode": codex.auth_mode(load_settings().llm.model),
        "targets_info": args.targets_info,
        "scan_mode": args.scan_mode,
        "instruction": args.instruction,
        # Kept apart from instruction, which carries the diff-scope preamble: the
        # transcript replays this as the user's opening message.
        "user_instruction": getattr(args, "user_instruction", None),
        "non_interactive": args.non_interactive,
        "local_sources": getattr(args, "local_sources", []),
        # Persisted so --resume places the same workspace files again.
        "workspace_files": getattr(args, "workspace_files", []),
        # Persisted so --resume can remount the workspace: it is not a target,
        # so it cannot be rebuilt from targets_info.
        "workspace_mount": getattr(args, "workspace_mount", None),
        # Not read by --resume, which must be given --live-checkout again.
        "live_checkout": bool(getattr(args, "live_checkout", False)),
        "copy_exclude": getattr(args, "copy_exclude", None) or [],
        "diff_scope": getattr(args, "diff_scope", {"active": False}),
        "scope_mode": args.scope_mode,
        "diff_base": args.diff_base,
    }
    add_run_record(run_record)
    add_not_tested(run_record, run_record["local_sources"])
    write_run_record(run_dir, run_record)
