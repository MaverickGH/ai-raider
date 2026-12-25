"""Record tool calls: what was asked for and decided before it runs, how it ended after.

One wrapper around every agent tool does this, so a new tool is recorded without knowing
about it. Tools whose actions are checked before they run tell the wrapper what was decided
(:func:`note_decision`) and with which final arguments (:func:`note_start`).
"""

from __future__ import annotations

import contextlib
import json
import logging
import re
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from airaider.audit.log import AuditLogError, get_active_audit_log
from airaider.audit.redaction import redact_text
from airaider.core.tool_wrapping import with_invoke
from airaider.core.untrusted import own_words


if TYPE_CHECKING:
    from collections.abc import Iterable

    from agents.tool import CustomTool, FunctionTool

    from airaider.audit.log import AuditLog


logger = logging.getLogger(__name__)

# Their entry waits for the check that sees the final arguments.
CHECKED_TOOLS = frozenset(
    {"exec_command", "write_stdin", "repeat_request", "call_mcp", "apply_patch"}
)
POLICY = "engagement policy"
_COMMAND_CHARS = 8000
_SUMMARY_CHARS = 500
_MAX_TARGETS = 20
_URL_RE = re.compile(r"\b(?:https?|wss?)://[^\s\"'`<>|;)\]}\\]+", re.IGNORECASE)
_HOST_RE = re.compile(r"(?<![\w.@/-])(?:[a-z0-9_-]+\.)+[a-z0-9-]+(?::\d+)?(?![\w.-])", re.I)
_EXIT_RE = re.compile(r"^Process exited with code (-?\d+)$", re.MULTILINE)
_RUNNING_RE = re.compile(r"^Process running with session ID \d+$", re.MULTILINE)
_NOT_RUN_PREFIXES = ("Blocked by action approvals", "Refused by the engagement policy")

_call: ContextVar[AuditedCall | None] = ContextVar("airaider_audited_call", default=None)


class AuditedCall:
    def __init__(self, log: AuditLog, tool: str, args: dict[str, Any], agent: tuple[str, str]):
        self.log = log
        self.tool = tool
        self.args = args
        self.agent_id, self.agent_name = agent
        self.number = 0
        self.decision: dict[str, Any] = {}

    def start(self) -> None:
        """Write the action once, before it runs."""
        if self.number:
            return
        summary, cut = summarize(self.tool, self.args)
        self.number = self.log.append(
            "action",
            {
                "agent": self.agent_name,
                "agent_id": self.agent_id,
                "tool": self.tool,
                "targets": find_targets(self.tool, self.args),
                "summary": summary,
                **({"summary_cut": True} if cut else {}),
                "decision": self.decision.get("decision", "allowed"),
                "decided_by": self.decision.get("decided_by", "not checked"),
                "reason": self.decision.get("reason", ""),
            },
        )

    def finish(self, status: str) -> None:
        with contextlib.suppress(AuditLogError):
            self.start()
        if self.decision.get("decision", "allowed") not in {"allowed", "approved"}:
            status = "not run"
            self.log.held_back.add(map(redact_text, find_targets(self.tool, self.args)))
        # Decided after the action was recorded, so its entry does not say so.
        refused = self.decision if self.decision.get("late") else {}
        self.log.append(
            "result",
            {
                "action": self.number,
                "tool": self.tool,
                "status": status,
                **({"reason": refused["reason"]} if refused else {}),
            },
        )


def note_decision(decision: str, decided_by: str, reason: str = "") -> None:
    """Tell the audit log what was decided about the tool call in progress, if any."""
    call = _call.get()
    if call is not None:
        call.decision = {
            "decision": decision,
            "decided_by": decided_by,
            "reason": reason,
            "late": bool(call.number),
        }


def record_login(
    event: str, identity: str, origin: str, reason: str = "", *, required: bool = False, **more: Any
) -> None:
    """Record what happened to the login of a test identity. Never pass a secret here.

    Only a ``required`` entry raises :class:`AuditLogError`. For what already happened the
    log's own check stops the run.
    """
    log = get_active_audit_log()
    if log is None:
        return
    fields = {"event": event, "identity": identity, "targets": [origin], "reason": reason, **more}
    try:
        log.append("login", fields)
    except AuditLogError:
        if required:
            raise


def note_start(args: dict[str, Any]) -> None:
    """Record the call in progress with its final arguments, now that its fate is known.

    Raises :class:`AuditLogError` when a required log cannot be written, so the action
    does not run.
    """
    call = _call.get()
    if call is not None and not call.number:
        call.args = args
        call.start()


def _clip(text: str, limit: int) -> tuple[str, bool]:
    # Redaction comes first: half a secret would no longer be recognized.
    text = redact_text(text)
    if len(text) <= limit:
        return text, False
    return f"{text[:limit]} [cut: {len(text)} characters]", True


def summarize(tool: str, args: dict[str, Any]) -> tuple[str, bool]:
    if tool == "exec_command":
        where = f" (in {args['workdir']})" if args.get("workdir") else ""
        where += f" (shell {args['shell']})" if args.get("shell") else ""
        return _clip(f"{args.get('cmd', '')}{where}", _COMMAND_CHARS)
    if tool == "write_stdin":
        return _clip(
            f"session {args.get('session_id', '')}: {args.get('chars') or ''}", _COMMAND_CHARS
        )
    if tool == "repeat_request" and args.get("url"):
        body = str(args.get("body") or "")
        size = f"at least {len(body)}" if args.get("body_truncated") else str(len(body))
        return _clip(
            f"{args.get('method', '')} {args['url']}"
            + (f" (body: {size} characters)" * bool(body)),
            _COMMAND_CHARS,
        )
    if tool == "apply_patch":
        patch = str(args.get("input") or args.get("patch") or "")
        files = [line for line in patch.splitlines() if line.startswith("*** ") and ":" in line]
        return _clip("\n".join(files) or f"patch of {len(patch)} characters", _COMMAND_CHARS)
    if tool == "call_mcp":
        name = f"{args.get('connection', '')}.{args.get('tool', '')}"
        return _clip(f"{name} {_json(args.get('arguments') or {})}", _COMMAND_CHARS)
    return _clip(_json(args) if args else "", _SUMMARY_CHARS)


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


def _known_hosts() -> tuple[str, ...]:
    log = get_active_audit_log()
    return log.target_hosts if log is not None else ()


def find_targets(tool: str, args: dict[str, Any]) -> list[str]:
    """URLs, and hosts of the scan's targets, that the call names.

    What a script or a variable hides is not seen here; the gateway's entries show which
    addresses were really opened.
    """
    if tool == "call_mcp":
        return [f"mcp:{args.get('connection', '')}"]
    if tool == "repeat_request" and args.get("url"):
        return [str(args["url"])]
    text = str(args.get("cmd") or args.get("chars") or _json(args))
    found = dict.fromkeys(_URL_RE.findall(text))
    without_urls = _URL_RE.sub(" ", text)
    known = _known_hosts()
    for name in _HOST_RE.findall(without_urls):
        host = name.rsplit(":", 1)[0].lower()
        if any(host == target or host.endswith(f".{target}") for target in known) or (
            re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host)
        ):
            found[name] = None
    return list(found)[:_MAX_TARGETS]


def result_status(  # noqa: PLR0911 - one return per kind of result
    tool: str, result: Any
) -> str:
    """A short status. Only the tool's own framing is read, not what a target answered."""
    if isinstance(result, dict) and result.get("success") is False:
        return "error"
    if not isinstance(result, str):
        return "ok"
    if result.startswith(_NOT_RUN_PREFIXES):
        return "not run"
    if tool in {"exec_command", "write_stdin"}:
        head = result.split("\nOutput:\n", 1)[0]
        if done := _EXIT_RE.search(head):
            return f"exit code {done[1]}"
        return "still running" if _RUNNING_RE.search(head) else "error"
    with contextlib.suppress(ValueError, RecursionError):
        parsed = json.loads(result)
        if isinstance(parsed, dict):
            if parsed.get("success") is False or (parsed.get("error") and "success" not in parsed):
                return "error"
            response = parsed.get("response")
            code = response.get("status_code") if isinstance(response, dict) else None
            return f"HTTP {code}" if isinstance(code, int) else "ok"
    return "error" if result.startswith("An error occurred while running the tool") else "ok"


def _arguments(raw_input: Any) -> dict[str, Any]:
    with contextlib.suppress(ValueError, TypeError, RecursionError):
        parsed = json.loads(raw_input)
        if isinstance(parsed, dict):
            return parsed
    return {"input": raw_input} if raw_input else {}


def _agent(ctx: Any) -> tuple[str, str]:
    inner = getattr(ctx, "context", ctx)
    inner = inner if isinstance(inner, dict) else {}
    agent_id = str(inner.get("agent_id") or "")
    names = getattr(inner.get("coordinator"), "names", None)
    name = names.get(agent_id) if isinstance(names, dict) else None
    return agent_id, str(name or agent_id)


def audited[T: FunctionTool | CustomTool](tool: T) -> T:
    """A copy of ``tool`` whose calls are recorded. Apply it last, around everything else."""
    invoke_tool = tool.on_invoke_tool

    async def invoke(ctx: Any, raw_input: str) -> Any:
        log = get_active_audit_log()
        if log is None:
            return await invoke_tool(ctx, raw_input)
        call = AuditedCall(log, tool.name, _arguments(raw_input), _agent(ctx))
        token = _call.set(call)
        status = "cancelled"
        try:
            if tool.name not in CHECKED_TOOLS:
                call.start()
            result = await invoke_tool(ctx, raw_input)
            status = result_status(tool.name, result)
        except AuditLogError as exc:
            status = ""
            return own_words(str(exc))
        except Exception:
            status = "error"
            raise
        else:
            return result
        finally:
            _call.reset(token)
            if status:
                # The action is over. A log that fails here stops the run through its check.
                with contextlib.suppress(AuditLogError):
                    call.finish(status)

    return with_invoke(tool, invoke)


_GATEWAY_DECISIONS = {
    "address_opened": "allowed",
    "dns_refused": "blocked",
    "address_refused": "blocked",
    "blocked": "blocked",
}


def record_gateway_events(events: Iterable[dict[str, Any]] | None) -> None:
    """Add what the egress gateway logged, each under the time the gateway gave it."""
    log = get_active_audit_log()
    if log is None:
        return
    if events is None:
        log.append("gateway", {"event": "events_unavailable", "targets": [], "decision": ""})
        return
    for event in events:
        name = str(event.get("event") or "")
        try:
            at = datetime.fromtimestamp(float(event["ts"]), UTC)
        except (KeyError, TypeError, ValueError, OverflowError, OSError):
            at = None
        addresses = event.get("addresses")
        targets = [
            str(value)
            for value in (
                event.get("name"),
                event.get("address"),
                *(addresses if isinstance(addresses, list) else ()),
            )
            if value
        ]
        details = {
            key: value
            for key, value in event.items()
            if key not in {"ts", "event", "name", "address", "addresses"}
        }
        log.append(
            "gateway",
            {
                "event": name,
                "targets": targets,
                "decision": _GATEWAY_DECISIONS.get(name, ""),
                "details": details,
            },
            at=at,
        )
