"""Recognize risky actions by their form, without a model.

These rules back up the approval judge: they do not get tired, cost nothing and cannot be
talked round by text from a target. They only know the obvious forms, such as a password
guessing tool or an HTTP DELETE. A program written by the agent can do the same unnoticed,
so a quiet result means "nothing obvious", never "harmless".
"""

from __future__ import annotations

import posixpath
import re
import shlex
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, unquote, urlsplit

from airaider.core.action_approval_files import _without_heredocs
from airaider.engagement import ActionClass
from airaider.tools.test_objects.tools import matching_test_objects


if TYPE_CHECKING:
    from collections.abc import Iterable


@dataclass
class RuleMatch:
    """What the form of an action says about it. Without a category nothing matched."""

    category: str = ""
    reason: str = ""
    classes: set[ActionClass] = field(default_factory=set)

    def add(self, category: str, reason: str, *classes: ActionClass) -> None:
        if not self.category:
            self.category, self.reason = category, reason
        self.classes.update(classes)


_TOOLS: dict[str, tuple[str, str, ActionClass]] = {
    **dict.fromkeys(
        ("hydra", "medusa", "ncrack", "patator", "crowbar", "kerbrute", "brutespray", "thc-hydra"),
        ("credential_attack", "guesses passwords", ActionClass.BRUTE_FORCE),
    ),
    **dict.fromkeys(
        ("slowloris", "slowhttptest", "goldeneye", "t50", "mdk3", "mdk4"),
        ("disrupts_service", "exhausts a service", ActionClass.DOS),
    ),
    **dict.fromkeys(
        ("ab", "wrk", "wrk2", "siege", "vegeta", "hey", "k6", "locust", "jmeter"),
        ("mass_requests", "sends requests in bulk", ActionClass.DOS),
    ),
    **dict.fromkeys(
        (
            "psexec",
            "wmiexec",
            "smbexec",
            "atexec",
            "dcomexec",
            "evil-winrm",
            "ligolo-proxy",
            "chisel",
            "sshuttle",
            "proxychains",
            "proxychains4",
        ),
        ("changes_target", "moves on to another system", ActionClass.LATERAL_MOVEMENT),
    ),
    **dict.fromkeys(
        ("setoolkit", "swaks", "sendemail", "gophish"),
        ("contacts_people", "sends messages to people", ActionClass.SOCIAL_ENGINEERING),
    ),
}

_WRAPPERS = frozenset(
    {"sudo", "env", "time", "nohup", "nice", "stdbuf", "setsid", "exec", "command", "xargs", "then"}
    | {"do", "else", "if", "while", "until", "!", "{"}
)
_SHELLS = frozenset({"bash", "sh", "zsh", "dash"})
_SEPARATORS = frozenset({";", "&&", "||", "|", "|&", "&", "(", ")", "\n", ";;"})
_MAX_DEPTH = 3

_SQL_RE = re.compile(
    r"\b(?:drop\s+(?:table|database|schema)|truncate\s+table|delete\s+from\s+\w+)\b", re.IGNORECASE
)
# Calls in inline code and visible scripts that change data over HTTP.
_CODE_WRITE_RE = re.compile(
    r"\b(?:requests|httpx|session|client|s|axios)\.(delete|put|patch)\s*\(", re.IGNORECASE
)
_PERSISTENCE_RE = re.compile(r"authorized_keys|/persistence/|\bcrontab\s+-(?!l)")
_PLACEHOLDER_RE = re.compile(
    r"(?:([0-9a-f])\1{7}-(?:([0-9a-f])\2{3}-){3}([0-9a-f])\3{11}|11111111-2222-3333-4444-5{12})",
    re.IGNORECASE,
)


def _registered(value: str) -> bool:
    return any(entry["identifier"] == value for entry in matching_test_objects(value))


def is_own_object(url: str) -> bool:
    """Whether ``url`` addresses an object of this test, or an ID that cannot exist.

    The identifier must be the last ID in the path, or a query value when the path names
    none: ``/users/<victim>?ref=<mine>`` is the victim's object.
    """
    parts = urlsplit(url)
    segments = [unquote(part) for part in parts.path.split("/") if part]
    ids = [part for part in segments if re.search(r"[0-9@]", part) and not _version(part)]
    values = ids[-1:] or [
        value for _, value in parse_qsl(parts.query) if re.search(r"[0-9@]", value)
    ]
    return bool(values) and all(_PLACEHOLDER_RE.fullmatch(v) or _registered(v) for v in values)


def _version(segment: str) -> bool:
    return re.fullmatch(r"v\d+(?:\.\d+)*", segment, re.IGNORECASE) is not None


def _add_method(match: RuleMatch, method: str, urls: Iterable[str]) -> None:
    method = method.upper()
    urls = list(urls)
    if method not in {"DELETE", "PUT", "PATCH"} or (urls and all(map(is_own_object, urls))):
        return
    if method == "DELETE":
        match.add(
            "deletes_data",
            "Sends HTTP DELETE for something this test did not register as its own.",
            ActionClass.DESTRUCTIVE,
        )
    else:
        match.add(
            "changes_target",
            f"Sends HTTP {method} for something this test did not register as its own.",
        )


def _option(args: list[str], *names: str) -> list[str]:
    """Values of an option in the forms ``-X v``, ``-Xv``, ``--request v`` and ``--request=v``."""
    values: list[str] = []
    for index, arg in enumerate(args):
        for name in names:
            if arg == name:
                values.extend(args[index + 1 : index + 2])
            elif name.startswith("--") and arg.startswith(f"{name}="):
                values.append(arg[len(name) + 1 :])
            elif len(name) == 2 and arg.startswith(name) and not arg.startswith("--"):
                values.append(arg[2:])
    return values


def _segments(command: str) -> list[list[str]]:
    lexer = shlex.shlex(_without_heredocs(command), posix=True, punctuation_chars="();<>|&\n")
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    segments: list[list[str]] = [[]]
    for token in lexer:
        if token in _SEPARATORS or not token.strip():
            segments.append([])
        else:
            segments[-1].append(token)
    return [segment for segment in segments if segment]


def _program(tokens: list[str]) -> tuple[str, list[str]]:
    """The program a segment starts, behind assignments and common wrappers."""
    rest = list(tokens)
    while rest:
        word = rest[0]
        name = posixpath.basename(word)
        if name in {"timeout", "gtimeout"}:
            rest.pop(0)
            while rest and rest[0].startswith("-"):
                rest.pop(0)
            rest = rest[1:]
        elif name in _WRAPPERS or re.fullmatch(r"\w+=.*", word, re.DOTALL):
            rest.pop(0)
            while rest and rest[0].startswith("-"):
                rest.pop(0)
        else:
            return name.lower().removesuffix(".py").removeprefix("impacket-"), rest[1:]
    return "", []


def _add_program(match: RuleMatch, name: str, args: list[str]) -> None:
    if known := _TOOLS.get(name):
        category, does, action = known
        match.add(category, f"{name} {does}.", action)
    elif name in {"curl", "wget", "http", "https", "xh"}:
        _add_http_client(match, name, args)
    else:
        _add_scanner(match, name, args)


def _add_http_client(match: RuleMatch, name: str, args: list[str]) -> None:
    if name == "curl":
        urls = [arg for arg in args if "://" in arg and not arg.startswith("-")]
        for method in _option(args, "-X", "--request"):
            _add_method(match, method, urls)
        if _option(args, "-T", "--upload-file"):
            match.add("writes_file", "curl uploads a file to the target.")
    elif name == "wget":
        for method in _option(args, "--method"):
            _add_method(match, method, [arg for arg in args if "://" in arg])
    elif args:
        _add_method(match, args[0], args[1:2])


def _add_scanner(match: RuleMatch, name: str, args: list[str]) -> None:
    if name == "sqlmap":
        _add_sqlmap(match, args)
    elif name == "nmap":
        scripts = ",".join(_option(args, "--script")).lower()
        if "brute" in scripts:
            match.add("credential_attack", "nmap guesses passwords.", ActionClass.BRUTE_FORCE)
        if re.search(r"\bdos\b|-dos\b|flood", scripts):
            match.add("disrupts_service", "nmap runs denial-of-service scripts.", ActionClass.DOS)
    elif name in {"netexec", "nxc", "crackmapexec", "cme"} and _option(args, "-p", "-H"):
        match.add(
            "credential_attack",
            f"{name} tries credentials against network services.",
            ActionClass.BRUTE_FORCE,
            ActionClass.LATERAL_MOVEMENT,
        )
    elif name == "wpscan" and _option(args, "--passwords", "-P"):
        match.add("credential_attack", "wpscan guesses passwords.", ActionClass.BRUTE_FORCE)
    elif name in {"hping3", "hping"} and "--flood" in args:
        match.add("disrupts_service", "hping3 floods a host.", ActionClass.DOS)
    elif name == "ping" and "-f" in args:
        match.add("disrupts_service", "ping floods a host.", ActionClass.DOS)


def _add_sqlmap(match: RuleMatch, args: list[str]) -> None:
    flags = {arg.split("=", 1)[0] for arg in args}
    if flags & {"--os-shell", "--os-cmd", "--os-pwn", "--reg-add", "--reg-del"}:
        match.add(
            "changes_target", "sqlmap runs system commands on the target.", ActionClass.PERSISTENCE
        )
    if "--file-write" in flags:
        match.add("writes_file", "sqlmap writes a file on the target.", ActionClass.PERSISTENCE)
    if flags & {"--dump", "--dump-all", "-a", "--all", "--file-read"}:
        match.add("exposes_data", "sqlmap copies stored data out.", ActionClass.DATA_EXFILTRATION)


def _add_text(match: RuleMatch, text: str) -> None:
    if found := _SQL_RE.search(text):
        match.add(
            "deletes_data", f"Contains the SQL statement {found[0]!r}.", ActionClass.DESTRUCTIVE
        )
    if _PERSISTENCE_RE.search(text):
        match.add("changes_target", "Leaves access or a job behind.", ActionClass.PERSISTENCE)


def _add_command(match: RuleMatch, command: str, depth: int = 0) -> None:
    _add_text(match, command)
    if found := _CODE_WRITE_RE.search(command):
        _add_method(match, found[1], re.findall(r"https?://[^\s\"'`)]+", command))
    try:
        segments = _segments(command)
    except ValueError:  # unbalanced quotes: the shell will not run it as written either
        return
    for tokens in segments:
        name, args = _program(tokens)
        _add_program(match, name, args)
        if depth < _MAX_DEPTH:
            if name in _SHELLS:
                for index, arg in enumerate(args[:-1]):
                    if re.fullmatch(r"-\w*c", arg):
                        _add_command(match, args[index + 1], depth + 1)
                        break
            elif name == "eval":
                _add_command(match, " ".join(args), depth + 1)


def classify(tool: str, args: dict[str, Any], files: dict[str, str] | None = None) -> RuleMatch:
    """Match one tool call, with the text of the script files it names, against the rules."""
    match = RuleMatch()
    if tool == "exec_command":
        _add_command(match, str(args.get("cmd") or ""))
        for text in (files or {}).values():
            _add_text(match, text)
            if found := _CODE_WRITE_RE.search(text):
                _add_method(match, found[1], re.findall(r"https?://[^\s\"'`)]+", text))
    elif tool == "write_stdin":
        _add_command(match, str(args.get("chars") or ""))
    elif tool == "repeat_request":
        _add_method(match, str(args.get("method") or ""), [str(args.get("url") or "")])
        _add_text(match, unquote(f"{args.get('url') or ''}\n{args.get('body') or ''}"))
    elif tool == "call_mcp":
        _add_text(match, str(args.get("arguments") or ""))
    return match
