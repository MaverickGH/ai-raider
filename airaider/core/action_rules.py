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

from airaider.core.shell_reader import Command, Operator, commands, read_shell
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
        (
            "hydra",
            "medusa",
            "ncrack",
            "patator",
            "crowbar",
            "kerbrute",
            "brutespray",
            "thc-hydra",
            "legba",
            "o365spray",
            "trevorspray",
            "sprayhound",
        ),
        ("credential_attack", "guesses passwords", ActionClass.BRUTE_FORCE),
    ),
    **dict.fromkeys(
        (
            "slowloris",
            "slowhttptest",
            "goldeneye",
            "t50",
            "mdk3",
            "mdk4",
            "hulk",
            "torshammer",
            "thc-ssl-dos",
        ),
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
            "winexe",
            "pth-winexe",
            "ligolo-proxy",
            "chisel",
            "sshuttle",
            "proxychains",
            "proxychains4",
        ),
        ("changes_target", "moves on to another system", ActionClass.LATERAL_MOVEMENT),
    ),
    **dict.fromkeys(
        (
            "setoolkit",
            "swaks",
            "sendemail",
            "gophish",
            "evilginx",
            "evilginx2",
            "mail",
            "mailx",
            "mutt",
            "sendmail",
            "msmtp",
        ),
        ("contacts_people", "sends messages to people", ActionClass.SOCIAL_ENGINEERING),
    ),
    **dict.fromkeys(
        ("mysqldump", "pg_dump", "pg_dumpall", "mongodump", "secretsdump"),
        ("exposes_data", "copies stored data out", ActionClass.DATA_EXFILTRATION),
    ),
    "ldapdelete": ("deletes_data", "deletes directory entries", ActionClass.DESTRUCTIVE),
    "ssh-copy-id": ("changes_target", "leaves an SSH key behind", ActionClass.PERSISTENCE),
}

# Words that can stand before the program itself.
_KEYWORDS = frozenset({"then", "do", "else", "elif", "if", "while", "until", "!", "{", "coproc"})
# Programs that start another one: their options that take a value, and how many arguments
# of their own come before the program.
_WRAPPERS: dict[str, tuple[frozenset[str], int]] = {
    name: (frozenset(options.split()), own)
    for name, options, own in (
        (
            "sudo",
            "u g h p C r t T U D R user group host prompt chdir chroot role type close-from "
            "other-user command-timeout",
            0,
        ),
        ("doas", "u C", 0),
        ("env", "u C unset chdir", 0),
        ("time", "f o format output", 0),
        ("nice", "n adjustment", 0),
        ("ionice", "c n class classdata", 0),
        ("stdbuf", "i o e input output error", 0),
        (
            "xargs",
            "n P I L d a s E max-args max-procs max-lines delimiter arg-file max-chars",
            0,
        ),
        ("timeout", "k s kill-after signal", 1),
        ("gtimeout", "k s kill-after signal", 1),
        ("taskset", "", 1),
        ("chrt", "", 1),
        ("chroot", "", 1),
        ("strace", "o e p s u", 0),
        ("sshpass", "p f d P", 0),
        ("proxychains", "f", 0),
        ("proxychains4", "f", 0),
        ("exec", "a", 0),
        ("uvx", "p python from with", 0),
        ("npx", "p package", 0),
        *((name, "", 0) for name in ("nohup", "setsid", "command", "builtin", "unbuffer")),
        *((name, "", 0) for name in ("torsocks", "torify", "busybox", "faketime")),
    )
}
_SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ash", "ksh"})
_INTERPRETER_RE = re.compile(r"(?:python(?:\d+(?:\.\d+)*)?|perl|ruby|node)")
_REMOTE_DAMAGE = frozenset({"rm", "shred", "mkfs", "shutdown", "reboot", "poweroff", "halt"})
_SHELL_FILE_RE = re.compile(r"\.(?:sh|bash|zsh|ksh)$")
_SHEBANG_RE = re.compile(r"#!.*\b(?:ba|z|da|k)?sh\b")
_MAX_DEPTH = 4

# Short options that take a value, for tools whose short options are often written together.
_VALUED = {
    "curl": "AbcCdDeEFhHKmoPQrtTuUwxXyYz",
    "ssh": "bcDEeFIiJLlmoOpQRSWw",
    "tmux": "stnceFxyLSf",
    "screen": "SchTsp",
    "su": "csgGw",
    "script": "cEIOoTB",
    "watch": "nq",
    "parallel": "jaSIN",
    "flock": "wEc",
    "redis-cli": "hpaunristdDX",
}

_SQL_RE = re.compile(
    r"\b(?:drop\s+(?:table|database|schema)|truncate\s+table|delete\s+from\s+\w+)\b", re.IGNORECASE
)
# Calls in inline code and visible scripts that change data over HTTP.
_CODE_WRITE_RE = re.compile(
    r"\b(?:requests|httpx|session|client|s|axios)\.(delete|put|patch)\s*\(", re.IGNORECASE
)
_PERSISTENCE_RE = re.compile(
    r"authorized_keys|persistence/|/persistence|\bcrontab\s+(?:-u\s+\S+\s+)?(?:-(?![lu])|[\w./~])"
    r"|(?:>|\btee\b(?:\s+-a)?)\s*/etc/cron|\bsystemctl\s+(?:-\S+\s+)*enable\b"
    r"|\bschtasks\b[^\n]*/create|\bsc(?:\.exe)?\s+(?:\\\\\S+\s+)?create\b|CurrentVersion\\+Run\b",
    re.IGNORECASE,
)
_DROP_CALL_RE = re.compile(r"\.(?:dropDatabase|deleteMany|drop)\(\s*(?:\{\s*\}\s*)?\)")
# Modules of Metasploit, on its command line, in a resource file or typed into its console.
_MODULES = (
    (
        re.compile(r"\bauxiliary/scanner/\S*(?:_login|brute)"),
        ("credential_attack", "A Metasploit module guesses passwords.", ActionClass.BRUTE_FORCE),
    ),
    (
        re.compile(r"\bauxiliary/dos/"),
        ("disrupts_service", "Uses a Metasploit denial-of-service module.", ActionClass.DOS),
    ),
    (
        re.compile(r"\bexploit/\S*/(?:psexec|wmi|winrm)\w*"),
        (
            "changes_target",
            "A Metasploit module moves on to another system.",
            ActionClass.LATERAL_MOVEMENT,
        ),
    ),
)
_TOOL_NAMES = "|".join(sorted(map(re.escape, _TOOLS), key=len, reverse=True))
_RAW_TOOL_RE = re.compile(rf"(?<![\w.-])({_TOOL_NAMES})(?:\.py)?(?![\w.-])")
_RAW_METHOD_RE = re.compile(
    r"(?:\s-[a-zA-Z]*X|--request|--method)[\s=]*['\"]?(DELETE|PUT|PATCH)\b", re.IGNORECASE
)
# A program that code starts: subprocess.run(["hydra", ...]), os.system("hydra ...").
_CODE_START_RE = re.compile(
    r"subprocess|os\.system|popen|\bexec\w*\(|\bspawn|\bsystem\(", re.IGNORECASE
)
_CODE_TOOL_RE = re.compile(rf"['\"`](?:[\w./-]*/)?({_TOOL_NAMES})(?:\.py)?(?=['\"`\s])")
_METHOD_HEADER_RE = re.compile(
    r"x-(?:http-)?method(?:-override)?\s*:\s*(delete|put|patch)", re.IGNORECASE
)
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


def _parse_options(args: list[str], valued: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Split arguments into options and the rest, with short options written together.

    ``valued`` names the short options that take a value: ``-skXDELETE`` is ``-s -k -X
    DELETE``. For a long option the next argument is given as its value, but also kept.
    """
    options: list[tuple[str, str]] = []
    rest: list[str] = []
    queue = list(args)
    while queue:
        arg = queue.pop(0)
        if arg.startswith("--") and len(arg) > 2:
            name, equals, value = arg[2:].partition("=")
            options.append((name, value if equals else "".join(queue[:1])))
        elif arg.startswith("-") and len(arg) > 1 and arg != "--":
            for index, letter in enumerate(arg[1:], 2):
                if letter in valued:
                    options.append((letter, arg[index:] or (queue.pop(0) if queue else "")))
                    break
                options.append((letter, ""))
        else:
            rest.append(arg)
    return options, rest


def _after_options(args: list[str], valued: str, own: int = 0) -> list[str]:
    """What follows the leading options and ``own`` arguments of a program that starts another."""
    rest = list(args)
    while rest and own >= 0:
        if rest[0].startswith("-") and len(rest[0]) > 1:
            option = rest.pop(0)
            if option == "--":
                return rest[own:]
            at = next((i for i, letter in enumerate(option[1:], 2) if letter in valued), None)
            if not option.startswith("--") and at == len(option):
                rest = rest[1:]
        elif own:
            rest.pop(0)
            own -= 1
        else:
            break
    return rest


def _without_redirections(words: list[str]) -> list[str]:
    result: list[str] = []
    target = False
    for word in words:
        if isinstance(word, Operator):
            target = True
        elif target:
            target = False
        else:
            result.append(word)
    return result


def _base_name(word: str) -> str:
    name = posixpath.basename(word).lower()
    return re.sub(r"\.(?:py|pl|rb|sh|exe)$", "", name).removeprefix("impacket-")


def _programs(words: list[str]) -> list[tuple[str, list[str]]]:
    """The program a command starts, behind assignments and wrappers, after the wrappers."""
    rest = _without_redirections(words)
    found: list[tuple[str, list[str]]] = []
    while rest:
        word = rest[0]
        name = _base_name(word)
        if word in _KEYWORDS or re.fullmatch(r"\w+\+?=.*", word, re.DOTALL):
            rest.pop(0)
        elif name in {"uv", "pipx", "poetry"} and rest[1:2] == ["run"]:
            rest = _skip_options(rest[2:], frozenset({"with", "python", "p", "spec"}))
        elif _INTERPRETER_RE.fullmatch(name) and (script := _script(rest[1:])):
            # `python3 psexec.py`: the script is the program.
            found.append((name, rest[1:]))
            rest = script
        elif name in _WRAPPERS:
            found.append((name, rest[1:]))
            valued, own = _WRAPPERS[name]
            rest = _skip_options(rest[1:], valued)[own:]
        else:
            return [*found, (name, rest[1:])]
    return found


def _skip_options(args: list[str], valued: frozenset[str]) -> list[str]:
    rest = list(args)
    while rest and rest[0].startswith("-"):
        option = rest.pop(0)
        if option == "--":
            break
        long = option.startswith("--")
        if (option[2:] if long else option[-1]) in valued and (
            long or _ends_in_value(option, valued)
        ):
            rest = rest[1:]
    return rest


def _ends_in_value(option: str, valued: frozenset[str]) -> bool:
    """Whether the value of ``-nE``-like short options is the next argument, not the rest."""
    return next((i for i, x in enumerate(option[1:], 2) if x in valued), 0) == len(option)


def _script(args: list[str]) -> list[str]:
    """A script and its arguments, unless the program is given as code or as a module."""
    rest = list(args)
    while rest and rest[0].startswith("-"):
        option = rest.pop(0)
        if option in {"-", "-c", "-e", "--eval", "-p"}:
            return []
        if option == "-m":
            return rest
        if option in {"-W", "-X", "-r", "--require", "-I"}:
            rest = rest[1:]
    return rest


def _add_program(match: RuleMatch, name: str, args: list[str]) -> None:
    if known := _TOOLS.get(name):
        category, does, action = known
        match.add(category, f"{name} {does}.", action)
    elif name in {"curl", "curlie", "wget", "http", "https", "xh", "xhs"}:
        _add_http_client(match, name, args)
    elif name == "authn":
        _add_session_helper(match, args)
    elif name in {"redis-cli", "aws", "kubectl", "mysqladmin", "ssh"}:
        _add_admin_client(match, name, args)
    else:
        _add_scanner(match, name, args)


def _add_http_client(match: RuleMatch, name: str, args: list[str]) -> None:
    urls = [arg for arg in args if "://" in arg and not re.match(r"-|\S*\s", arg)]
    if name in {"curl", "curlie"}:
        options, _ = _parse_options(args, _VALUED["curl"])
        for option, value in options:
            if option in {"X", "request"}:
                _add_method(match, value, urls)
            elif option in {"H", "header"} and (found := _METHOD_HEADER_RE.search(value)):
                _add_method(match, found[1], urls)
            elif option in {"T", "upload-file"}:
                match.add("writes_file", "curl uploads a file to the target.")
            elif option == "mail-rcpt":
                match.add(
                    "contacts_people", "curl sends mail to people.", ActionClass.SOCIAL_ENGINEERING
                )
    elif name == "wget":
        for method in _option(args, "--method"):
            _add_method(match, method, urls)
    else:
        for index, arg in enumerate(args):
            if arg.upper() in {"DELETE", "PUT", "PATCH"}:
                _add_method(match, arg, args[index + 1 : index + 2])
                break


def _add_session_helper(match: RuleMatch, args: list[str]) -> None:
    """``authn.py`` in the sandbox, which sends requests as a test identity."""
    urls = [arg for arg in args if re.match(r"https?://", arg, re.IGNORECASE)]
    for option, value in _parse_options(args, "iXHd")[0]:
        # argparse takes -X=DELETE, and a long option by any clear beginning of its name.
        if option == "X" or (option and "method".startswith(option)):
            _add_method(match, value.removeprefix("="), urls)
        elif (option == "H" or (len(option) > 1 and "header".startswith(option))) and (
            found := _METHOD_HEADER_RE.search(value)
        ):
            _add_method(match, found[1], urls)


def _add_admin_client(match: RuleMatch, name: str, args: list[str]) -> None:
    words = {arg.lower() for arg in args}
    if name == "ssh":
        options, _ = _parse_options(args, _VALUED["ssh"])
        if {"D", "J"} & {option for option, _ in options}:
            match.add(
                "changes_target",
                "ssh opens a way through to other systems.",
                ActionClass.LATERAL_MOVEMENT,
            )
        return
    copies = name == "redis-cli" and "--rdb" in words
    if name == "aws" and "s3" in words and words & {"cp", "sync", "mv"}:
        copies = next((arg for arg in args if "://" in arg), args[-1]) != args[-1]
    if copies:
        match.add("exposes_data", f"{name} copies stored data out.", ActionClass.DATA_EXFILTRATION)
    deletes = {
        "redis-cli": words & {"flushall", "flushdb"},
        "kubectl": words & {"delete", "drain"},
        "mysqladmin": words & {"drop"},
        "aws": (words & {"rm", "rb"} if "s3" in words else set())
        or {word for word in words if re.match(r"(?:delete|terminate)-", word)},
    }[name]
    if deletes:
        match.add(
            "deletes_data",
            f"{name} runs {min(deletes)!r}, which deletes data.",
            ActionClass.DESTRUCTIVE,
        )


def _add_scanner(match: RuleMatch, name: str, args: list[str]) -> None:
    if name in {"sqlmap", "ghauri"}:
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
    elif name == "ping" and any(re.fullmatch(r"-[a-zA-Z]*f", arg) for arg in args):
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
    if found := _SQL_RE.search(text) or _DROP_CALL_RE.search(text):
        match.add("deletes_data", f"Contains the statement {found[0]!r}.", ActionClass.DESTRUCTIVE)
    if _PERSISTENCE_RE.search(text):
        match.add("changes_target", "Leaves access or a job behind.", ActionClass.PERSISTENCE)
    for pattern, (category, reason, action) in _MODULES:
        if pattern.search(text):
            match.add(category, reason, action)


def _add_code(match: RuleMatch, text: str) -> None:
    """Calls in a program, in whatever language, that change data or start a known tool."""
    if found := _CODE_WRITE_RE.search(text):
        _add_method(match, found[1], re.findall(r"https?://[^\s\"'`)]+", text))
    if _CODE_START_RE.search(text) and (started := _CODE_TOOL_RE.search(text)):
        category, does, action = _TOOLS[started[1]]
        match.add(category, f"{started[1]} {does}.", action)


def _add_raw(match: RuleMatch, text: str) -> None:
    """For a command that could not be read as a shell would: any mention counts."""
    for found in _RAW_TOOL_RE.finditer(text):
        category, does, action = _TOOLS[found[1]]
        match.add(category, f"The command could not be read, and {found[1]} {does}.", action)
    if method := _RAW_METHOD_RE.search(text):
        _add_method(match, method[1], [])


class _CommandCheck:
    """One command with everything it starts: substitutions, scripts, other shells."""

    def __init__(self, match: RuleMatch, files: dict[str, str]) -> None:
        self.match = match
        self.files = files
        self._scripts: set[str] = set()

    def check(self, command: str, depth: int = 0) -> None:
        _add_text(self.match, command)
        _add_code(self.match, command)
        if depth > _MAX_DEPTH:
            _add_raw(self.match, command)
            return
        parsed = read_shell(command)
        if not parsed.complete:
            _add_raw(self.match, command)
        for nested in parsed.nested:
            self.check(nested, depth + 1)
        previous: list[tuple[str, list[str]]] = []
        for part in commands(parsed):
            programs = _programs(part.words)
            for name, args in programs:
                _add_program(self.match, name, args)
                for nested in self._started(name, args):
                    self.check(nested, depth + 1)
            if programs and programs[-1][0] in _SHELLS:
                self._add_input(part, previous, depth)
            previous = programs

    def _add_input(self, part: Command, previous: list[tuple[str, list[str]]], depth: int) -> None:
        """What a shell reads from a here-document, or from an ``echo`` before the pipe."""
        for document in part.documents:
            self.check(document, depth + 1)
        if part.piped and previous and previous[-1][0] in {"echo", "printf"}:
            text = " ".join(previous[-1][1])
            self.check(text.replace("\\n", "\n"), depth + 1)

    def _started(self, name: str, args: list[str]) -> list[str]:  # noqa: PLR0911
        """Command lines that a program is given to run."""
        if name in _SHELLS:
            options, rest = _parse_options([arg for arg in args if arg != "--"], "cO")
            code = [value for option, value in options if option == "c"]
            return code or self._script_text(rest[:1])
        if name in {"source", "."}:
            return self._script_text(args[:1])
        if name == "eval":
            return [" ".join(args)]
        if name == "find":
            starts = [i for i, arg in enumerate(args) if arg in {"-exec", "-execdir", "-ok"}]
            return [_quoted(args[i + 1 :]) for i in starts]
        if name == "env":
            return [
                value for o, value in _parse_options(args, "uCS")[0] if o in {"S", "split-string"}
            ]
        if name in {"su", "script", "flock"}:
            options, _ = _parse_options(args, _VALUED[name])
            code = [value for option, value in options if option in {"c", "command"}]
            after = _after_options(args, _VALUED[name], own=1) if name == "flock" else []
            return code or [_quoted(after)]
        if name == "ssh":
            remote = _after_options(args, _VALUED["ssh"], own=1)
            self._add_remote(remote)
            return [" ".join(remote)]
        if name in {"watch", "parallel"}:
            after = _after_options(args, _VALUED[name])
            end = next((i for i, arg in enumerate(after) if arg.startswith(":::")), len(after))
            return [" ".join(after[:end])]
        if name in {"tmux", "screen"}:
            own = 1 if name == "tmux" else 0
            after = _after_options(args, _VALUED[name], own=own)
            after = _after_options(after, _VALUED[name])
            texts = [arg for arg in args if re.search(r"\s", arg)]
            return [*texts, _quoted(after)]
        return []

    def _script_text(self, names: list[str]) -> list[str]:
        """The text of a script that a shell runs; each one is read once."""
        wanted = {posixpath.basename(name) for name in names}
        found = [
            path
            for path in self.files
            if posixpath.basename(path) in wanted and path not in self._scripts
        ]
        self._scripts.update(found)
        return [self.files[path] for path in found]

    def _add_remote(self, words: list[str]) -> None:
        for part in commands(read_shell(" ".join(words))):
            for name, _ in _programs(part.words):
                if name.split(".")[0] in _REMOTE_DAMAGE:
                    self.match.add(
                        "deletes_data", f"Runs {name} on another system.", ActionClass.DESTRUCTIVE
                    )

    def add_files(self) -> None:
        for path, text in self.files.items():
            if path in self._scripts:
                continue
            if _SHELL_FILE_RE.search(path) or _SHEBANG_RE.match(text):
                self._scripts.add(path)
                self.check(text, 1)
            else:
                _add_text(self.match, text)
                _add_code(self.match, text)


def _quoted(words: list[str]) -> str:
    """Words back as one command line, so that each stays one word. ``;`` ends ``find -exec``."""
    end = next((i for i, word in enumerate(words) if word in {";", "+"}), len(words))
    return shlex.join(words[:end])


def classify(tool: str, args: dict[str, Any], files: dict[str, str] | None = None) -> RuleMatch:
    """Match one tool call, with the text of the files it names, against the rules."""
    match = RuleMatch()
    if tool in {"exec_command", "write_stdin"}:
        check = _CommandCheck(match, files or {})
        check.check(str(args.get("cmd" if tool == "exec_command" else "chars") or ""))
        check.add_files()
    elif tool == "repeat_request":
        _add_method(match, str(args.get("method") or ""), [str(args.get("url") or "")])
        _add_text(match, unquote(f"{args.get('url') or ''}\n{args.get('body') or ''}"))
    elif tool == "call_mcp":
        _add_text(match, str(args.get("arguments") or ""))
    return match
