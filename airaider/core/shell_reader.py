"""Split a shell command into the words and commands a shell would see, without running it.

It covers what everyday commands use: quotes, comments, substitutions, here-documents and
redirections. It does not expand variables, aliases or globs. ``shlex`` is not enough here:
it takes any ``#`` for a comment, also in a URL, and knows no substitution.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


class Operator(str):
    """A control operator or redirection, as opposed to the same characters in quotes."""

    __slots__ = ()


@dataclass
class Parsed:
    tokens: list[str] = field(default_factory=list)
    #: Commands inside ``$(...)``, backticks and ``<(...)``.
    nested: list[str] = field(default_factory=list)
    #: Texts of here-documents and here-strings, by the index of their operator in ``tokens``.
    documents: dict[int, str] = field(default_factory=dict)
    #: ``False`` when a quote or bracket is never closed.
    complete: bool = True


@dataclass
class Command:
    words: list[str]
    #: What the command reads from a here-document or here-string.
    documents: list[str]
    #: Whether it reads the output of the command before it.
    piped: bool


SEPARATORS = frozenset({";", ";;", "&", "&&", "|", "|&", "||", "(", ")", "\n"})

_OPERATOR_RE = re.compile(r"<<<|<<-|<<|&>>|&>|>>|>&|<&|>\||<>|[<>]\(|<|>|;;|&&|\|\||\|&|[;&|()\n]")
_DELIMITER_RE = re.compile(r"[ \t]*((?:'[^'\n]*'|\"[^\"\n]*\"|\\.|[^\s;|&<>()'\"\\])+)")
_ANSI = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "v": "\v"}
_ANSI_CODE_RE = re.compile(r"x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|([0-7]{1,3})")


class _UnclosedError(ValueError):
    pass


def _closing_bracket(text: str, start: int) -> int:
    """Index of the bracket that closes the one before ``start``."""
    depth, i = 1, start
    while i < len(text):
        char = text[i]
        if char == "\\":
            i += 1
        elif char == "'":
            i = _find(text, "'", i + 1)
        elif char == '"':
            i = _closing_quote(text, i + 1)
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if not depth:
                return i
        i += 1
    raise _UnclosedError


def _closing_quote(text: str, start: int) -> int:
    i = start
    while i < len(text):
        if text[i] == "\\":
            i += 1
        elif text[i] == '"':
            return i
        elif text.startswith("$(", i):
            i = _closing_bracket(text, i + 2)
        i += 1
    raise _UnclosedError


def _find(text: str, what: str, start: int) -> int:
    end = text.find(what, start)
    if end < 0:
        raise _UnclosedError
    return end


def _closing_backtick(text: str, start: int) -> int:
    i = start
    while i < len(text):
        if text[i] == "\\":
            i += 1
        elif text[i] == "`":
            return i
        i += 1
    raise _UnclosedError


class _Reader:
    def __init__(self, text: str) -> None:
        self.text = text
        self.parsed = Parsed()
        self.word: list[str] | None = None
        self.open_documents: list[tuple[int, str, bool, bool]] = []

    def read(self) -> Parsed:
        try:
            self._read()
        except (_UnclosedError, RecursionError):
            self.parsed.complete = False
        self._end_word()
        return self.parsed

    def _add(self, text: str) -> None:
        if self.word is None:
            self.word = []
        self.word.append(text)

    def _end_word(self) -> None:
        if self.word is not None:
            self.parsed.tokens.append("".join(self.word))
            self.word = None

    def _read(self) -> None:
        text, i = self.text, 0
        while i < len(text):
            char = text[i]
            if char in " \t\r":
                self._end_word()
                i += 1
            elif char == "#" and self.word is None:
                end = text.find("\n", i)
                i = len(text) if end < 0 else end
            elif char == "\\":
                if text[i + 1 : i + 2] != "\n":
                    self._add(text[i + 1 : i + 2])
                i += 2
            elif char == "'":
                end = _find(text, "'", i + 1)
                self._add(text[i + 1 : end])
                i = end + 1
            elif char == '"' or text.startswith('$"', i):
                start = i + (2 if char == "$" else 1)
                end = _closing_quote(text, start)
                self._add(self._expand(text[start:end], '"\\$`'))
                i = end + 1
            elif text.startswith("$'", i):
                i = self._ansi_quoted(i + 2)
            elif text.startswith("$(", i) or char == "`":
                end = self._substitution(i)
                self._add(text[i:end])
                i = end
            elif match := _OPERATOR_RE.match(text, i):
                i = self._operator(match[0], match.end())
            else:
                self._add(char)
                i += 1

    def _expand(self, text: str, escapable: str) -> str:
        """The value of a double-quoted text; its substitutions are kept and noted."""
        result: list[str] = []
        i = 0
        while i < len(text):
            if text[i] == "\\" and i + 1 < len(text):
                follower = text[i + 1]
                if follower != "\n":
                    result.append(follower if follower in escapable else f"\\{follower}")
                i += 2
            elif text.startswith("$(", i) or text[i] == "`":
                end = self._substitution(i, text)
                result.append(text[i:end])
                i = end
            else:
                result.append(text[i])
                i += 1
        return "".join(result)

    def _substitution(self, start: int, text: str | None = None) -> int:
        text = self.text if text is None else text
        if text[start] == "`":
            end = _closing_backtick(text, start + 1)
            self.parsed.nested.append(re.sub(r"\\([`\\$])", r"\1", text[start + 1 : end]))
        else:
            end = _closing_bracket(text, start + 2)
            self.parsed.nested.append(text[start + 2 : end])
        return end + 1

    def _ansi_quoted(self, i: int) -> int:
        text, value = self.text, []
        while i < len(text) and text[i] != "'":
            if text[i] != "\\":
                value.append(text[i])
                i += 1
            elif code := _ANSI_CODE_RE.match(text, i + 1):
                digits = code[1] or code[2]
                value.append(chr(int(digits, 16) if digits else int(code[3], 8)))
                i = code.end()
            else:
                follower = text[i + 1 : i + 2]
                value.append(_ANSI.get(follower, follower))
                i += 2
        if i >= len(text):
            raise _UnclosedError
        self._add("".join(value))
        return i + 1

    def _operator(self, operator: str, end: int) -> int:
        if operator in ("<(", ">("):
            close = _closing_bracket(self.text, end)
            self.parsed.nested.append(self.text[end:close])
            self._add(self.text[end - 2 : close + 1])
            return close + 1
        self._end_word()
        self.parsed.tokens.append(Operator(operator))
        if operator in ("<<", "<<-") and (match := _DELIMITER_RE.match(self.text, end)):
            raw = match[1]
            quoted = any(char in raw for char in "'\"\\")
            delimiter = re.sub(r"['\"\\]", "", raw)
            index = len(self.parsed.tokens) - 1
            self.open_documents.append((index, delimiter, operator == "<<-", quoted))
            return match.end()
        return self._documents(end) if operator == "\n" else end

    def _documents(self, i: int) -> int:
        """Read the here-documents announced on the line that just ended."""
        for index, delimiter, strip_tabs, quoted in self.open_documents:
            lines: list[str] = []
            while i < len(self.text):
                end = self.text.find("\n", i)
                end = len(self.text) if end < 0 else end
                line = self.text[i:end]
                i = end + 1
                if strip_tabs:
                    line = line.lstrip("\t")
                if line.rstrip("\r") == delimiter:
                    break
                lines.append(line)
            body = "\n".join(lines)
            self.parsed.documents[index] = body if quoted else self._expand(body, "\\$`")
        self.open_documents = []
        return i


def read_shell(command: str) -> Parsed:
    return _Reader(command).read()


def commands(parsed: Parsed) -> list[Command]:
    """The simple commands in order, with redirections left in their words."""
    found = [Command([], [], piped=False)]
    here_string = False
    for index, piece in enumerate(parsed.tokens):
        if isinstance(piece, Operator) and piece in SEPARATORS:
            found.append(Command([], [], piped=piece in ("|", "|&")))
            here_string = False
            continue
        if here_string:
            found[-1].documents.append(piece)
            here_string = False
            continue
        if isinstance(piece, Operator):
            here_string = piece == "<<<"
            if index in parsed.documents:
                found[-1].documents.append(parsed.documents[index])
            if piece in ("<<<", "<<", "<<-"):
                continue
        found[-1].words.append(piece)
    return [command for command in found if command.words or command.documents]
