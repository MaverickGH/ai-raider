"""Stable finding identity across runs.

A finding is written by a language model, so its title and prose change from run
to run. This module reduces it to the parts that describe *where* and *what* the
weakness is, and hashes those:

- ``dependency`` - CVE, ecosystem, package and manifest path;
- ``code`` - CWE, repo-relative file and the vulnerable lines of code. Line numbers
  are deliberately not hashed when a snippet exists, so code added above the sink
  does not change the identity;
- ``route`` - CWE, host, method, normalized endpoint and parameter;
- ``general`` - CWE, host and title, for findings that name no location at all.

Two findings are the :data:`SAME` only on that evidence, and only when it is specific:
a line number without the code, a part of a snippet, a short snippet far from its old
line, a broad CWE on a route or an access control CWE without the method is not.
Anything close but not certain is :data:`POSSIBLE` and is always shown to a person, never
merged: a wrong merge would hide a live vulnerability behind an old triage decision.

Known limits (documented in ``docs/usage/findings-lifecycle.mdx``): the parameter is
not a stored field and is read from the text; the model may pick a different CWE or
location for the same bug; ``general`` findings depend on the title. All of these
degrade to a possible match.

Every input is untrusted: fields may be missing, of the wrong type, or hostile, and
nothing here raises on them.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, fields
from typing import Any
from urllib.parse import urlsplit

from airaider.report.sarif import _class_keyword, _sarif_uri
from airaider.report.url_masking import mask_data


FINGERPRINT_VERSION = "air1"
FINGERPRINT_RE = re.compile(r"^air1-[0-9a-f]{32}$")

SAME = "same"
POSSIBLE = "possible"
DIFFERENT = "different"

_MAX_TEXT = 20_000
_MAX_FIELD = 500
_MAX_ANCHORS = 40
_HTTP_METHODS = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"}
)
_LOOPBACK_HOSTS = frozenset(
    {"localhost", "127.0.0.1", "0.0.0.0", "::1", "host.docker.internal"}  # nosec B104
)
_DEFAULT_PORTS = {"http": 80, "https": 443}

# One URL serves many operations here, so the path alone does not tell two bugs apart.
_SHARED_ENDPOINTS = frozenset({"/", "/graphql", "/api/graphql", "/rpc", "/jsonrpc", "/xmlrpc.php"})

# CWEs a model uses interchangeably for one bug. Only ever a hint for a possible match.
_FAMILIES: dict[str, frozenset[int]] = {
    "access": frozenset({284, 285, 287, 306, 425, 566, 639, 862, 863, 1220}),
    "sqli": frozenset({89, 564, 943}),
    "xss": frozenset({79, 80, 83, 87, 116}),
    "path": frozenset({22, 23, 35, 36, 73, 98}),
    "exec": frozenset({74, 77, 78, 88, 94, 95, 1336}),
    "info": frozenset({200, 201, 209, 215, 497, 532, 538, 548}),
    "secret": frozenset({256, 259, 312, 321, 522, 540, 615, 798}),
    "ssrf": frozenset({441, 918}),
    "redirect": frozenset({601}),
    "crypto": frozenset({326, 327, 328, 916}),
    "resource": frozenset({307, 400, 770, 799, 1333}),
}
# CWEs that name a whole class of problems. On one route they cover a harmless version
# header as well as a dump of all accounts, so the route alone does not identify a finding.
_BROAD_CWES = frozenset(
    {16, 20, 74, 119, 200, 201, 209, 264, 269, 284, 285, 287, 310, 345, 400}
    | {610, 664, 668, 669, 682, 691, 693, 697, 703, 707, 710}
)
# So few lines are often boilerplate that a file repeats in many functions. They count only
# near the old line, which leaves room for an import or a few lines added above.
_SHORT_SNIPPET = 3
_NEAR_LINES = 20
# For these a missing parameter name means we do not know which input is affected.
_PARAMETER_FAMILIES = frozenset({"sqli", "xss", "path", "exec", "ssrf", "redirect"})

_CWE_RE = re.compile(r"CWE[\s:_-]*0*(\d{1,6})|^\s*0*(\d{1,6})\s*$", re.IGNORECASE)
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_UUID_RE = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.IGNORECASE)
_LONG_HEX_RE = re.compile(r"[0-9a-f]{16,}", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(r"\{[^{}]*\}|<[^<>]*>|\[[^\[\]]*\]|:[A-Za-z_]\w*|\$\{?\w+\}?")
_ENDPOINT_SPLIT_RE = re.compile(r"\s*[,;\n]\s*|\s+(?:and|и)\s+")

# Every repeat below has a limit, because these run over long text from a target.
_NAME = r"([A-Za-z_][\w.\-]{0,63})"
_KIND = r"(?:parameters?|params?|fields?|headers?|cookies?|arguments?)"
_KIND_RU = r"(?:параметр|пол[еяю]|заголов|аргумент)[а-яё]{0,10}"
_PARAMETER_RES = (
    re.compile(rf"[`'\"«]{_NAME}[`'\"»]\s{{1,9}}(?:\w{{1,40}}\s{{1,9}})?{_KIND}\b", re.IGNORECASE),
    re.compile(
        rf"(?:\b{_KIND}|{_KIND_RU})\s{{0,9}}:?\s{{0,9}}[`'\"«]{_NAME}[`'\"»]", re.IGNORECASE
    ),
    re.compile(
        rf"\b{_NAME}\s{{1,9}}"
        rf"(?:(?:query|body|path|form|json|url|post|get|request)\s{{1,9}})?{_KIND}\b",
        re.IGNORECASE,
    ),
    re.compile(rf"{_KIND_RU}\s{{1,9}}{_NAME}\b", re.IGNORECASE),
)
_NOT_PARAMETERS = frozenset(
    {
        "a",
        "an",
        "the",
        "this",
        "that",
        "these",
        "any",
        "all",
        "some",
        "each",
        "every",
        "its",
        "your",
        "user",
        "input",
        "query",
        "body",
        "post",
        "get",
        "put",
        "url",
        "uri",
        "path",
        "form",
        "json",
        "request",
        "http",
        "https",
        "response",
        "hidden",
        "vulnerable",
        "unsanitized",
        "unvalidated",
        "controlled",
        "supplied",
        "same",
        "following",
        "single",
        "multiple",
        "other",
        "in",
        "of",
        "via",
        "through",
        "and",
        "or",
        "with",
        "from",
        "to",
        "host-header",
        "search-query",
        "custom",
        "security",
        "missing",
        "affected",
        "injectable",
        "string",
        "template",
    }
)

_SECRET_LITERAL_RE = re.compile(r"\"[^\"]*\"|'[^']*'|`[^`]*`|(?<=[=:])\s*\S+")


@dataclass(frozen=True)
class Identity:
    """The wording-independent description of one finding."""

    kind: str
    weakness: str
    host: str = ""
    method: str = ""
    endpoint: str = ""
    parameter: str = ""
    file: str = ""
    line: int = 0
    end_line: int = 0
    code: tuple[str, ...] = ()
    cve: str = ""
    ecosystem: str = ""
    package: str = ""
    manifest: str = ""
    # Extra words that separate findings the fields above cannot tell apart.
    detail: str = ""

    @property
    def fingerprint(self) -> str:
        if self.kind == "dependency":
            parts = [self.cve, self.ecosystem, self.package, self.manifest]
        elif self.kind == "code":
            where = list(self.code) if self.code else [f"line:{self.line}"]
            parts = [self.weakness, self.file, *where]
        elif self.kind == "route":
            parts = [self.weakness, self.host, self.method, self.endpoint, self.parameter]
        else:
            parts = [self.weakness, self.host]
        payload = json.dumps([self.kind, parts, self.detail], ensure_ascii=True)
        digest = hashlib.sha256(payload.encode("ascii")).hexdigest()
        return f"{FINGERPRINT_VERSION}-{digest[:32]}"

    def to_dict(self) -> dict[str, Any]:
        """Non-empty fields only, in declaration order, for the triage file and JSON."""
        data = {key: value for key, value in asdict(self).items() if value}
        if self.code:
            data["code"] = list(self.code)
        return data

    @classmethod
    def from_dict(cls, data: Any) -> Identity:
        """Rebuild an identity, raising ``ValueError`` on anything malformed."""
        if not isinstance(data, dict):
            raise ValueError("must be a mapping")  # noqa: TRY004 - one error type for bad files
        known = {field.name for field in fields(cls)}
        unknown = sorted(str(key) for key in data if key not in known)
        if unknown:
            raise ValueError(f"has unknown fields: {', '.join(unknown)}")
        values: dict[str, Any] = {}
        for key, value in data.items():
            if key in ("line", "end_line"):
                if type(value) is not int or value < 0:
                    raise ValueError(f"{key} must be a positive integer")
                values[key] = value
            elif key == "code":
                if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                    raise ValueError("code must be a list of strings")
                values[key] = tuple(value)
            elif not isinstance(value, str):
                raise ValueError(f"{key} must be a string")
            else:
                values[key] = value
        if values.get("kind") not in ("dependency", "code", "route", "general"):
            raise ValueError("kind must be dependency, code, route or general")
        values.setdefault("weakness", "")
        return cls(**values)


def _text(value: Any, limit: int = _MAX_FIELD) -> str:
    if isinstance(value, bool) or not isinstance(value, str | int | float):
        return ""
    return str(value)[:limit].strip()


def _words(text: str) -> str:
    return " ".join(sorted(set(re.findall(r"\w+", text.lower()))))[:_MAX_FIELD]


def weakness_of(report: dict[str, Any]) -> str:
    """``CWE-89``, or a class keyword from the title when no CWE was given."""
    match = _CWE_RE.search(_text(report.get("cwe")))
    if match:
        return f"CWE-{match.group(1) or match.group(2)}"
    keyword = _class_keyword(_text(report.get("title")))
    return f"class:{keyword}" if keyword else ""


def _family(weakness: str) -> str:
    if weakness.startswith("CWE-") and weakness[4:].isdigit():
        number = int(weakness[4:])
        for name, members in _FAMILIES.items():
            if number in members:
                return name
    return weakness


def _is_broad(weakness: str) -> bool:
    """Whether the weakness says too little to tell two findings on one route apart."""
    number = weakness.removeprefix("CWE-")
    return number == weakness or int(number) in _BROAD_CWES


def _normalize_host(raw: str) -> str:
    """Host with a non-default port. Loopback spellings collapse to ``localhost``."""
    text = raw.strip()
    if not text or any(char.isspace() for char in text):
        return ""
    has_scheme = "://" in text
    try:
        parts = urlsplit(text if has_scheme else f"//{text}")
        host, port = (parts.hostname or "").rstrip("."), parts.port
    except ValueError:
        return ""
    if not host or (not has_scheme and "." not in host and ":" not in host and host != "localhost"):
        return ""
    if host in _LOOPBACK_HOSTS:
        host = "localhost"
    if port is None or port == _DEFAULT_PORTS.get(parts.scheme):
        return host
    return f"{host}:{port}"


def _normalize_path(raw: str) -> str:
    path = raw.split("#", 1)[0].split("?", 1)[0]
    segments: list[str] = []
    for segment in path.split("/"):
        if not segment:
            continue
        dynamic = (
            segment.isdigit()
            or _PLACEHOLDER_RE.fullmatch(segment)
            or _UUID_RE.fullmatch(segment)
            or _LONG_HEX_RE.fullmatch(segment)
        )
        segments.append("{}" if dynamic else segment)
    return "/" + "/".join(segments)


def _split_endpoint(raw: str) -> tuple[str, str, str, list[str]]:
    """Return ``(host, methods, paths, query names)`` from a free-form endpoint field."""
    hosts: list[str] = []
    methods: set[str] = set()
    paths: set[str] = set()
    names: list[str] = []
    for part in _ENDPOINT_SPLIT_RE.split(raw):
        words = part.strip().strip("`'\"").split()
        while words and words[0].upper().strip(":") in _HTTP_METHODS:
            methods.add(words.pop(0).upper().strip(":"))
        if not words:
            continue
        location = words[0].strip("`'\"")
        if "://" in location:
            try:
                parsed = urlsplit(location)
            except ValueError:
                continue
            if host := _normalize_host(location):
                hosts.append(host)
            location = parsed.path + (f"?{parsed.query}" if parsed.query else "")
            location = location or "/"
        elif not location.startswith("/"):
            host_part, slash, rest = location.partition("/")
            host = _normalize_host(host_part) if slash else ""
            if host:
                hosts.append(host)
                location = f"/{rest}"
            else:
                location = f"/{location}"
        paths.add(_normalize_path(location))
        if "?" in location:
            query = location.split("?", 1)[1].split("#", 1)[0]
            names.extend(pair.split("=", 1)[0] for pair in query.split("&") if pair)
    host = hosts[0] if hosts else ""
    return host, ",".join(sorted(methods)), ",".join(sorted(paths))[:_MAX_FIELD], names


def _parameter_of(report: dict[str, Any], query_names: list[str]) -> str:
    """Best-effort affected input name: from the prose, else a lone query key."""
    known = {name.lower() for name in query_names if name}
    for key in ("title", "poc_description", "description", "technical_analysis"):
        text = _text(report.get(key), _MAX_TEXT)
        for pattern in _PARAMETER_RES:
            for match in pattern.finditer(text):
                name = match.group(1).lower().strip(".-")
                if name and name not in _NOT_PARAMETERS:
                    return name
    return next(iter(known)) if len(known) == 1 else ""


def _code_anchors(snippet: Any, weakness: str) -> tuple[str, ...]:
    """Short per-line hashes of the snippet, ignoring layout.

    Literals of secret-type findings are masked first: the hashes go into a file
    that gets committed, and must not let anyone confirm a guessed password.
    """
    text = _text(snippet, _MAX_TEXT)
    mask = _family(weakness) == "secret" or not weakness.startswith("CWE-")
    anchors: list[str] = []
    for raw_line in text.splitlines():
        line = _SECRET_LITERAL_RE.sub("?", raw_line) if mask else raw_line
        line = "".join(line.split())
        if sum(char.isalnum() for char in line) < 4:
            continue
        anchor = hashlib.sha256(line.encode("utf-8", "replace")).hexdigest()[:8]
        if anchor not in anchors:
            anchors.append(anchor)
    return tuple(anchors[:_MAX_ANCHORS])


def _code_location(report: dict[str, Any]) -> tuple[str, int, int, Any] | None:
    locations = report.get("code_locations")
    for location in locations if isinstance(locations, list) else []:
        if not isinstance(location, dict):
            continue
        name = _text(location.get("file"))
        uri = _sarif_uri(name) if name else None
        start, end = location.get("start_line"), location.get("end_line")
        if uri is None or type(start) is not int or start < 1:
            continue
        last = end if type(end) is int and end >= start else start
        return uri, start, last, location.get("snippet")
    return None


def identify(report: dict[str, Any]) -> Identity:
    """Reduce one finding to its :class:`Identity`. Never raises on bad field types.

    Credentials in URLs are masked first, because the files of a run hold them masked.
    """
    report = mask_data(report)
    weakness = weakness_of(report)
    cve_match = _CVE_RE.search(_text(report.get("cve")))
    cve = cve_match.group(0).upper() if cve_match else ""
    raw_dependency = report.get("dependency_metadata")
    dependency: dict[str, Any] = raw_dependency if isinstance(raw_dependency, dict) else {}
    package = _text(dependency.get("package_name")).lower()
    if cve and package:
        # Same key as airaider.report.dedupe._dependency_identity, which cannot be
        # imported here because it loads the whole agents SDK.
        return Identity(
            kind="dependency",
            weakness=weakness,
            cve=cve,
            ecosystem=_text(dependency.get("package_ecosystem")).lower(),
            package=package,
            manifest=_text(dependency.get("manifest_path")),
        )

    host, methods, endpoint, names = _split_endpoint(_text(report.get("endpoint")))
    host = host or _normalize_host(_text(report.get("target")))
    declared = _HTTP_METHODS.intersection(
        re.findall(r"[A-Z]+", _text(report.get("method")).upper())
    )
    methods = ",".join(sorted(declared)) or methods
    title_words = _words(_text(report.get("title")))
    common: dict[str, Any] = {"weakness": weakness, "host": host, "cve": cve}

    if location := _code_location(report):
        uri, start, end, snippet = location
        return Identity(
            kind="code",
            file=uri,
            line=start,
            end_line=end,
            code=_code_anchors(snippet, weakness),
            method=methods,
            endpoint=endpoint,
            **common,
        )
    if endpoint:
        parameter = _parameter_of(report, names)
        ambiguous = (
            endpoint in _SHARED_ENDPOINTS
            or _is_broad(weakness)
            or (not parameter and _family(weakness) in _PARAMETER_FAMILIES)
        )
        return Identity(
            kind="route",
            method=methods,
            endpoint=endpoint,
            parameter=parameter,
            detail=title_words if ambiguous else "",
            **common,
        )
    return Identity(kind="general", detail=title_words, **common)


def identify_all(reports: list[dict[str, Any]]) -> list[Identity]:
    """Identify every finding of one run, keeping distinct findings apart.

    A run has already been deduplicated, so two of its findings with one fingerprint
    are two bugs our fields cannot separate. Their titles are mixed in, which makes
    them comparable only by wording and so turns cross-run hits into possible matches.
    """
    identities = [identify(report) for report in reports]
    seen: dict[str, int] = {}
    for identity in identities:
        seen[identity.fingerprint] = seen.get(identity.fingerprint, 0) + 1
    return [
        Identity(
            **{
                **asdict(identity),
                "detail": f"{identity.detail} | {_words(_text(report.get('title')))}".strip(" |"),
            }
        )
        if seen[identity.fingerprint] > 1
        else identity
        for identity, report in zip(identities, reports, strict=True)
    ]


def _similar_words(first: str, second: str) -> bool:
    a, b = set(first.split()), set(second.split())
    return bool(a and b) and len(a & b) / len(a | b) >= 0.5


def _related(a: Identity, b: Identity) -> bool:
    return bool(a.weakness) and (
        a.weakness == b.weakness or _family(a.weakness) == _family(b.weakness)
    )


def _is_strong(a: Identity, b: Identity) -> bool:
    """Whether equal fingerprints are enough to call two findings the same.

    A file and a line number describe a place, not the code in it, and a few lines such as
    ``cursor.execute(query)`` can stand in several functions of a file. On one route,
    reading and deleting the order of someone else are two access control findings, which
    only the method tells apart.
    """
    if a.kind == "route":
        return bool(a.method) or _family(a.weakness) != "access"
    if a.kind != "code":
        return True
    if not (a.weakness and a.code):
        return False
    moved = abs(a.line - b.line)
    if len(a.code) == 1:
        return moved == 0
    return len(a.code) > _SHORT_SNIPPET or moved <= _NEAR_LINES


def _possible(a: Identity, b: Identity) -> bool:  # noqa: PLR0911
    if a.cve and a.cve == b.cve:
        # One CVE in two named packages is two findings; anything vaguer is unclear.
        return not (a.package and b.package) or a.package == b.package
    if "dependency" in (a.kind, b.kind):
        return False
    related = _related(a, b)
    if a.file and b.file:
        if a.file == b.file:
            overlap = a.line <= b.end_line and b.line <= a.end_line
            return related or overlap
        renamed = a.file.rsplit("/", 1)[-1] == b.file.rsplit("/", 1)[-1]
        return related and (renamed or bool(a.code and a.code == b.code))
    if a.endpoint and b.endpoint:
        shared = set(a.endpoint.split(",")) & set(b.endpoint.split(","))
        same_input = bool(a.parameter) and a.parameter == b.parameter
        return bool(shared) and (related or same_input)
    if a.host and b.host and a.host != b.host:
        return False
    if a.kind == b.kind == "general":
        return related or _similar_words(a.detail, b.detail)
    # One side names a place and the other does not.
    return related and "general" in (a.kind, b.kind)


def compare_identities(a: Identity, b: Identity) -> str:
    """Return :data:`SAME`, :data:`POSSIBLE` or :data:`DIFFERENT`."""
    if a.fingerprint == b.fingerprint:
        return SAME if _is_strong(a, b) else POSSIBLE
    return POSSIBLE if _possible(a, b) else DIFFERENT


def match_identities(
    old: list[Identity], new: list[Identity]
) -> tuple[dict[int, int], dict[int, list[int]]]:
    """Pair two lists: ``({new: old} same matches, {new: [old]} possible matches)``."""
    same: dict[int, int] = {}
    possible: dict[int, list[int]] = {}
    for index, identity in enumerate(new):
        verdicts = [compare_identities(other, identity) for other in old]
        if SAME in verdicts:
            same[index] = verdicts.index(SAME)
        elif near := [n for n, verdict in enumerate(verdicts) if verdict == POSSIBLE]:
            possible[index] = near
    return same, possible


__all__ = [
    "DIFFERENT",
    "FINGERPRINT_RE",
    "POSSIBLE",
    "SAME",
    "Identity",
    "compare_identities",
    "identify",
    "identify_all",
    "match_identities",
    "weakness_of",
]
