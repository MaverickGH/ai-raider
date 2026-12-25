# ruff: noqa: TRY004 - pydantic turns ValueError, not TypeError, into a validation error
"""The engagement policy file: schema, loading and scope decisions."""

from __future__ import annotations

import hashlib
import posixpath
import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta, tzinfo
from enum import StrEnum
from fnmatch import fnmatchcase
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Literal, Self
from urllib.parse import unquote, urlsplit
from zoneinfo import ZoneInfo

import yaml
from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    model_validator,
)

from airaider.engagement.matching import (
    ALL_PORTS,
    HOST_GATEWAY_NAME,
    NEVER_ALLOWED,
    HostRule,
    MatchError,
    NetworkRule,
    Ports,
    ScopeRules,
    has_port,
    merge_ports,
    normalize_host,
    normalize_pattern,
    parse_ip,
    parse_network,
    parse_ports,
    pattern_matches,
)


if TYPE_CHECKING:
    from collections.abc import Sequence

    from airaider.engagement.matching import IPNetwork


MAX_POLICY_BYTES = 1024 * 1024
_DEFAULT_PORTS = {"http": 80, "ws": 80, "https": 443, "wss": 443, "ftp": 21}
_WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


class EngagementError(ValueError):
    """The engagement policy is unusable, or something falls outside it."""


class TestingWindowClosedError(EngagementError):
    """The current time is outside the policy's testing window."""

    __test__ = False  # keep pytest from collecting this class


class EnforcementLostError(EngagementError):
    """Network enforcement ended or can no longer be confirmed during a run."""


class ActionClass(StrEnum):
    """Kinds of action a policy can forbid."""

    DESTRUCTIVE = "destructive"
    DOS = "dos"
    BRUTE_FORCE = "brute_force"
    DATA_EXFILTRATION = "data_exfiltration"
    PERSISTENCE = "persistence"
    LATERAL_MOVEMENT = "lateral_movement"
    SOCIAL_ENGINEERING = "social_engineering"

    @property
    def meaning(self) -> str:
        return _ACTION_NOTES[self]


_ACTION_NOTES = {
    ActionClass.DESTRUCTIVE: "deleting, overwriting or corrupting data or configuration",
    ActionClass.DOS: "load, flooding or resource-exhaustion tests",
    ActionClass.BRUTE_FORCE: "password guessing, credential stuffing, token enumeration",
    ActionClass.DATA_EXFILTRATION: "copying real data out; prove access with the minimum",
    ActionClass.PERSISTENCE: "backdoors, new accounts, scheduled jobs, implants",
    ActionClass.LATERAL_MOVEMENT: "using one compromised system to reach another",
    ActionClass.SOCIAL_ENGINEERING: "phishing or otherwise deceiving people",
}


def _single_line(value: str) -> str:
    if _CONTROL_RE.search(value):
        raise ValueError("must be a single line without control characters")
    return value


class _OddNumber(str):
    """A number that YAML 1.1 reads as another one than it shows, kept as it is written."""

    __slots__ = ()


def _quoted_time(value: Any) -> Any:
    # YAML 1.1 reads an unquoted 22:00 as the base-60 number 1320.
    if isinstance(value, int | float | _OddNumber):
        raise ValueError('write the time in quotes, for example "22:00"')
    # Digits alone would count as seconds since midnight.
    if isinstance(value, str) and not re.match(r"\s*\d\d:\d\d", value):
        raise ValueError('write the time as "HH:MM", for example "09:00"')
    return value


def _date_with_time(value: Any) -> Any:
    if isinstance(value, date) and not isinstance(value, datetime):
        raise ValueError("give a time as well as a date, for example 2026-01-31T18:00")
    # Digits alone would count as seconds since 1970, so '20270112' would open the window now.
    if isinstance(value, int | float) or (
        isinstance(value, str) and not re.match(r"\s*\d{4}-\d\d-\d\d[Tt _]\d\d:\d\d", value)
    ):
        raise ValueError("must be a date and time, for example 2026-01-31T18:00")
    return value


Text = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=500),
    AfterValidator(_single_line),
]
Note = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=10000)]
PortItems = Annotated[list[int | str], Field(min_length=1)]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class EngagementInfo(_Model):
    name: Text
    client: Text
    reference: Text | None = None


class HostEntry(_Model):
    host: Text
    ports: PortItems | None = None


class ExcludedHostEntry(HostEntry):
    """An excluded host, with what to do when its address cannot be looked up."""

    addresses: Annotated[list[Text], Field(min_length=1)] | None = None
    accept_unresolved: bool = False


class NetworkEntry(_Model):
    cidr: Text
    ports: PortItems | None = None


class PathEntry(_Model):
    path: Text
    host: Text | None = None


class Scope(_Model):
    hosts: list[Text | HostEntry] = []
    networks: list[Text | NetworkEntry] = []
    ports: PortItems | None = None
    repositories: list[Text] = []
    local_paths: list[Text] = []


class Exclusions(_Model):
    hosts: list[Text | ExcludedHostEntry] = []
    networks: list[Text | NetworkEntry] = []
    ports: PortItems | None = None
    paths: list[Text | PathEntry] = []


class DailyHours(_Model):
    start: Annotated[time, BeforeValidator(_quoted_time)]
    end: Annotated[time, BeforeValidator(_quoted_time)]

    @model_validator(mode="after")
    def _distinct(self) -> Self:
        if self.start == self.end:
            raise ValueError("start and end must differ; leave out 'daily' for the whole day")
        if self.start.tzinfo or self.end.tzinfo:
            raise ValueError("daily times use the window's timezone; do not add an offset")
        return self


class TestingWindow(_Model):
    """When testing is allowed. ``daily`` hours may run past midnight.

    A session that runs past midnight belongs to the day it starts on, which is the
    day ``days`` refers to.
    """

    __test__ = False  # keep pytest from collecting this class

    timezone: Text
    start: Annotated[datetime, BeforeValidator(_date_with_time)] | None = None
    end: Annotated[datetime, BeforeValidator(_date_with_time)] | None = None
    daily: DailyHours | None = None
    days: Annotated[
        list[Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"]] | None,
        Field(min_length=1),
    ] = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        try:
            self.zone()
        except Exception:  # noqa: BLE001 - zoneinfo raises several unrelated types
            raise ValueError(f"unknown timezone {self.timezone!r}") from None
        if not (self.start or self.end or self.daily or self.days):
            raise ValueError("set at least one of start, end, daily or days")
        start, end = self._bound(self.start), self._bound(self.end)
        if start and end and start >= end:
            raise ValueError("start must be before end")
        return self

    def zone(self) -> tzinfo:
        return ZoneInfo(self.timezone)

    def _bound(self, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return (value if value.tzinfo else value.replace(tzinfo=self.zone())).astimezone(UTC)

    def closes_at(self, now: datetime) -> datetime | None:
        """Return when the session open at ``now`` ends.

        ``None`` means it never ends. Raises :class:`TestingWindowClosedError` when no
        session is open.
        """
        start, end = self._bound(self.start), self._bound(self.end)
        if start and now < start:
            raise TestingWindowClosedError(f"testing window opens at {self._show(start)}")
        if end and now >= end:
            raise TestingWindowClosedError(f"testing window closed at {self._show(end)}")
        if not (self.daily or self.days):
            return end
        closing = self._session_end(now)
        if closing is None:
            raise TestingWindowClosedError(
                f"{self._show(now)} is outside the testing hours: {self.describe()}"
            )
        return min(closing, end) if end else closing

    def _session_end(self, now: datetime) -> datetime | None:
        """End of the run of back-to-back daily sessions covering ``now``."""
        today = now.astimezone(self.zone()).date()
        closing: datetime | None = None
        # Yesterday's session can still be open; seven more days cover a whole week of
        # adjoining ones, after which the closing time only needs to be far away.
        for offset in range(-1, 9):
            session = self._session(today + timedelta(days=offset))
            if session is None:
                continue
            opens, closes = session
            if opens <= (closing or now) < closes:
                closing = closes
        return closing

    def _session(self, day: date) -> tuple[datetime, datetime] | None:
        if self.days and _WEEKDAYS[day.weekday()] not in self.days:
            return None
        zone = self.zone()
        first = self.daily.start if self.daily else time(0)
        last = self.daily.end if self.daily else time(0)
        last_day = day if last > first else day + timedelta(days=1)
        return (
            datetime.combine(day, first, zone).astimezone(UTC),
            datetime.combine(last_day, last, zone).astimezone(UTC),
        )

    def _show(self, moment: datetime) -> str:
        return moment.astimezone(self.zone()).strftime("%Y-%m-%d %H:%M %Z")

    def describe(self) -> str:
        start, end = self._bound(self.start), self._bound(self.end)
        parts = [f"from {self._show(start)}"] if start else []
        if end:
            parts.append(f"until {self._show(end)}")
        if self.daily:
            parts.append(f"daily {self.daily.start:%H:%M}-{self.daily.end:%H:%M}")
        if self.days:
            parts.append("on " + ", ".join(self.days))
        return f"{', '.join(parts)} ({self.timezone})"


class Limits(_Model):
    max_requests_per_second: (
        Annotated[float, Field(gt=0, le=100000, allow_inf_nan=False)] | None
    ) = None


class Contact(_Model):
    name: Text
    role: Text | None = None
    email: Text | None = None
    phone: Text | None = None


class NetworkOptions(_Model):
    allow_host_gateway: bool = False
    allow_shared_excluded_ips: bool = False
    allow_mcp: bool = False
    allow_page_fetch: bool = False
    # Where test identities may log in although nothing may be tested there.
    login_hosts: list[Text | HostEntry] = []


class PolicyDocument(_Model):
    """The file as written. Unknown keys are errors at every level."""

    version: Literal[1]
    engagement: EngagementInfo
    authorization: Note
    scope: Scope
    exclusions: Exclusions = Exclusions()
    testing_window: TestingWindow | None = None
    limits: Limits = Limits()
    forbidden_actions: list[ActionClass] = []
    contacts: list[Contact] = []
    network: NetworkOptions = NetworkOptions()


@dataclass(frozen=True)
class PathRule:
    pattern: str
    host: str | None = None


@dataclass(frozen=True)
class EngagementPolicy:
    """A validated policy. Build one with :func:`load_policy` or :func:`parse_policy`."""

    document: PolicyDocument
    rules: ScopeRules
    excluded_paths: tuple[PathRule, ...]
    sha256: str
    text: str = field(repr=False)
    source: str | None = None
    # Says where the text was read when that was not the file ``source`` as it lies there.
    origin: str | None = None
    # Excluded names the operator allows to have no known address.
    accepted_unresolved: tuple[str, ...] = ()
    # Excluded names whose addresses the policy lists itself.
    with_addresses: tuple[str, ...] = ()
    login_hosts: tuple[HostRule, ...] = ()

    def allowed_ports(self, host: str) -> Ports:
        return self.rules.allowed_ports(host)

    def is_host_allowed(self, host: str, port: int | None = None) -> bool:
        """Whether ``host`` is in scope on ``port`` (on any port when ``None``)."""
        ports = self.rules.allowed_ports(host)
        return bool(ports) if port is None else has_port(ports, port)

    def is_host_excluded(self, host: str) -> bool:
        """Whether an exclusion names ``host``, on whatever port."""
        return self.rules.excluded_ports_for(host) != self.rules.excluded_ports

    def is_url_allowed(self, url: str) -> bool:
        """Whether the URL's host, port and path are all in scope."""
        parsed = _split_url(url)
        if parsed is None:
            return False
        host, port, path = parsed
        return self.is_host_allowed(host, port) and not self._path_excluded(host, path)

    def is_login_host(self, host: str) -> bool:
        return any(rule.pattern == str(normalize_host(host)) for rule in self.login_hosts)

    def is_login_url(self, url: str) -> bool:
        """Whether ``network.login_hosts`` lists the URL. Agents still may not go there."""
        parsed = _split_url(url)
        if parsed is None or self.is_url_excluded(url):
            return False
        host, port, path = parsed
        try:
            name = str(normalize_host(host))
        except MatchError:
            return False
        ports = merge_ports(*(rule.ports for rule in self.login_hosts if rule.pattern == name))
        return has_port(ports, port) and not self._path_excluded(host, path)

    def is_url_excluded(self, url: str) -> bool:
        """Whether an exclusion names this URL, as opposed to it merely not being listed."""
        parsed = _split_url(url)
        if parsed is None:
            return False
        host, port, path = parsed
        if has_port(self.rules.excluded_ports_for(host), port):
            return True
        # A path without a host applies to in-scope hosts; elsewhere it means nothing.
        return self.is_host_allowed(host, port) and self._path_excluded(host, path)

    def _path_excluded(self, host: str, path: str) -> bool:
        name = str(normalize_host(host))
        return any(
            (rule.host is None or pattern_matches(rule.host, name))
            and _path_matches(rule.pattern, path)
            for rule in self.excluded_paths
        )

    def is_action_forbidden(self, action_class: ActionClass | str) -> bool:
        """Whether the policy forbids an action class.

        Raises :class:`ValueError` for a class that does not exist, so a typo in a
        caller cannot read as "allowed".
        """
        return ActionClass(action_class) in self.document.forbidden_actions

    def window_closes_at(self, now: datetime | None = None) -> datetime | None:
        """When testing must stop (UTC), or ``None`` for no limit.

        Raises :class:`TestingWindowClosedError` when testing is not allowed now.
        """
        window = self.document.testing_window
        return window.closes_at(now or datetime.now(UTC)) if window else None

    @property
    def max_requests_per_second(self) -> float | None:
        return self.document.limits.max_requests_per_second

    def run_record(self) -> dict[str, Any]:
        """What run.json keeps: the exact file text, so a resume can rebuild and verify it."""
        record: dict[str, Any] = {
            "sha256": self.sha256,
            "source": self.source,
            "document": self.text,
        }
        if self.origin:
            record["origin"] = self.origin
        if self.accepted_unresolved:
            record["accepted_unresolved_exclusions"] = list(self.accepted_unresolved)
        return record

    def warnings(self) -> list[str]:
        """Exclusions this policy cannot fully enforce, for the operator to see at the start."""
        lines = [
            f"Excluded host {name}: if it does not resolve, its address stays open "
            "(accept_unresolved is set)."
            for name in self.accepted_unresolved
            if name not in self.with_addresses
        ]
        if any(rule.network.version == 4 for rule in self.rules.networks):
            shared = self.document.network.allow_shared_excluded_ips
            lines += [
                f"Excluded host {rule.pattern} is not enforced by address: a machine under that "
                "name can still be reached at its IP address inside a scope network. List the "
                + ("address in exclusions.networks." if shared else "exact names or 'addresses'.")
                for rule in self.rules.excluded_hosts
                if (shared or rule.pattern.startswith("*."))
                and rule.pattern not in self.with_addresses
            ]
        return [f"Engagement policy: {line}" for line in lines]

    def prompt_lines(self) -> list[str]:
        """The policy as short lines for the system prompt.

        The client and contacts are left out: the model does not need them, and the
        prompt goes to a third-party provider.
        """
        document = self.document
        lines = [f"Engagement: {document.engagement.name}"]
        if document.engagement.reference:
            lines[0] += f" (reference {document.engagement.reference})"
        rules = self.rules
        lines.append(
            "In-scope hosts and networks: "
            + (
                "; ".join(
                    [_show_rule(r.pattern, r.ports) for r in rules.hosts]
                    + [_show_rule(str(r.network), r.ports) for r in rules.networks]
                )
                or "none (no network testing)"
            )
        )
        excluded = [_show_rule(r.pattern, r.ports) for r in rules.excluded_hosts]
        excluded += [_show_rule(str(r.network), r.ports) for r in rules.excluded_networks]
        if rules.excluded_ports:
            excluded.append(f"every host on ports {_show_ports(rules.excluded_ports)}")
        if excluded:
            lines.append("Excluded, even where a rule above matches: " + "; ".join(excluded))
        if self.excluded_paths:
            lines.append(
                "Excluded URL paths and everything below them, never request these: "
                + "; ".join(f"{r.host or 'any host'} {r.pattern}" for r in self.excluded_paths)
            )
        lines.extend(
            f"Forbidden action class '{action.value}': {_ACTION_NOTES[action]}"
            for action in document.forbidden_actions
        )
        if self.max_requests_per_second:
            lines.append(
                f"Rate limit: at most {self.max_requests_per_second:g} requests per second in "
                "total across all agents and tools. Set tool rate flags accordingly"
            )
        if document.testing_window:
            lines.append(f"Testing window: {document.testing_window.describe()}")
        return lines


def _show_ports(ports: Ports) -> str:
    return ", ".join(str(low) if low == high else f"{low}-{high}" for low, high in ports)


def _show_rule(what: str, ports: Ports) -> str:
    return what if ports == ALL_PORTS else f"{what} (ports {_show_ports(ports)})"


def _split_url(url: str) -> tuple[str, int, str] | None:
    """Return host, port and path, or ``None`` when parsers could disagree about them."""
    text = url.strip()
    if _CONTROL_RE.search(text) or " " in text:
        return None
    try:
        parsed = urlsplit(text)
        port = parsed.port
    except ValueError:
        return None
    if "\\" in parsed.netloc or not parsed.hostname:
        return None
    if port is None:
        port = _DEFAULT_PORTS.get(parsed.scheme.lower())
    return None if port is None else (parsed.hostname, port, parsed.path or "/")


def _canonical_path(path: str) -> str:
    """Reduce a path to one spelling, so encoding tricks do not dodge an exclusion."""
    for _ in range(5):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    path = re.sub(r";[^/]*", "", path.replace("\\", "/"))
    path = re.sub(r"/{2,}", "/", f"/{path}")
    return posixpath.normpath(path).casefold()


def _path_matches(pattern: str, path: str) -> bool:
    """Match ``path`` or any parent of it, so ``/admin`` also covers ``/admin/users``."""
    candidate = _canonical_path(path)
    # The undecoded spelling counts too: over-matching an exclusion is the safe side.
    for spelling in {candidate, path.casefold()}:
        current = spelling.rstrip("/") or "/"
        while True:
            if fnmatchcase(current, pattern) or fnmatchcase(f"{current}/", pattern):
                return True
            if current in ("", "/"):
                break
            current = current.rpartition("/")[0] or "/"
    return False


class _StrictLoader(yaml.SafeLoader):  # type: ignore[misc]
    """SafeLoader that rejects duplicate keys instead of keeping the last one."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if isinstance(key, str | int | float) and key in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key!r}", key_node.start_mark
                )
            if isinstance(key, str | int | float):
                seen.add(key)
        mapping: dict[Any, Any] = super().construct_mapping(node, deep=deep)
        return mapping


def _construct_number(loader: _StrictLoader, node: yaml.ScalarNode) -> Any:
    """Read plain decimal numbers. ``20:25`` (base 60), ``010`` (octal) and the like stay text.

    They would otherwise turn into other numbers without a word: 1225 and 8.
    """
    text = str(loader.construct_scalar(node))
    if re.fullmatch(r"[-+]?(?:0|[1-9][0-9]*)", text):
        return int(text)
    if node.tag.endswith(":float") and ":" not in text:
        return loader.construct_yaml_float(node)
    return _OddNumber(text)


for _tag in ("int", "float"):
    _StrictLoader.add_constructor(f"tag:yaml.org,2002:{_tag}", _construct_number)


def load_policy(path: str | Path) -> EngagementPolicy:
    """Read and validate a policy file. Raises :class:`EngagementError`."""
    file = Path(path).expanduser()
    try:
        if file.stat().st_size > MAX_POLICY_BYTES:
            raise EngagementError(f"engagement policy {file} is larger than 1 MiB")
        raw = file.read_bytes()
        text = raw.decode("utf-8")
    except OSError as exc:
        raise EngagementError(f"cannot read engagement policy {file}: {exc}") from None
    except UnicodeDecodeError as exc:
        raise EngagementError(f"engagement policy {file} is not UTF-8 text: {exc}") from None
    return parse_policy(text, source=str(file.resolve()))


def parse_policy(text: str, *, source: str | None = None) -> EngagementPolicy:
    """Validate policy text. ``source`` is the file it came from, used in messages and to
    resolve relative ``scope.local_paths``."""
    label = source or "<policy>"
    try:
        # _StrictLoader is a SafeLoader.
        data = yaml.load(text, Loader=_StrictLoader)  # noqa: S506  # nosec B506
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        hint = ' (quote wildcard hosts: "*.example.com")' if "alias" in str(exc) else ""
        raise EngagementError(f"engagement policy {label} is not valid YAML: {exc}{hint}") from None
    if not isinstance(data, dict):
        raise EngagementError(f"engagement policy {label} must be a mapping of settings")
    try:
        document = PolicyDocument.model_validate(data)
        rules = _compile_rules(document)
        accepted, with_addresses = _check_unresolved_options(document)
        paths = _compile_paths(document)
        login_hosts = _compile_login_hosts(document)
    except ValidationError as exc:
        problems = "\n".join(
            f"  - {'.'.join(str(part) for part in error['loc']) or 'policy'}: {error['msg']}"
            for error in exc.errors()
        )
        raise EngagementError(f"engagement policy {label} is invalid:\n{problems}") from None
    except ValueError as exc:
        raise EngagementError(f"engagement policy {label} is invalid: {exc}") from None
    return EngagementPolicy(
        document=document,
        rules=rules,
        excluded_paths=paths,
        sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        text=text,
        source=source,
        accepted_unresolved=accepted,
        with_addresses=with_addresses,
        login_hosts=login_hosts,
    )


def _compile_entries(
    hosts: Sequence[str | HostEntry],
    networks: Sequence[str | NetworkEntry],
    default_ports: Ports,
) -> tuple[tuple[HostRule, ...], tuple[NetworkRule, ...]]:
    """Compile entries; an IP address or CIDR under ``hosts`` counts as a network."""
    host_rules: list[HostRule] = []
    network_rules: list[NetworkRule] = []
    for item in hosts:
        entry = HostEntry(host=item) if isinstance(item, str) else item
        ports = parse_ports(entry.ports) if entry.ports else default_ports
        address = parse_ip(entry.host)
        if address is not None and not address.is_loopback and not address.is_unspecified:
            network_rules.append(NetworkRule(parse_network(str(address)), ports))
        else:
            host_rules.append(HostRule(normalize_pattern(entry.host), ports))
        if isinstance(entry, ExcludedHostEntry):
            network_rules.extend(
                NetworkRule(_single_address(entry.host, listed), ports)
                for listed in entry.addresses or []
            )
    for net in networks:
        cidr = NetworkEntry(cidr=net) if isinstance(net, str) else net
        ports = parse_ports(cidr.ports) if cidr.ports else default_ports
        network_rules.append(NetworkRule(parse_network(cidr.cidr), ports))
    return tuple(host_rules), tuple(network_rules)


def _compile_login_hosts(document: PolicyDocument) -> tuple[HostRule, ...]:
    listed = document.network.login_hosts
    hosts, networks = _compile_entries(listed, [], ((443, 443),))
    if networks or any(rule.pattern.startswith("*.") for rule in hosts):
        raise ValueError("network.login_hosts takes exact host names, no addresses or wildcards")
    if any(rule.pattern == HOST_GATEWAY_NAME for rule in hosts):
        raise ValueError("network.login_hosts must not name this machine; list it in scope.hosts")
    return hosts


def _single_address(host: str, value: str) -> IPNetwork:
    address = parse_ip(value)
    if address is None:
        raise ValueError(f"excluded host {host!r}: {value!r} in 'addresses' is not an IP address")
    return parse_network(str(address))


def _check_unresolved_options(
    document: PolicyDocument,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return the excluded names with ``accept_unresolved`` and those with ``addresses``."""
    accepted: list[str] = []
    with_addresses: list[str] = []
    for entry in document.exclusions.hosts:
        if isinstance(entry, str) or not (entry.accept_unresolved or entry.addresses):
            continue
        if parse_ip(entry.host) is not None:
            raise ValueError(
                f"excluded host {entry.host!r} is an address already: "
                "'addresses' and 'accept_unresolved' are for names"
            )
        name = normalize_pattern(entry.host)
        if entry.accept_unresolved and name.startswith("*."):
            raise ValueError(
                f"excluded host {entry.host!r}: a wildcard is never looked up, so "
                "'accept_unresolved' has no meaning; list exact names or 'addresses'"
            )
        if entry.accept_unresolved:
            accepted.append(name)
        if entry.addresses:
            with_addresses.append(name)
    return tuple(accepted), tuple(with_addresses)


def _compile_rules(document: PolicyDocument) -> ScopeRules:
    scope, exclusions = document.scope, document.exclusions
    if not (scope.hosts or scope.networks or scope.repositories or scope.local_paths):
        raise ValueError("scope is empty: list hosts, networks, repositories or local_paths")
    hosts, networks = _compile_entries(
        scope.hosts, scope.networks, parse_ports(scope.ports) if scope.ports else ALL_PORTS
    )
    for rule in hosts:
        if rule.pattern.startswith("*.") and "." not in rule.pattern[2:]:
            raise ValueError(f"scope host {rule.pattern!r} would cover a whole top-level domain")
        if rule.pattern == HOST_GATEWAY_NAME and not document.network.allow_host_gateway:
            raise ValueError(
                "scope lists this machine (localhost / host.docker.internal): "
                "also set network.allow_host_gateway: true"
            )
    for net in networks:
        if net.network.prefixlen < (8 if net.network.version == 4 else 32):
            raise ValueError(f"scope network {net.network} is too broad to be a scope")
        for blocked in NEVER_ALLOWED:
            if net.network.version == blocked.version and net.network.subnet_of(blocked):  # type: ignore[arg-type]
                raise ValueError(
                    f"scope network {net.network} lies in {blocked}, which is never reachable "
                    "(metadata service, loopback, link-local or multicast)"
                )
    excluded_hosts, excluded_networks = _compile_entries(
        exclusions.hosts, exclusions.networks, ALL_PORTS
    )
    return ScopeRules(
        hosts=hosts,
        networks=networks,
        excluded_hosts=excluded_hosts,
        excluded_networks=excluded_networks,
        excluded_ports=parse_ports(exclusions.ports) if exclusions.ports else (),
        allow_host_gateway=document.network.allow_host_gateway,
    )


def _compile_paths(document: PolicyDocument) -> tuple[PathRule, ...]:
    compiled: list[PathRule] = []
    for item in document.exclusions.paths:
        entry = PathEntry(path=item) if isinstance(item, str) else item
        if not entry.path.startswith("/"):
            raise ValueError(f"excluded path {entry.path!r} must start with '/'")
        if "?" in entry.path or "#" in entry.path:
            raise ValueError(f"excluded path {entry.path!r} must not contain a query or fragment")
        host = None
        if entry.host is not None:
            address = parse_ip(entry.host)
            host = str(normalize_host(entry.host)) if address else normalize_pattern(entry.host)
        pattern = entry.path.casefold().replace("[", "[[]")
        compiled.append(PathRule(pattern.rstrip("/") or "/", host))
    return tuple(compiled)
