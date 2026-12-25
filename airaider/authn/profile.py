"""The ``--auth-profile`` file: strict loading, no secret values in it or in its errors."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Annotated, Any, Literal, cast
from urllib.parse import urljoin

import yaml
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from airaider.authn import scope
from airaider.authn.redaction import add_secret
from airaider.authn.secret_refs import (
    SecretError,
    check_reference,
    is_reference,
    read_private_file,
    resolve,
)
from airaider.authn.totp import TotpGenerator


ANONYMOUS = "anonymous"

_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}")
_MAX_FILE_BYTES = 1_000_000
_USERNAME = "{username}"
#: "admin" or "alice" are ordinary words: masking them would damage paths and reports.
_PLAIN_WORD = re.compile(r"[A-Za-z]+")


class ProfileError(ValueError):
    """The profile cannot be used. The message never contains a secret."""


def _one_line(text: str) -> str:
    if not text.strip() or len(text) > 300 or any(ord(char) < 0x20 for char in text):
        raise ValueError("must be one non-empty line of at most 300 characters")
    return text.strip()


SecretRef = Annotated[str, AfterValidator(check_reference)]
Line = Annotated[str, AfterValidator(_one_line)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


class Check(_Strict):
    """The logged-in indicator."""

    url: Line
    status: int = Field(default=200, ge=100, le=599)
    text: Line | None = None
    absent_text: Line | None = None
    #: Text that names the logged-in user; ``{username}`` is the user name of the identity.
    user: Line | None = None


class Totp(_Strict):
    secret: SecretRef
    digits: int = Field(default=6, ge=6, le=8)
    period: int = Field(default=30, ge=15, le=120)
    algorithm: Literal["SHA1", "SHA256", "SHA512"] = "SHA1"


class Hook(_Strict):
    """An operator command that prints a code or a link. It runs without a shell."""

    command: list[Line] = Field(min_length=1)
    timeout: int = Field(default=120, ge=1, le=900)
    #: What it contacts, as host or host:port. Needed under an engagement policy, which can
    #: check the names but not what the command does.
    hosts: list[Line] | None = Field(default=None, max_length=20)

    @field_validator("hosts")
    @classmethod
    def _plain_hosts(cls, value: list[str] | None) -> list[str] | None:
        for host in value or []:
            if re.search(r"[/@?#\\\s]", host):
                raise ValueError("write each host as host or host:port")
        return value


class _WithOtp(_Strict):
    totp: Totp | None = None
    otp_command: Hook | None = None

    @model_validator(mode="after")
    def _one_source(self) -> _WithOtp:
        if self.totp and self.otp_command:
            raise ValueError("use either totp or otp_command, not both")
        return self


class FormAuth(_WithOtp):
    method: Literal["form"]
    login_url: Line
    username: Line
    password: SecretRef | None = None
    username_field: Line | None = None
    password_field: Line | None = None
    otp_field: Line | None = None
    magic_link_command: Hook | None = None
    extra_fields: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _has_a_proof(self) -> FormAuth:
        if not (self.password or self.otp_command or self.magic_link_command):
            raise ValueError("needs password, otp_command or magic_link_command")
        return self


class JsonAuth(_WithOtp):
    method: Literal["json"]
    login_url: Line
    username: Line
    password: SecretRef
    username_field: Line = "username"
    password_field: Line = "password"  # noqa: S105  # nosec B105 - a field name
    otp_field: Line = "otp"
    extra_fields: dict[str, Any] = Field(default_factory=dict)
    #: Dotted path of the token in the answer; without it the session is in cookies.
    token_path: Line | None = None
    header: Line = "Authorization"
    prefix: str = "Bearer "


class BrowserAuth(_WithOtp):
    method: Literal["browser"]
    login_url: Line
    username: Line
    password: SecretRef
    username_selector: Line | None = None
    password_selector: Line | None = None
    submit_selector: Line | None = None
    otp_selector: Line | None = None


class BasicAuth(_Strict):
    method: Literal["basic"]
    username: Line
    password: SecretRef


class BearerAuth(_Strict):
    method: Literal["bearer"]
    token: SecretRef


class ApiKeyAuth(_Strict):
    method: Literal["api_key"]
    header: Line
    value: SecretRef


class CookieAuth(_Strict):
    method: Literal["cookies"]
    cookies: SecretRef


class StorageStateAuth(_Strict):
    method: Literal["storage_state"]
    file: Line


class ClientCredentialsAuth(_Strict):
    method: Literal["oauth2_client_credentials"]
    token_url: Line
    client_id: Line
    client_secret: SecretRef
    scope: Line | None = None
    audience: Line | None = None
    client_auth: Literal["basic", "body"] = "basic"


class PasswordGrantAuth(_Strict):
    method: Literal["oauth2_password"]
    token_url: Line
    username: Line
    password: SecretRef
    client_id: Line | None = None
    client_secret: SecretRef | None = None
    scope: Line | None = None
    audience: Line | None = None
    client_auth: Literal["basic", "body"] = "basic"


class NoAuth(_Strict):
    method: Literal["none"]


AuthMethod = Annotated[
    FormAuth
    | JsonAuth
    | BrowserAuth
    | BasicAuth
    | BearerAuth
    | ApiKeyAuth
    | CookieAuth
    | StorageStateAuth
    | ClientCredentialsAuth
    | PasswordGrantAuth
    | NoAuth,
    Field(discriminator="method"),
]


class IdentityEntry(_Strict):
    role: Line
    owns: list[Line] = Field(default_factory=list, max_length=50)
    origin: Line | None = None
    auth_origin: Line | None = None
    required: bool = True
    check: Check | None = None
    max_login_attempts: int | None = Field(default=None, ge=1, le=10)
    auth: AuthMethod


class ProfileFile(_Strict):
    version: Literal[1]
    origin: Line | None = None
    check: Check | None = None
    verify_tls: bool = True
    max_login_attempts: int = Field(default=2, ge=1, le=10)
    health_interval: int = Field(default=120, ge=15, le=3600)
    allow_plaintext_secrets: bool = False
    identities: dict[str, IdentityEntry] = Field(min_length=1, max_length=20)

    @field_validator("identities")
    @classmethod
    def _names(cls, value: dict[str, IdentityEntry]) -> dict[str, IdentityEntry]:
        for name, entry in value.items():
            if not _NAME.fullmatch(name):
                raise ValueError("identity names use letters, digits, '_' and '-' (32 at most)")
            if (name == ANONYMOUS) != isinstance(entry.auth, NoAuth):
                raise ValueError(f"method none belongs to the identity {ANONYMOUS}, and only to it")
        return value


@dataclass(frozen=True)
class Identity:
    """One identity with absolute URLs and resolved secrets."""

    name: str
    role: str
    owns: tuple[str, ...]
    origin: str
    login_origin: str
    required: bool
    check: Check
    check_url: str
    #: The user the check page must show, or "" if the profile does not say.
    check_user: str
    max_login_attempts: int
    auth: Any
    secrets: dict[str, str]
    username: str
    totp: TotpGenerator | None

    def __repr__(self) -> str:
        return f"Identity({self.name!r})"

    @property
    def method(self) -> str:
        return str(self.auth.method)

    @property
    def is_anonymous(self) -> bool:
        return isinstance(self.auth, NoAuth)


@dataclass(frozen=True)
class AuthProfile:
    path: Path
    sha256: str
    verify_tls: bool
    health_interval: int
    identities: dict[str, Identity]


class _UniqueKeyLoader(yaml.SafeLoader):  # type: ignore[misc]
    """PyYAML keeps the last of two equal keys, which would silently drop an identity."""


def _unique_mapping(loader: _UniqueKeyLoader, node: yaml.MappingNode) -> dict[Any, Any]:
    seen: set[str] = set()
    for key_node, _ in node.value:
        if isinstance(key_node, yaml.ScalarNode):
            if key_node.value in seen:
                raise ProfileError(f"line {key_node.start_mark.line + 1}: duplicate key")
            seen.add(key_node.value)
    return cast("dict[Any, Any]", yaml.SafeLoader.construct_mapping(loader, node, deep=True))


_UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping)


def _parse(text: str) -> ProfileFile:
    try:
        data = yaml.load(text, Loader=_UniqueKeyLoader)  # noqa: S506  # nosec B506 - SafeLoader
    except yaml.YAMLError as exc:
        # str(exc) quotes the file, which may hold a pasted password.
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark is not None else ""
        raise ProfileError(f"not valid YAML{where}") from None
    if not isinstance(data, dict):
        raise ProfileError("must be a YAML mapping")
    try:
        return ProfileFile.model_validate(data)
    except ValidationError as exc:
        problems = [
            f"{'.'.join(str(part) for part in error['loc']) or 'profile'}: {error['msg']}"
            for error in exc.errors(include_input=False, include_url=False, include_context=False)
        ]
        raise ProfileError("; ".join(problems)) from None


def _absolute(base: str, url: str, what: str) -> str:
    absolute = urljoin(f"{base}/", url)
    try:
        origin = scope.host_side(scope.parse_origin(absolute))
    except scope.ScopeError as exc:
        raise ProfileError(f"{what} {exc}") from None
    if origin != base:
        raise ProfileError(f"{what} is on {origin}, but the declared origin is {base}")
    return absolute


def _origin(url: str, what: str) -> str:
    try:
        return scope.host_side(scope.parse_origin(url))
    except scope.ScopeError as exc:
        raise ProfileError(f"{what} {exc}") from None


def _collect_secrets(
    name: str, model: BaseModel, *, base_dir: Path, allow_plain: bool
) -> dict[str, str]:
    """Resolve every reference of an auth block and start masking the values."""
    found: dict[str, str] = {}
    for field in ("password", "token", "value", "cookies", "client_secret"):
        reference = getattr(model, field, None)
        if reference:
            found[field] = resolve(reference, base_dir=base_dir, allow_plain=allow_plain)
    totp = getattr(model, "totp", None)
    if totp is not None:
        found["totp"] = resolve(totp.secret, base_dir=base_dir, allow_plain=allow_plain)
    if isinstance(model, StorageStateAuth):
        found["file"] = read_private_file(base_dir / Path(model.file).expanduser())
    for field, value in found.items():
        if field != "file":
            add_secret(value, f"{name} {field}")
        if field == "totp":
            add_secret("".join(value.split()).upper(), f"{name} totp")
    return found


def _build_identity(
    name: str, entry: IdentityEntry, document: ProfileFile, *, base_dir: Path, default_origin: str
) -> Identity:
    raw_origin = entry.origin or document.origin or default_origin
    if not raw_origin:
        raise ProfileError("has no origin; set origin in the profile or pass --target")
    origin = _origin(raw_origin, "origin")
    login_origin = _origin(entry.auth_origin, "auth_origin") if entry.auth_origin else origin
    for field in ("login_url", "token_url"):
        if url := getattr(entry.auth, field, None):
            _absolute(login_origin, url, field)
    header = getattr(entry.auth, "header", None)
    if header is not None and not _HEADER_NAME.fullmatch(header):
        raise ProfileError("header is not a valid HTTP header name")
    check = entry.check or document.check
    if check is None:
        if not isinstance(entry.auth, NoAuth):
            raise ProfileError(
                "has no check; without a logged-in indicator a failed login looks like a success"
            )
        check = Check(url="/")
    secrets = _collect_secrets(
        name, entry.auth, base_dir=base_dir, allow_plain=document.allow_plaintext_secrets
    )
    username = getattr(entry.auth, "username", None) or ""
    if is_reference(username):
        username = resolve(
            username, base_dir=base_dir, allow_plain=document.allow_plaintext_secrets
        )
    if isinstance(entry.auth, NoAuth):
        check = check.model_copy(update={"user": None})
    if check.user and _USERNAME in check.user and not username:
        raise ProfileError(
            f"check.user contains {_USERNAME}, but the method {entry.auth.method} has no user "
            "name; give the identity its own check"
        )
    totp: Totp | None = getattr(entry.auth, "totp", None)
    try:
        generator = (
            TotpGenerator(
                secrets["totp"], digits=totp.digits, period=totp.period, algorithm=totp.algorithm
            )
            if totp is not None
            else None
        )
    except ValueError as exc:
        raise ProfileError(str(exc)) from None
    return Identity(
        name=name,
        role=entry.role,
        owns=tuple(entry.owns),
        origin=origin,
        login_origin=login_origin,
        required=entry.required,
        check=check,
        check_url=_absolute(origin, check.url, "check.url"),
        check_user=(check.user or "").replace(_USERNAME, username),
        max_login_attempts=entry.max_login_attempts or document.max_login_attempts,
        auth=entry.auth,
        secrets=secrets,
        username=username,
        totp=generator,
    )


@dataclass(frozen=True)
class HostUses:
    """What a profile takes from this machine: files it reads and commands it runs."""

    secret_files: list[tuple[str, Path]]
    #: Every ``otp_command`` and ``magic_link_command`` with its identity.
    commands: list[tuple[str, list[str]]]
    #: Where the commands start.
    directory: Path = Path()


def host_uses(path: str | Path) -> HostUses:
    """What the profile would read or run, without reading or running any of it."""
    _, document, _, base_dir = _read(path)
    uses = HostUses([], [], base_dir)
    for name, entry in document.identities.items():
        auth = entry.auth
        totp = getattr(auth, "totp", None)
        fields = ("username", "password", "token", "value", "cookies", "client_secret")
        references = [getattr(auth, field, None) for field in fields]
        references.append(totp.secret if totp else None)
        files = [text[5:] for text in references if text and text.startswith("file:")]
        if isinstance(auth, StorageStateAuth):
            files.append(auth.file)
        uses.secret_files.extend((name, base_dir / Path(text).expanduser()) for text in files)
        for field in ("otp_command", "magic_link_command"):
            if hook := getattr(auth, field, None):
                uses.commands.append((name, list(hook.command)))
    return uses


def _read(path: str | Path) -> tuple[Path, ProfileFile, bytes, Path]:
    """The profile as written: its path, content, raw bytes and base directory."""
    file = Path(path).expanduser()
    try:
        with file.open("rb") as handle:
            raw = handle.read(_MAX_FILE_BYTES + 1)
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ProfileError(f"{file}: cannot be read ({type(exc).__name__})") from None
    if len(raw) > _MAX_FILE_BYTES:
        raise ProfileError(f"{file}: too large")
    try:
        return file, _parse(text), raw, file.resolve().parent
    except ProfileError as exc:
        raise ProfileError(f"{file}: {exc}") from None


def load_profile(path: str | Path, *, default_origin: str = "") -> AuthProfile:
    """Load a profile, resolve its secrets and register them for masking."""
    file, document, raw, base_dir = _read(path)
    try:
        if document.allow_plaintext_secrets:
            read_private_file(file)
    except SecretError as exc:
        raise ProfileError(f"{file}: {exc}") from None

    identities: dict[str, Identity] = {}
    generators: dict[tuple[bytes, int, int, str], TotpGenerator] = {}
    for name, entry in document.identities.items():
        try:
            identity = _build_identity(
                name, entry, document, base_dir=base_dir, default_origin=default_origin
            )
            if identity.totp is not None:
                # One seed gives one code per time step, however many identities use it.
                shared = generators.setdefault(identity.totp.settings, identity.totp)
                identity = replace(identity, totp=shared)
            identities[name] = identity
        except (ProfileError, SecretError) as exc:
            raise ProfileError(f"{file}: identity {name}: {exc}") from None
    for name, identity in identities.items():
        user = identity.username
        referenced = is_reference(getattr(identity.auth, "username", None) or "")
        if (
            referenced
            and not _PLAIN_WORD.fullmatch(user)
            and not any(user in n for n in identities)
        ):
            add_secret(user, f"{name} user name")
    for owner in identities.values():
        for field, value in owner.secrets.items():
            if field != "file" and any(value in name for name in identities):
                raise ProfileError(
                    f"{file}: identity {owner.name}: the {field} is part of an identity name, so "
                    "masking it would hide the name too; rename the identity"
                )
    return AuthProfile(
        path=file.resolve(),
        sha256=hashlib.sha256(raw).hexdigest(),
        verify_tls=document.verify_tls,
        health_interval=document.health_interval,
        identities=identities,
    )
