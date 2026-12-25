"""Turn an identity into a session, on this machine.

Nothing here runs in the sandbox, so passwords and TOTP seeds never reach it, its proxy
history or the model.
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
import re
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import IO, TYPE_CHECKING, Any
from urllib.parse import quote, unquote, urljoin

from airaider.authn import scope
from airaider.authn.client import (
    LeftOriginError,
    OriginClient,
    Page,
    RequestFailedError,
    Session,
    domain_matches,
)
from airaider.authn.redaction import MIN_SECRET_LENGTH, add_secret
from airaider.config.loader import load_settings


if TYPE_CHECKING:
    from pathlib import Path

    from airaider.authn.profile import Hook, Identity


#: Shorter cookie values are flags and languages, not session identifiers.
_MIN_SESSION_VALUE = 8
_MAX_STEPS = 5
#: A code or a link is one short line.
_MAX_HOOK_OUTPUT = 64 * 1024
#: Variables that give access to the models and services AI-Raider itself uses.
_MODEL_SECRETS = frozenset(
    {
        "LLM_API_KEY",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "OPENROUTER_API_KEY",
        "LLM_EXTRA_HEADERS",
        "DEDUPE_LLM_API_KEY",
        "DEDUPE_LLM_EXTRA_HEADERS",
        "PERPLEXITY_API_KEY",
        "EXA_API_KEY",
        "POSTMAN_API_KEY",
    }
)
_TEXT_TYPES = frozenset({"text", "email", "tel", "number", "password", ""})
_USER_HINT = re.compile(r"user|e-?mail|login|account|identifier", re.IGNORECASE)
_OTP_HINT = re.compile(r"otp|2fa|mfa|two.?factor|passcode|verif|one.?time|^code$", re.IGNORECASE)
_ERROR_CODE = re.compile(r"[a-z_]{1,40}")
_JWT = re.compile(r"(?<![\w-])[\w-]{8,}\.[\w-]{8,}\.[\w-]*")
_TOKEN = re.compile(r"[\w.~+/=:|!*%-]{16,}")
#: Shorter, but upper case, lower case and digits together are rarely a word.
_SHORT_TOKEN = re.compile(r"(?=.*[a-z])(?=.*[A-Z])(?=.*\d)[\w.~+/=:|!*%-]{8,15}")
_DATE = re.compile(r"\d{4}-\d\d-\d\d(T|$)")
_DATE_OR_TIME = re.compile(
    r"(?:\d{4}[-/.]\d\d?[-/.]\d\d?|\d\d?[-/.]\d\d?[-/.]\d{4}|(?:19|20)\d\d[01]\d[0-3]\d)?"
    r"(?:(?:^|[T _+-])\d\d?:\d\d(?::\d\d(?:[.,]\d+)?)?)?(?: ?(?:Z|UTC|GMT|[+-]\d\d:?\d\d))?"
)
_HTTP_DATE = re.compile(r"[A-Z][a-z]{2}, \d\d[ -][A-Z][a-z]{2}[ -]\d{2,4} [\d:]{8} GMT")
#: Seconds or milliseconds since 1970, from 2001 to 2033.
_EPOCH = re.compile(r"1\d{9}(?:\d{3})?(?:\.\d{1,6})?")
#: The target chooses these values, so the slower patterns must not see a long one.
_MAX_HARMLESS = 200
#: Words and a short number: regions, versions, and identifiers such as ``vuln-0001``.
_NUMBERED = re.compile(r"(.*[A-Za-z])[-_. ]?\d{1,4}")
_WORD = re.compile(r"[A-Z]?[a-z]{1,10}|[A-Z]{1,10}")
_CONSONANTS = re.compile(r"[^aeiouy]{5}", re.IGNORECASE)
#: Longer than what :data:`_WORD` accepts, but common in settings and roles.
_LONG_WORDS = frozenset(
    {
        "administrator", "authenticated", "unauthenticated", "organization", "organisation",
        "subscription", "international", "notification", "notifications", "documentation",
        "configuration", "unsubscribed", "acknowledged", "professional", "collaborator",
        "representative", "accessibility", "recommendations",
    }
)  # fmt: skip
#: Names of cookies and of ``localStorage`` keys that hold a session or a token.
_SESSION_NAME = re.compile(
    r"sess|token|jwt|bearer|credential|secret|passw|remember|csrf|xsrf|api.?key|signature|otp"
    r"|(?:^|[^a-z])(?:auth|sid|ssid|sso|key|code|pwd|pin)(?:$|[^a-z])|(?:auth|sid)$",
    re.IGNORECASE,
)
#: Only for masking. "last_access" says nothing about whose session it is.
_SECRET_NAME = re.compile(
    rf"{_SESSION_NAME.pattern}|ticket|access|refresh|login|sso", re.IGNORECASE
)
_CSRF_NAME = re.compile(r"csrf|xsrf", re.IGNORECASE)
#: Cookies of load balancers, bot protection and statistics. They change on their own.
_INFRASTRUCTURE = re.compile(
    r"_?_cf|cf_|AWSALB|_abck$|ak_bmsc$|bm_|incap_ses|visid_incap|nlbi_|datadome$|_ga|_gid$"
    r"|BIGipServer|TS[0-9a-f]{6,}",
)
#: What cannot be a part of one token. "=" only ends one.
_BETWEEN_TOKENS = re.compile(r"[^\w.~+/=-]+|=(?=[^=\s])")
_SIGNED_COOKIE = re.compile(r"s:([^.]+)\..+")
#: JSON inside a JSON string, as state libraries store it.
_MAX_NESTING = 5

#: What data chosen by the target can raise: a number too large for a float and very deep
#: nesting are not a ``ValueError``.
_BAD_JSON = (ValueError, KeyError, TypeError, OverflowError, RecursionError)


class LoginError(RuntimeError):
    """A login did not work. The message is safe to show and to store."""


class CheckUnansweredError(LoginError):
    """The server did not say whether the session works."""


@dataclass
class _Form:
    action: str = ""
    method: str = "get"
    fields: list[dict[str, str]] = field(default_factory=list)

    def named(self, name: str | None) -> dict[str, str] | None:
        return next((item for item in self.fields if name and item["name"] == name), None)

    def guess(self, kind: str) -> dict[str, str] | None:
        visible = [item for item in self.fields if item["type"] in _TEXT_TYPES]
        if kind == "otp":
            return next(
                (
                    item
                    for item in visible
                    if item["autocomplete"] == "one-time-code"
                    or _OTP_HINT.search(item["name"])
                    or _OTP_HINT.search(item["id"])
                ),
                None,
            )
        otp = self.guess("otp")
        if kind == "password":
            return next((i for i in visible if i["type"] == "password" and i is not otp), None)
        names = [i for i in visible if i["type"] in ("text", "email", "tel", "") and i is not otp]
        hinted = [i for i in names if i["type"] == "email" or _USER_HINT.search(i["name"])]
        return next(iter(hinted or names), None)


class _FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: list[_Form] = []
        self._open = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key: value or "" for key, value in attrs}
        if tag == "form":
            self.forms.append(
                _Form(action=values.get("action", ""), method=values.get("method", "get").lower())
            )
            self._open = True
        elif self._open and tag in ("input", "button") and values.get("name"):
            kind = values.get("type", "submit" if tag == "button" else "").lower()
            if kind in ("checkbox", "radio") and "checked" not in values:
                return
            self.forms[-1].fields.append(
                {
                    "name": values["name"],
                    "id": values.get("id", ""),
                    "type": kind,
                    "value": values.get("value", ""),
                    "autocomplete": values.get("autocomplete", "").lower(),
                }
            )

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._open = False


def _forms(page: Page) -> list[_Form]:
    parser = _FormParser()
    parser.feed(page.text)
    return parser.forms


def _hook_environment(identity: Identity) -> dict[str, str]:
    """The environment of the operator, without the keys that pay for the models.

    The rest stays: password manager commands need their session variables.
    """
    settings = load_settings()
    models = (settings.llm.model, settings.dedupe.model)
    # openrouter/vendor/model takes its key from OPENROUTER_API_KEY, and so on.
    own = {f"{model.partition('/')[0].upper()}_API_KEY" for model in models if model}
    hidden = _MODEL_SECRETS | own
    environment = {key: value for key, value in os.environ.items() if key.upper() not in hidden}
    return {**environment, "AIRAIDER_IDENTITY": identity.name}


def _stop_group(process: subprocess.Popen[bytes]) -> None:
    """Kill a command together with everything it started."""
    with contextlib.suppress(OSError):
        if hasattr(os, "killpg"):
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()


def run_hook(hook: Hook, identity: Identity, base_dir: Path) -> str:
    """Run an operator command and return the first line it prints."""
    if problem := scope.window_refusal():
        raise LoginError(problem)
    output = bytearray()

    def read(stream: IO[bytes]) -> None:
        with contextlib.suppress(OSError, ValueError):
            while chunk := stream.read(4096):
                output.extend(chunk)
                if len(output) > _MAX_HOOK_OUTPUT:
                    _stop_group(process)
                    return

    try:
        process = subprocess.Popen(  # noqa: S603 - the operator's own command, without a shell
            hook.command,
            cwd=base_dir,
            env=_hook_environment(identity),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
            # A process group of its own, so a timeout also ends what the command started.
            start_new_session=True,
        )
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise LoginError(f"the OTP command failed ({type(exc).__name__})") from None
    reader = threading.Thread(target=read, args=(process.stdout,), daemon=True)
    reader.start()
    try:
        code = process.wait(timeout=hook.timeout)
    except subprocess.TimeoutExpired:
        raise LoginError(f"the OTP command did not finish in {hook.timeout} s") from None
    finally:
        if process.returncode is None:
            _stop_group(process)
            process.wait()
        # A background process of a finished command may hold the pipe open for longer.
        reader.join(timeout=2)
        if process.stdout is not None and not reader.is_alive():
            process.stdout.close()
    if len(output) > _MAX_HOOK_OUTPUT:
        raise LoginError(f"the OTP command printed more than {_MAX_HOOK_OUTPUT} bytes")
    lines = bytes(output).decode("utf-8", "replace").strip().splitlines()
    if code != 0 or not lines:
        raise LoginError(f"the OTP command printed no code (exit {code})")
    return lines[0].strip()


def one_time_code(identity: Identity, base_dir: Path) -> str:
    """The next code of the identity, already registered for masking."""
    if identity.totp is not None:
        code = identity.totp.next_code()
    elif identity.auth.otp_command is not None:
        code = run_hook(identity.auth.otp_command, identity, base_dir)
    else:
        raise LoginError(
            "the site asks for a one-time code, but the identity has neither totp nor otp_command"
        )
    if len(code) < MIN_SECRET_LENGTH:
        # Too short to be masked in what the scan writes, and no service sends such codes.
        raise LoginError(f"the one-time code has fewer than {MIN_SECRET_LENGTH} characters")
    add_secret(code, f"{identity.name} one-time code", code=code.isdigit())
    return code


def _has_otp(identity: Identity) -> bool:
    return identity.totp is not None or getattr(identity.auth, "otp_command", None) is not None


def _submit(
    client: OriginClient, identity: Identity, page: Page, form: _Form, values: dict[str, str]
) -> Page:
    """Post one login form, to the declared login origin only."""
    action = urljoin(page.url, form.action or page.url)
    try:
        origin = scope.parse_origin(action)
    except scope.ScopeError:
        origin = "an invalid URL"
    if origin != identity.login_origin:
        raise LeftOriginError(
            f"the login form posts to {origin}, not to {identity.login_origin}; "
            "credentials were not sent"
        )
    if form.method != "post":
        raise LoginError(
            "the login form does not use POST, so the password would end up in a URL; "
            "use method json or browser"
        )
    buttons = [item for item in form.fields if item["type"] in ("submit", "image")]
    data = {
        item["name"]: item["value"]
        for item in form.fields
        if item["type"] not in ("submit", "image", "button", "reset", "file")
    }
    if buttons:
        data[buttons[0]["name"]] = buttons[0]["value"]
    client.credentials_leave()
    return client.follow(client.request("POST", action, data={**data, **values}))


def _form_login(client: OriginClient, identity: Identity, base_dir: Path) -> None:
    auth = identity.auth
    page = client.follow(
        client.request("GET", urljoin(f"{identity.login_origin}/", auth.login_url))
    )
    wanted: dict[str, str | None] = {"username": auth.username_field}
    if "password" in identity.secrets:
        wanted["password"] = auth.password_field
    if _has_otp(identity):
        wanted["otp"] = auth.otp_field

    sent: set[str] = set()
    for _ in range(_MAX_STEPS):
        form, inputs = _next_form(page, {k: v for k, v in wanted.items() if k not in sent})
        if form is None:
            break
        values = dict(auth.extra_fields)
        for kind, item in inputs.items():
            if kind == "otp":
                values[item["name"]] = one_time_code(identity, base_dir)
            else:
                values[item["name"]] = (
                    identity.username if kind == "username" else identity.secrets["password"]
                )
        page = _submit(client, identity, page, form, values)
        sent |= inputs.keys()

    if auth.magic_link_command is not None:
        if "username" not in sent:
            raise LoginError("no field for the user name on the login page")
        link = run_hook(auth.magic_link_command, identity, base_dir)
        add_secret(link, f"{identity.name} magic link")
        client.follow(client.request("GET", link))
        return
    if not sent & {"password", "otp"}:
        raise LoginError(
            f"no usable login form (HTTP {page.status}); if the page needs JavaScript, "
            "use method json or browser"
        )
    if any(form.guess("otp") for form in _forms(page)) and "otp" not in sent:
        raise LoginError(
            "the site asks for a one-time code, but the identity has neither totp nor otp_command"
        )


def _next_form(
    page: Page, wanted: dict[str, str | None]
) -> tuple[_Form | None, dict[str, dict[str, str]]]:
    """The form on ``page`` that takes the most values we still have to send."""
    best: tuple[_Form | None, dict[str, dict[str, str]]] = (None, {})
    for form in _forms(page):
        inputs = {
            kind: item
            for kind, name in wanted.items()
            if (item := form.named(name) if name else form.guess(kind)) is not None
        }
        has_password = form.guess("password") is not None
        if set(inputs) == {"username"} and has_password:
            # A password field we have no value for, or one we already sent: not a next step.
            continue
        if len(inputs) > len(best[1]):
            best = (form, inputs)
    return best


def _json(page: Page) -> Any:
    try:
        return json.loads(page.text)
    except _BAD_JSON:
        return None


def _error_code(page: Page) -> str:
    """The machine-readable error of an OAuth2 answer; free text could echo the request."""
    data = _json(page)
    code = data.get("error") if isinstance(data, dict) else None
    return f", {code}" if isinstance(code, str) and _ERROR_CODE.fullmatch(code) else ""


def jwt_expiry(token: str) -> float | None:
    """``exp`` of a JWT, read without verification: it only plans the next refresh."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        return float(claims["exp"])
    except _BAD_JSON:
        return None


def _json_login(client: OriginClient, identity: Identity, base_dir: Path) -> Session:
    auth = identity.auth
    body = {
        **auth.extra_fields,
        auth.username_field: identity.username,
        auth.password_field: identity.secrets["password"],
    }
    if _has_otp(identity):
        body[auth.otp_field] = one_time_code(identity, base_dir)
    url = urljoin(f"{identity.login_origin}/", auth.login_url)
    client.credentials_leave()
    page = client.request("POST", url, json_body=body)
    if page.status >= 400:
        raise LoginError(f"the login request was refused (HTTP {page.status})")
    if auth.token_path is None:
        client.follow(page)
        return Session()
    token = _json(page)
    for key in auth.token_path.split("."):
        token = token.get(key) if isinstance(token, dict) else None
    if not isinstance(token, str) or not token:
        raise LoginError(f"the answer (HTTP {page.status}) has no token at token_path")
    return Session(headers={auth.header: f"{auth.prefix}{token}"}, expires_at=jwt_expiry(token))


def _oauth_login(client: OriginClient, identity: Identity) -> Session:
    auth, secrets = identity.auth, identity.secrets
    if auth.method == "oauth2_password":
        data = {
            "grant_type": "password",
            "username": identity.username,
            "password": secrets["password"],
        }
    else:
        data = {"grant_type": "client_credentials"}
    data |= {key: getattr(auth, key) for key in ("scope", "audience") if getattr(auth, key)}
    headers: dict[str, str] = {}
    client_secret = secrets.get("client_secret")
    if client_secret and auth.client_auth == "basic":
        pair = f"{quote(auth.client_id or '', safe='')}:{quote(client_secret, safe='')}"
        headers["Authorization"] = f"Basic {base64.b64encode(pair.encode()).decode()}"
    else:
        if auth.client_id:
            data["client_id"] = auth.client_id
        if client_secret:
            data["client_secret"] = client_secret
    client.credentials_leave()
    page = client.request(
        "POST", urljoin(f"{identity.login_origin}/", auth.token_url), headers=headers, data=data
    )
    answer = _json(page)
    token = answer.get("access_token") if isinstance(answer, dict) else None
    if page.status != 200 or not isinstance(token, str) or not token:
        raise LoginError(f"the token request was refused (HTTP {page.status}{_error_code(page)})")
    for key in ("refresh_token", "id_token"):
        if isinstance(answer.get(key), str):
            add_secret(answer[key], f"{identity.name} {key}")
    lifetime = answer.get("expires_in")
    try:
        expires_at = time.time() + float(lifetime) if lifetime is not None else jwt_expiry(token)
    except _BAD_JSON:
        expires_at = None
    return Session(headers={"Authorization": f"Bearer {token}"}, expires_at=expires_at)


def _imported_cookies(identity: Identity) -> list[dict[str, Any]]:
    text = identity.secrets["cookies"].strip()
    if text.lower().startswith("cookie:"):
        text = text[7:]
    cookies = []
    for part in text.split(";"):
        name, separator, value = part.strip().partition("=")
        if name and separator:
            cookies.append(
                {
                    "name": name,
                    "value": value,
                    "domain": scope.host_of(identity.origin),
                    "path": "/",
                    "expires": -1,
                    "secure": identity.origin.startswith("https"),
                    "httpOnly": True,
                    "sameSite": "Lax",
                }
            )
    if not cookies:
        raise LoginError("the cookies reference holds no name=value pairs")
    return cookies


def parse_storage_state(identity: Identity, text: str) -> Session:
    """Read a Playwright storage state, keeping only what belongs to the declared origin."""
    host = scope.host_of(identity.origin)
    try:
        state = json.loads(text)
        cookies = [
            {
                "name": str(cookie["name"]),
                "value": str(cookie["value"]),
                "domain": str(cookie["domain"]),
                "path": str(cookie.get("path") or "/"),
                "expires": float(cookie.get("expires") or -1),
                "secure": bool(cookie.get("secure")),
                "httpOnly": bool(cookie.get("httpOnly")),
                "sameSite": str(cookie.get("sameSite") or "Lax"),
            }
            for cookie in state.get("cookies") or []
            if domain_matches(host, str(cookie["domain"]))
        ]
        storage = [
            {
                "origin": identity.origin,
                "localStorage": [
                    {"name": str(item["name"]), "value": str(item["value"])}
                    for item in entry.get("localStorage") or []
                ],
            }
            for entry in state.get("origins") or []
            if scope.host_side(scope.parse_origin(str(entry["origin"]))) == identity.origin
        ]
    except (*_BAD_JSON, AttributeError):
        raise LoginError("the storage state is not in the Playwright format") from None
    if not cookies and not storage:
        raise LoginError(f"the storage state has nothing for {identity.origin}")
    return Session(cookies=cookies, storage=storage)


def _looks_like_token(text: str) -> bool:
    """Long, without spaces, letters mixed with digits, and neither a URL nor a date."""
    return (
        _TOKEN.fullmatch(text) is not None
        and "://" not in text
        and any(char.isdigit() for char in text)
        and any(char.isalpha() for char in text)
        and not _DATE.match(text)
    )


def _is_words(text: str, most: int = 6) -> bool:
    """A few ordinary words, such as ``dark-mode`` or ``customer``."""
    parts = re.split(r"[-_., ]+", re.sub(r"(?<=[a-z]{3})(?=[A-Z][a-z]{2})", " ", text))
    return len(parts) <= most and all(
        part.lower() in _LONG_WORDS
        or (_WORD.fullmatch(part) is not None and _CONSONANTS.search(part) is None)
        for part in parts
    )


def _is_numbered(text: str) -> bool:
    match = _NUMBERED.fullmatch(text)
    return match is not None and _is_words(match.group(1))


def _is_path(text: str) -> bool:
    """A path made of words and short numbers, without a query."""
    return "/" in text and all(
        not part or re.fullmatch(r"\d{1,6}", part) or _is_words(part) or _is_numbered(part)
        for part in re.sub(r"\.[a-z]{2,5}$", "", text).split("/")
    )


def _is_harmless(text: str, identity: Identity, *, session: bool = False) -> bool:
    """Values that also occur in ordinary text, so that masking them would damage reports.

    ``session``: the name of the value, or HttpOnly, says that it may be a secret. Three
    words or more are then rather a passphrase than a setting.
    """
    if len(text) > _MAX_HARMLESS:
        return False
    if not text or _DATE_OR_TIME.fullmatch(text) or _HTTP_DATE.fullmatch(text):
        return True
    for origin in (identity.origin, identity.login_origin):
        if text.lower() == scope.host_of(origin):
            return True
        if text.startswith(origin):
            rest = text[len(origin) :]
            return not rest or _is_path(rest)
    return _is_words(text, 2 if session else 6) or _is_path(text)


def _is_random(text: str) -> bool:
    """Whether a value of any name may be a token. In doubt it is."""
    if len(text) <= _MAX_HARMLESS and (_EPOCH.fullmatch(text) or _is_numbered(text)):
        return False
    if text.isdigit():
        return len(text) >= 12
    if "://" in text:
        return False
    return _TOKEN.fullmatch(text) is not None or _SHORT_TOKEN.fullmatch(text) is not None


def _tokens_in(value: str, identity: Identity, name: str = "", depth: int = 0) -> set[str]:
    """What has to be masked of a value: all of it, the tokens in it, or nothing."""
    session = bool(_SECRET_NAME.search(name))
    if _is_harmless(value, identity, session=session):
        return set()
    try:
        data = json.loads(value) if value[:1] in ("{", "[", '"') else None
    except _BAD_JSON:
        data = None
    found = set(_JWT.findall(value))
    if data is None or depth >= _MAX_NESTING:
        whole = {value} if session or _is_random(value) else set()
        return found | whole | _pieces(value, identity)
    waiting = [(name, data)]
    while waiting:
        key, item = waiting.pop()
        if isinstance(item, dict):
            # A name around it still counts: auth = {"value": ...}.
            waiting.extend((f"{key} {inner}", entry) for inner, entry in item.items())
        elif isinstance(item, list):
            waiting.extend((key, entry) for entry in item)
        elif isinstance(item, str):
            found |= _tokens_in(item, identity, key, depth + 1)
    return found


def _pieces(value: str, identity: Identity) -> set[str]:
    """Tokens inside a longer text, such as a URL with a query or a list of fields."""
    pieces = _BETWEEN_TOKENS.split(value)
    if "://" in value or value.startswith("/"):
        pieces = [part for piece in pieces for part in piece.split("/")]
    return {
        piece
        for piece in pieces
        if piece != value and _is_random(piece) and not _is_harmless(piece, identity)
    }


def _stored(session: Session) -> list[tuple[str, str]]:
    return [
        (str(item["name"]), str(item["value"]))
        for entry in session.storage
        for item in entry["localStorage"]
    ]


def credentials_in(identity: Identity, session: Session) -> set[str]:
    """The values that decide whose session this is, to compare two identities."""
    values = [str(cookie["value"]) for cookie in session.cookies]
    for _, value in _stored(session):
        values += _tokens_in(value, identity)
    return {*session.headers.values(), *(value for value in values if _looks_like_token(value))}


def _is_session_cookie(cookie: dict[str, Any]) -> bool:
    name = str(cookie["name"])
    if _CSRF_NAME.search(name) or _INFRASTRUCTURE.match(name):
        return False
    return (
        bool(cookie.get("httpOnly"))
        or _SESSION_NAME.search(name) is not None
        or _looks_like_token(str(cookie["value"]))
    )


def renewed_cookies(before: Session, after: Session) -> set[str]:
    """Names of the session cookies that got a new value."""
    known = {(cookie["name"], cookie["value"]) for cookie in before.cookies}
    return {
        str(cookie["name"])
        for cookie in after.cookies
        if (cookie["name"], cookie["value"]) not in known and _is_session_cookie(cookie)
    }


def register_session(identity: Identity, session: Session) -> None:
    """Mask everything in a session that could be used to act as the identity.

    Harmless values stay readable. Masking a date or a path everywhere would damage the
    report and even the times of the program itself.
    """
    label = f"{identity.name} session"
    values: set[str] = set()
    for cookie in session.cookies:
        value, name = str(cookie["value"]), str(cookie["name"])
        decoded = unquote(value)
        marked = bool(cookie.get("httpOnly") or _SECRET_NAME.search(name))
        if _is_harmless(decoded, identity, session=marked):
            continue  # Its encoded form would look like a random value.
        for form in (value, decoded, unquote(decoded)):
            if marked and not _is_harmless(form, identity, session=True):
                values.add(form)
            values |= _tokens_in(form, identity, name)
        if signed := _SIGNED_COOKIE.fullmatch(decoded):
            # Express: s:<id>.<signature>. Servers log and store the id alone.
            values.add(signed.group(1))
    for name, value in _stored(session):
        values |= _tokens_in(value, identity, name)
    for value in values:
        if len(value) >= _MIN_SESSION_VALUE:
            add_secret(value, label)
    for value in session.headers.values():
        add_secret(value, label)
        _, _, credential = value.partition(" ")
        if len(credential) >= _MIN_SESSION_VALUE:
            add_secret(credential, label)


def log_in(identity: Identity, client: OriginClient, base_dir: Path) -> Session:
    """Obtain a session. Whether it works is for the logged-in indicator to say."""
    auth, secrets = identity.auth, identity.secrets
    method = identity.method
    try:
        if method == "form":
            _form_login(client, identity, base_dir)
            session = Session()
        elif method == "json":
            session = _json_login(client, identity, base_dir)
        elif method in ("oauth2_client_credentials", "oauth2_password"):
            session = _oauth_login(client, identity)
        elif method == "basic":
            pair = f"{identity.username}:{secrets['password']}".encode()
            session = Session(
                headers={"Authorization": f"Basic {base64.b64encode(pair).decode('ascii')}"}
            )
        elif method == "bearer":
            session = Session(
                headers={"Authorization": f"Bearer {secrets['token']}"},
                expires_at=jwt_expiry(secrets["token"]),
            )
        elif method == "api_key":
            session = Session(headers={auth.header: secrets["value"]})
        elif method == "cookies":
            session = Session(cookies=_imported_cookies(identity))
        elif method == "storage_state":
            session = parse_storage_state(identity, secrets["file"])
        else:
            raise LoginError(f"method {method} has no host-side login")
    except (LeftOriginError, RequestFailedError) as exc:
        raise LoginError(str(exc)) from None
    host = scope.host_of(identity.origin)
    session.cookies.extend(
        cookie for cookie in client.cookies if domain_matches(host, str(cookie["domain"]))
    )
    if not session.cookies and not session.headers and not session.storage:
        raise LoginError("the login gave no cookie or token")
    register_session(identity, session)
    return session
