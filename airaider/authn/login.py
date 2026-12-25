"""Turn an identity into a session, on this machine.

Nothing here runs in the sandbox, so passwords and TOTP seeds never reach it, its proxy
history or the model.
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urljoin

from airaider.authn import scope
from airaider.authn.client import (
    LeftOriginError,
    OriginClient,
    Page,
    RequestFailedError,
    Session,
    domain_matches,
)
from airaider.authn.redaction import add_secret


if TYPE_CHECKING:
    from pathlib import Path

    from airaider.authn.profile import Hook, Identity


#: Shorter cookie values are flags and languages, not session identifiers.
_MIN_SESSION_VALUE = 8
_MAX_STEPS = 5
_TEXT_TYPES = frozenset({"text", "email", "tel", "number", "password", ""})
_USER_HINT = re.compile(r"user|e-?mail|login|account|identifier", re.IGNORECASE)
_OTP_HINT = re.compile(r"otp|2fa|mfa|two.?factor|passcode|verif|one.?time|^code$", re.IGNORECASE)
_ERROR_CODE = re.compile(r"[a-z_]{1,40}")
_JWT = re.compile(r"[\w-]{8,}\.[\w-]{8,}\.[\w-]*")


class LoginError(RuntimeError):
    """A login did not work. ``submitted`` tells whether it can count towards a lockout."""

    def __init__(self, reason: str, *, submitted: bool) -> None:
        super().__init__(reason)
        self.submitted = submitted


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


def run_hook(hook: Hook, identity: Identity, base_dir: Path) -> str:
    """Run an operator command and return the first line it prints."""
    try:
        result = subprocess.run(  # noqa: S603 - the operator's own command, without a shell
            hook.command,
            cwd=base_dir,
            env={**os.environ, "AIRAIDER_IDENTITY": identity.name},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=hook.timeout,
        )
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise LoginError(
            f"the OTP command failed ({type(exc).__name__})", submitted=False
        ) from None
    lines = result.stdout.strip().splitlines()
    if result.returncode != 0 or not lines:
        raise LoginError(
            f"the OTP command printed no code (exit {result.returncode})", submitted=False
        )
    return lines[0].strip()


def one_time_code(identity: Identity, base_dir: Path) -> str:
    """The next code of the identity, already registered for masking."""
    if identity.totp is not None:
        code = identity.totp.next_code()
    elif identity.auth.otp_command is not None:
        code = run_hook(identity.auth.otp_command, identity, base_dir)
    else:
        raise LoginError(
            "the site asks for a one-time code, but the identity has neither totp nor otp_command",
            submitted=True,
        )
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
            "use method json or browser",
            submitted=False,
        )
    buttons = [item for item in form.fields if item["type"] in ("submit", "image")]
    data = {
        item["name"]: item["value"]
        for item in form.fields
        if item["type"] not in ("submit", "image", "button", "reset", "file")
    }
    if buttons:
        data[buttons[0]["name"]] = buttons[0]["value"]
    client.submitted = True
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

    submitted = bool(sent & {"password", "otp"})
    if auth.magic_link_command is not None:
        if "username" not in sent:
            raise LoginError("no field for the user name on the login page", submitted=False)
        link = run_hook(auth.magic_link_command, identity, base_dir)
        add_secret(link, f"{identity.name} magic link")
        client.follow(client.request("GET", link))
        return
    if not submitted:
        raise LoginError(
            f"no usable login form (HTTP {page.status}); if the page needs JavaScript, "
            "use method json or browser",
            submitted=False,
        )
    if any(form.guess("otp") for form in _forms(page)) and "otp" not in sent:
        raise LoginError(
            "the site asks for a one-time code, but the identity has neither totp nor otp_command",
            submitted=True,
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
    except ValueError:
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
    except (ValueError, KeyError, TypeError):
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
    client.submitted = True
    page = client.request("POST", url, json_body=body)
    if page.status >= 400:
        raise LoginError(f"the login request was refused (HTTP {page.status})", submitted=True)
    if auth.token_path is None:
        client.follow(page)
        return Session()
    token = _json(page)
    for key in auth.token_path.split("."):
        token = token.get(key) if isinstance(token, dict) else None
    if not isinstance(token, str) or not token:
        raise LoginError(
            f"the answer (HTTP {page.status}) has no token at token_path", submitted=True
        )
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
    client.submitted = True
    page = client.request(
        "POST", urljoin(f"{identity.login_origin}/", auth.token_url), headers=headers, data=data
    )
    answer = _json(page)
    token = answer.get("access_token") if isinstance(answer, dict) else None
    if page.status != 200 or not isinstance(token, str) or not token:
        raise LoginError(
            f"the token request was refused (HTTP {page.status}{_error_code(page)})",
            submitted=True,
        )
    for key in ("refresh_token", "id_token"):
        if isinstance(answer.get(key), str):
            add_secret(answer[key], f"{identity.name} {key}")
    lifetime = answer.get("expires_in")
    try:
        expires_at = time.time() + float(lifetime) if lifetime is not None else jwt_expiry(token)
    except (TypeError, ValueError):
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
        raise LoginError("the cookies reference holds no name=value pairs", submitted=False)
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
    except (ValueError, KeyError, TypeError, AttributeError):
        raise LoginError(
            "the storage state is not in the Playwright format", submitted=False
        ) from None
    if not cookies and not storage:
        raise LoginError(f"the storage state has nothing for {identity.origin}", submitted=False)
    return Session(cookies=cookies, storage=storage)


def register_session(identity: Identity, session: Session) -> None:
    """Mask everything in a session that could be used to act as the identity."""
    label = f"{identity.name} session"
    values = [str(cookie["value"]) for cookie in session.cookies]
    for entry in session.storage:
        for item in entry["localStorage"]:
            values.append(item["value"])
            values.extend(_JWT.findall(item["value"]))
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
            raise LoginError(f"method {method} has no host-side login", submitted=False)
    except (LeftOriginError, RequestFailedError) as exc:
        raise LoginError(str(exc), submitted=client.submitted) from None
    host = scope.host_of(identity.origin)
    session.cookies.extend(
        cookie for cookie in client.cookies if domain_matches(host, str(cookie["domain"]))
    )
    if not session.cookies and not session.headers and not session.storage:
        raise LoginError("the login gave no cookie or token", submitted=True)
    register_session(identity, session)
    return session
