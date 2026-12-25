"""A small web application on localhost to log in to. No external hosts, no real accounts."""

from __future__ import annotations

import base64
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any, Self
from urllib.parse import parse_qs, urlsplit

from airaider.authn.totp import decode_seed, hotp


if TYPE_CHECKING:
    from airaider.authn.manager import AuthManager


SEED = "JBSWY3DPEHPK3PXP"
PASSWORDS = {"alice": "Tr0ub4dor&3 zebra", "bob": "c0rrect/horse+staple", "root": "s3cr3t-Admin!pw"}
OWNERS = {"1001": "alice", "2002": "bob"}
LOCKOUT = 5


def hold(manager: AuthManager, *names: str) -> None:
    """The session files of these identities are in the sandbox now."""
    for name in names:
        manager.delivered(name, manager.state(name).version)


def check(manager: AuthManager, *names: str) -> None:
    """What the health check does: verify, renew, and replace the files that changed."""
    for name in names:
        manager.refresh(name)
        if manager.outdated(name):
            hold(manager, name)


def _segment(data: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


class AuthApp:
    """State and server. ``other`` stands for a host that must never see credentials."""

    def __init__(self, other: str = "") -> None:
        self.other = other
        self.totp_users: set[str] = set()
        self.sessions: dict[str, str] = {}
        self.pending: dict[str, str] = {}
        self.failures: dict[str, int] = {}
        self.requests: list[tuple[str, str, str]] = []
        self.token_lifetime = 3600
        self.status_override: int | None = None
        #: Like ``status_override``, but only for requests that carry a password.
        self.status_with_password: int | None = None
        #: A "remember me" cookie that logs in again on /me, but not for the API.
        self.remember = False
        #: /me gives the session a new value every time; the old one goes on working.
        self.rotate = False
        #: The login page gives everybody a session, and /me shows a page for it.
        self.visitors = False
        #: /me answers a visitor with this status.
        self.visitor_status = 0
        #: After a login by "remember me" the next answer changes the session id once more,
        #: or a second cookie appears that every answer changes.
        self.regenerate = False
        self.stamp = False
        self._renew_once: set[str] = set()
        self.used_codes: set[tuple[str, str]] = set()
        app = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: Any) -> None:
                return

            def do_GET(self) -> None:
                app.handle(self, "GET")

            def do_POST(self) -> None:
                app.handle(self, "POST")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True)

    def __enter__(self) -> Self:
        self.thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()

    # --- helpers for tests -------------------------------------------------

    def expire_sessions(self) -> None:
        self.sessions.clear()

    def logins(self) -> int:
        return sum(1 for method, path, _ in self.requests if method == "POST" and "login" in path)

    # --- the application ---------------------------------------------------

    def _new_session(self, user: str) -> str:
        sid = f"sid-{len(self.requests)}-{user[::-1]}-{time.time_ns():x}"
        self.sessions[sid] = user
        return sid

    def _password_ok(self, user: str, password: str) -> bool:
        if self.failures.get(user, 0) >= LOCKOUT:
            return False
        if PASSWORDS.get(user) == password:
            self.failures[user] = 0
            return True
        self.failures[user] = self.failures.get(user, 0) + 1
        return False

    def _code_ok(self, user: str, code: str) -> bool:
        step = int(time.time() // 30)
        valid = {hotp(decode_seed(SEED), step + shift) for shift in (-1, 0, 1)}
        if code not in valid or (user, code) in self.used_codes:
            return False
        self.used_codes.add((user, code))
        return True

    def _user(self, handler: BaseHTTPRequestHandler) -> str | None:
        authorization = handler.headers.get("Authorization", "")
        if authorization.startswith("Basic "):
            user, _, password = base64.b64decode(authorization[6:]).decode().partition(":")
            return user if self._password_ok(user, password) else None
        if authorization.startswith("Bearer "):
            return self.sessions.get(authorization[7:])
        if key := handler.headers.get("X-Api-Key"):
            return self.sessions.get(key)
        match = re.search(r"sid=([^;]+)", handler.headers.get("Cookie", ""))
        return self.sessions.get(match.group(1)) if match else None

    def _jwt(self, user: str) -> str:
        claims = {"sub": user, "exp": int(time.time()) + self.token_lifetime}
        token = f"{_segment({'alg': 'none'})}.{_segment(claims)}.sig{time.time_ns():x}"
        self.sessions[token] = user
        return token

    def handle(self, handler: BaseHTTPRequestHandler, method: str) -> None:
        length = int(handler.headers.get("Content-Length") or 0)
        body = handler.rfile.read(length).decode()
        parts = urlsplit(handler.path)
        path = parts.path
        self.requests.append((method, handler.path, body + json.dumps(dict(handler.headers))))
        form = {key: values[0] for key, values in parse_qs(body).items()}

        def reply(status: int, text: str = "", **headers: str) -> None:
            handler.send_response(status)
            for key, value in headers.items():
                handler.send_header(key.replace("_", "-"), value)
            # Without a type a real browser shows these fragments as plain text.
            kind = "text/html" if text.startswith(("<", "W")) else "text/plain"
            handler.send_header("Content-Type", f"{kind}; charset=utf-8")
            handler.send_header("Content-Length", str(len(text.encode())))
            handler.end_headers()
            handler.wfile.write(text.encode())

        def enter(user: str) -> None:
            cookie = f"sid={self._new_session(user)}; Path=/; HttpOnly"
            reply(302, Location="/home", Set_Cookie=cookie)

        page = (
            '<form action="/search"><input name="q"></form>'
            '<form method="post" action="{action}" novalidate>'
            '<input type="hidden" name="csrf" value="tok"><input name="email" type="email">'
            '<input name="pw" type="password"><button name="go" value="1">Go</button></form>'
        )
        otp_page = (
            '<form method="post" action="/login/otp"><input type="hidden" name="csrf" value="tok">'
            '<input name="code" autocomplete="one-time-code"></form>'
        )
        user = self._user(handler)
        sent = re.search(r"sid=([^;]+)", handler.headers.get("Cookie", ""))
        stamp = f"auth_token=token-{time.time_ns():x}; Path=/; HttpOnly"
        remembered = re.search(r"remember=(\w+)", handler.headers.get("Cookie", ""))
        if path == "/me" and user is None and self.remember and remembered:
            user = remembered.group(1)[::-1]
            sid = self._new_session(user)
            self._renew_once |= {sid} if self.regenerate else set()
            second = {"set_cookie": stamp} if self.stamp else {}
            cookie = f"sid={sid}; Path=/; HttpOnly"
            reply(200, f"Signed in as {user}", Set_Cookie=cookie, **second)
        elif path == "/me" and user == "visitor" and self.visitor_status:
            reply(self.visitor_status)
        elif path == "/me" and "auth_token=" in handler.headers.get("Cookie", ""):
            reply(200, f"Signed in as {user}", Set_Cookie=stamp)
        elif path == "/me" and sent and sent.group(1) in self._renew_once:
            self._renew_once.clear()
            cookie = f"sid={self._new_session(str(user))}; Path=/; HttpOnly"
            reply(200, f"Signed in as {user}", Set_Cookie=cookie)
        elif path == "/me" and user and self.rotate:
            cookie = f"sid={self._new_session(user)}; Path=/; HttpOnly"
            reply(200, f"Signed in as {user}", Set_Cookie=cookie)
        elif path == "/home" and self.remember and user:
            reply(200, "home", Set_Cookie=f"remember={user[::-1]}; Path=/")
        elif self.status_override and path == "/me":
            reply(self.status_override)
        elif self.status_with_password and path == "/me" and "Authorization" in handler.headers:
            reply(self.status_with_password)
        elif method == "GET" and path == "/login":
            headers = {}
            if self.visitors:
                headers["Set_Cookie"] = f"sid={self._new_session('visitor')}; Path=/; HttpOnly"
            reply(200, page.format(action="/login"), **headers)
        elif method == "GET" and path == "/login-foreign-form":
            reply(200, page.format(action=f"{self.other}/steal"))
        elif method == "GET" and path == "/login-redirecting":
            reply(200, page.format(action="/login-redirecting"))
        elif path == "/login-redirecting":
            reply(307, Location=f"{self.other}/steal")
        elif method == "GET" and path == "/login-leaves":
            reply(302, Location=f"{self.other}/login")
        elif method == "GET" and path == "/login-javascript":
            reply(200, "<div id=app></div>")
        elif path == "/login":
            name = form.get("email", "")
            if form.get("csrf") != "tok" or not self._password_ok(name, form.get("pw", "")):
                reply(200, "Wrong password" + page.format(action="/login"))
            elif name in self.totp_users:
                pending = f"pending-{time.time_ns():x}"
                self.pending[pending] = name
                reply(200, otp_page, Set_Cookie=f"pre={pending}; Path=/")
            else:
                enter(name)
        elif path == "/login/otp":
            match = re.search(r"pre=([^;]+)", handler.headers.get("Cookie", ""))
            name = self.pending.get(match.group(1), "") if match else ""
            if name and self._code_ok(name, form.get("code", "")):
                enter(name)
            else:
                reply(200, "Wrong code" + otp_page)
        elif method == "GET" and path == "/magic":
            reply(200, '<form method="post"><input name="email"></form>')
        elif path == "/magic":
            reply(200, "Check your mail")
        elif path == "/magic/enter" and parts.query == "token=link-token-1234":
            enter("alice")
        elif path == "/api/login":
            data = json.loads(body)
            name = data.get("username", "")
            good = self._password_ok(name, data.get("password", ""))
            if good and (name not in self.totp_users or self._code_ok(name, data.get("otp", ""))):
                reply(200, json.dumps({"data": {"token": self._jwt(name)}}))
            else:
                reply(401, json.dumps({"error": "invalid", "echo": body}))
        elif path == "/oauth/token":
            good = form.get("grant_type") == "client_credentials" or self._password_ok(
                form.get("username", ""), form.get("password", "")
            )
            basic = base64.b64decode(handler.headers.get("Authorization", "Basic ")[6:]).decode()
            if good and basic == "client-1:client%2Fsecret%201":
                token = self._jwt(form.get("username", "root"))
                reply(200, json.dumps({"access_token": token, "expires_in": self.token_lifetime}))
            else:
                reply(400, json.dumps({"error": "invalid_grant", "error_description": body}))
        elif path == "/me":
            if user:
                reply(200, f"Signed in as {user}")
            else:
                reply(302, Location="/login")
        elif path.startswith("/orders/"):
            order = path.rsplit("/", 1)[1]
            allowed = user is not None and (user in ("root", OWNERS.get(order)) or order == "2002")
            reply(200 if allowed else 403 if user else 401, f"order {order}" if allowed else "no")
        elif path == "/public":
            reply(200, "Welcome")
        else:
            reply(200, "home")
