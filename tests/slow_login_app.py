"""Login pages whose scripts take their time, for a real browser. Localhost only.

``/slow/redirect`` posts a form ``late`` ms after the click, ``/slow/spa`` sends JSON and stores
a token after the answer, ``/slow/poll`` never stops asking the server, and ``/slow/otp``
shows the field for the code a while after the password was accepted.
"""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs

from tests.auth_app import AuthApp


if TYPE_CHECKING:
    from http.server import BaseHTTPRequestHandler


_FIELDS = '<input name="email"><input name="pw" type="password"><button name="go">Go</button>'
_POLL = "setInterval(() => fetch('/slow/tick?' + Math.random()), 150);"
_FORM = """<!doctype html><form id="f" method="post" action="/slow/{kind}">{fields}</form>
<script>
f.addEventListener('submit', event => {{ event.preventDefault(); setTimeout(() => f.submit(), {late}); }});
{extra}
</script>"""  # noqa: E501
_SPA = """<!doctype html><div id="app"></div><p id="note"></p>
<script>
const app = document.getElementById('app'), field = name => document.querySelector(`[name=${{name}}]`);
const send = async (path, data) => {{
  const answer = await fetch(path, {{method: 'POST', body: JSON.stringify(data)}});
  if (!answer.ok) {{ note.textContent = 'Wrong password'; return; }}
  const next = await answer.json();
  setTimeout(() => {{
    if (next.token) {{ localStorage.token = next.token; app.innerHTML = 'Welcome'; return; }}
    app.innerHTML = '<input name="code">';
    field('code').onkeydown = event => {{
      if (event.key === 'Enter') setTimeout(() => send('/slow/code', {{code: field('code').value}}), {late});
    }};
  }}, 200);
}};
setTimeout(() => {{
  app.innerHTML = '{fields}';
  field('go').onclick = () => setTimeout(
  () => send('/slow/{kind}', {{email: field('email').value, pw: field('pw').value}}), {late});
}}, 700);
</script>"""  # noqa: E501


class SlowLoginApp(AuthApp):
    def __init__(self, late: int = 300) -> None:
        super().__init__()
        #: Milliseconds between a click and its request.
        self.late = late
        self.delay = 2.0
        #: Which secrets arrived, in order.
        self.sent: list[str] = []

    def handle(self, handler: BaseHTTPRequestHandler, method: str) -> None:
        kind = handler.path.partition("?")[0].removeprefix("/slow/")
        if not handler.path.startswith("/slow/"):
            super().handle(handler, method)
            return
        body = handler.rfile.read(int(handler.headers.get("Content-Length") or 0)).decode()

        def reply(status: int, text: str, **headers: str) -> None:
            handler.send_response(status)
            for key, value in headers.items():
                handler.send_header(key.replace("_", "-"), value)
            handler.send_header("Content-Type", "text/html; charset=utf-8")
            handler.send_header("Content-Length", str(len(text.encode())))
            handler.end_headers()
            handler.wfile.write(text.encode())

        def cookie() -> str:
            return f"sid={self._new_session('alice')}; Path=/; HttpOnly"

        script = kind in ("spa", "otp")
        page = (_SPA if script else _FORM).format(
            kind=kind, late=self.late, fields=_FIELDS, extra=_POLL if kind == "poll" else ""
        )
        if kind == "tick":
            reply(200, "tick")
        elif kind == "home":
            reply(
                200,
                f"<!doctype html>home<script>{_POLL if 'poll' in handler.path else ''}</script>",
            )
        elif method == "GET":
            reply(200, page)
        elif kind == "code":
            self.sent.append("code")
            time.sleep(self.delay)
            good = self._code_ok("alice", json.loads(body)["code"])
            token = {"token": f"token-{time.time_ns():x}"}
            headers = {"Set_Cookie": cookie()} if good else {}
            reply(200 if good else 401, json.dumps(token), **headers)
        else:
            self.sent.append("password")
            data = json.loads(body) if script else {k: v[0] for k, v in parse_qs(body).items()}
            time.sleep(self.delay)
            if not self._password_ok(data["email"], data["pw"]):
                reply(401 if script else 200, "{}" if script else "Wrong password" + page)
            elif kind == "otp":
                reply(200, "{}")
            elif kind == "spa":
                reply(200, json.dumps({"token": f"token-{time.time_ns():x}"}), Set_Cookie=cookie())
            else:
                reply(302, "", Location=f"/slow/home?{kind}", Set_Cookie=cookie())


class PageApp(AuthApp):
    """Serves the given pages and notes everything that is posted to them.

    A page can have another answer to ``POST``, under ``"POST /path"``.
    """

    def __init__(self) -> None:
        super().__init__()
        self.pages: dict[str, str] = {}
        self.posts: list[tuple[str, dict[str, Any]]] = []

    def handle(self, handler: BaseHTTPRequestHandler, method: str) -> None:
        path = handler.path.partition("?")[0]
        if path not in self.pages:
            super().handle(handler, method)
            return
        text = self.pages[path]
        if method == "POST":
            body = handler.rfile.read(int(handler.headers.get("Content-Length") or 0)).decode()
            self.posts.append((path, {k: v[0] for k, v in parse_qs(body).items()}))
            text = self.pages.get(f"POST {path}", "thanks")
        handler.send_response(200)
        handler.send_header("Content-Type", "text/html; charset=utf-8")
        handler.send_header("Content-Length", str(len(text.encode())))
        handler.end_headers()
        handler.wfile.write(text.encode())
