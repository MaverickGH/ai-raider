#!/usr/bin/env python3
"""Send requests as an identity from inside the sandbox, without printing its session.

This file is copied into the sandbox next to the session files, so it uses only the
standard library and nothing from airaider. It refuses hosts other than the identity's
own origin and never follows redirects.

  authn.py request -i user_a [-X POST] [-H 'K: V'] [-d BODY] URL
  authn.py compare -i admin -i user_a -i anonymous [-X GET] URL [URL ...]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


ANONYMOUS = "anonymous"
_PORTS = {"http": 80, "https": 443}


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    if parts.scheme not in _PORTS or not parts.hostname or "@" in parts.netloc or "\\" in url:
        raise SystemExit("error: the URL must be a full http(s) URL without a user name")
    return parts.scheme, parts.hostname.lower(), parts.port or _PORTS[parts.scheme]


def load_headers(name: str, url: str, directory: Path) -> dict[str, str]:
    """Session headers of ``name``, only for a URL on the origin they belong to."""
    if name == ANONYMOUS:
        return {}
    path = directory / f"{name}.json"
    if Path(name).name != name or not path.is_file():
        raise SystemExit(f"error: no session for {name}; call the get_session tool first")
    session = json.loads(path.read_text(encoding="utf-8"))
    if _origin(url) != _origin(session["origin"]):
        raise SystemExit(f"error: {name} belongs to {session['origin']}; nothing was sent")
    headers = dict(session["headers"])
    if "cookies" in session:
        headers.pop("Cookie", None)
        if cookie := cookie_header(session["cookies"], url):
            headers["Cookie"] = cookie
    return headers


def cookie_header(cookies: list[dict[str, Any]], url: str) -> str:
    """The cookies a browser would send to ``url``, which is on their host already."""
    parts = urlsplit(url)
    path = parts.path or "/"
    chosen = [
        cookie
        for cookie in cookies
        if (path == cookie["path"] or path.startswith(cookie["path"].rstrip("/") + "/"))
        and (parts.scheme == "https" or not cookie["secure"])
        and not 0 < cookie["expires"] < time.time()
    ]
    chosen.sort(key=lambda cookie: -len(cookie["path"]))
    return "; ".join(f"{cookie['name']}={cookie['value']}" for cookie in chosen)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def send(
    name: str,
    url: str,
    *,
    directory: Path,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    session = load_headers(name, url, directory)
    _origin(url)
    request = urllib.request.Request(  # noqa: S310 - the scheme is checked above
        url,
        data=body.encode() if body is not None else None,
        headers={**(headers or {}), **session},
        method=method,
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=30) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()
    except OSError as exc:
        raise SystemExit(f"error: request failed: {exc}") from None


def main(argv: list[str] | None = None, directory: Path | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("request", "compare"):
        sub = commands.add_parser(command)
        sub.add_argument("-i", "--identity", action="append", required=True)
        sub.add_argument("-X", "--method", default="GET")
        sub.add_argument("-H", "--header", action="append", default=[])
        sub.add_argument("-d", "--data")
        sub.add_argument("url", nargs="+")
    args = parser.parse_args(argv)
    directory = directory or Path(__file__).resolve().parent
    headers = {}
    for item in args.header:
        key, _, value = item.partition(":")
        headers[key.strip()] = value.strip()

    out = sys.stdout
    for url in args.url:
        if args.command == "compare":
            out.write(f"{args.method} {url}\n")
        for name in args.identity:
            status, answer, body = send(
                name, url, directory=directory, method=args.method, headers=headers, body=args.data
            )
            if args.command == "compare":
                digest = hashlib.sha256(body).hexdigest()[:12]
                start = " ".join(body[:120].decode("utf-8", "replace").split())
                out.write(f"  {name:<20} {status} {len(body):>8} bytes  {digest}  {start}\n")
                continue
            out.write(f"HTTP {status}\n")
            out.writelines(f"{key}: {value}\n" for key, value in answer.items())
            out.write("\n" + body.decode("utf-8", "replace") + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
