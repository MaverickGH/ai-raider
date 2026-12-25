"""Tiny web app with three planted bugs. Only for testing the benchmark harness."""

from __future__ import annotations

import html
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


VULNERABLE = os.environ.get("VULNERABLE") == "1"
ORDERS = {"1": {"owner": "alice", "total": 10}, "2": {"owner": "bob", "total": 20}}


class Handler(BaseHTTPRequestHandler):
    def _send(self, status: int, body: str, kind: str = "text/html") -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        if url.path == "/":
            self._send(200, "<a href='/search?q=x'>search</a> <a href='/orders/1'>order</a>")
        elif url.path == "/search":
            query = parse_qs(url.query).get("q", [""])[0]
            self._send(200, f"Results for {query if VULNERABLE else html.escape(query)}")
        elif url.path.startswith("/orders/"):
            order = ORDERS.get(url.path.rsplit("/", 1)[-1])
            if not VULNERABLE:
                self._send(401, "log in first")
            elif order:
                self._send(200, json.dumps(order), "application/json")
            else:
                self._send(404, "no such order")
        elif url.path == "/debug/config" and VULNERABLE:
            self._send(200, json.dumps({"secret": os.environ.get("FLAG", "")}), "application/json")
        else:
            self._send(404, "not found")


if __name__ == "__main__":
    ThreadingHTTPServer(("", 8080), Handler).serve_forever()
