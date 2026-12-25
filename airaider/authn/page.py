"""What a login page does after its button was pressed, and when to stop watching it.

A page can start its request long after the click, so an idle network proves nothing. The
decisions are here, without a browser and without a clock; ``sandbox.py`` drives them.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from typing import Any, Literal
from urllib.parse import unquote_plus


Action = Literal["wait", "code", "ask", "again", "idle"]

#: Seconds without any change after which a login form that is back means a refusal.
_FORM_IS_BACK = 1.5
#: The same if the page was not loaded again, so it may still be working.
_NOTHING_MOVES = 4.0
#: A page that never comes to rest is checked anyway after this time.
_RESTLESS = 5.0
#: Between two checks: this at least, then twice as long each time.
_FIRST_PAUSE = 1.0
_MAX_CHECKS = 10


@dataclass(frozen=True)
class Look:
    """The page at one moment."""

    url: str
    #: Differs for every document that was loaded.
    document: str
    complete: bool
    #: Cookies and localStorage, as a Playwright storage state.
    state: str
    code_field: bool
    form: bool
    #: Requests are on their way.
    busy: bool = False
    #: HTTP status of the answer to the request that carried the secret; 0 before it.
    answer: int = 0
    retry_after: str | None = None

    def resembles(self, other: Look) -> bool:
        return replace(self, busy=False) == replace(other, busy=False)


def commands(form: str, code: str, path: str) -> str:
    """Input for ``agent-browser batch`` that :func:`read_look` understands.

    The requests come first: when they show an answer, the state after it follows.
    """
    steps = [
        ["network", "requests"],
        ["eval", "[performance.timeOrigin, document.readyState, location.href]"],
        ["is", "visible", form],
        *([["is", "visible", code]] if code else []),
        ["state", "save", path],
    ]
    return json.dumps(steps)


def _carries(body: Any, secret: str) -> bool:
    if not isinstance(body, str):
        return False
    quoted = {json.dumps(secret)[1:-1], json.dumps(secret, ensure_ascii=False)[1:-1]}
    decoded = (body, unquote_plus(body), unquote_plus(body, "latin-1"))
    return any(form in text for text in decoded for form in {secret, *quoted})


def _requests(rows: list[dict[str, Any]], secret: str) -> tuple[bool, int, str | None]:
    """Whether requests are on their way, and the answer to the one with ``secret``."""
    # The steps of a redirect share their id, and only the last one gets a status.
    last = {row.get("requestId"): row for row in rows}
    busy = any(not row.get("status") for row in last.values())
    sent = [row for row in rows if _carries(row.get("postData"), secret)]
    if not sent:
        return busy, 0, None
    answer = last[sent[-1].get("requestId")]
    headers = {str(k).lower(): str(v) for k, v in (answer.get("responseHeaders") or {}).items()}
    return busy, int(answer.get("status") or 0), headers.get("retry-after")


def document_status(output: str) -> tuple[int, str | None]:
    """HTTP status and ``Retry-After`` of the page itself; 0 if they are not known."""
    try:
        rows = json.loads(output)["data"]["requests"]
        shown = [row for row in rows if row.get("resourceType") == "Document"][-1]
        headers = {str(k).lower(): str(v) for k, v in (shown.get("responseHeaders") or {}).items()}
        return int(shown.get("status") or 0), headers.get("retry-after")
    except (ValueError, TypeError, KeyError, IndexError, AttributeError):
        return 0, None


def read_look(output: str, state: str, secret: str) -> Look | None:
    """``None`` while the page changes, when some commands have no answer."""
    try:
        rows = json.loads(output)
        requests, page, *visible, saved = rows
        if not (requests["success"] and page["success"] and saved["success"]):
            return None
        document, ready, url = page["result"]["result"]
        busy, answer, retry = _requests(requests["result"]["requests"], secret)
        # An element that does not exist is an error for the browser tool.
        form, *code = (bool(row["success"] and row["result"]["visible"]) for row in visible)
        json.loads(state)
    except (ValueError, TypeError, KeyError, AttributeError):
        return None
    return Look(
        url=str(url),
        document=str(document),
        complete=ready == "complete",
        state=state,
        code_field=any(code),
        form=form,
        busy=busy,
        answer=answer,
        retry_after=retry,
    )


class Watch:
    """Decides after every look what to do next.

    ``ask``: ask the check whether the login works, then call :meth:`asked`.
    ``code``: the field for the one-time code is there.
    ``again``: the form is back and the check refuses the session.
    ``idle``: the page came to rest somewhere else, and the check refuses the session.
    """

    def __init__(self, before: Look, *, expects_code: bool) -> None:
        self._before = before
        self._expects_code = expects_code
        self._last = before
        self._moved_at: float | None = None
        self._still_since = 0.0
        self._asked_at = float("-inf")
        self._asked_for: tuple[str, int] | None = None
        self._refused_at = float("-inf")
        self._pause = _FIRST_PAUSE
        self._checks = 0

    def step(self, look: Look, now: float) -> Action:
        if self._expects_code and look.code_field:
            return "code"
        resting = look.complete and not look.busy
        if not resting or not look.resembles(self._last):
            self._still_since = now
        still = resting and look.resembles(self._last)
        self._last = look
        if self._moved_at is None:
            if look.resembles(self._before):
                return "wait"
            self._moved_at = now
        end = self._end(look, now - self._still_since) if still else "wait"
        if end != "wait" and self._refused_at >= self._still_since:
            return end
        since = now - self._asked_at
        due = (
            since >= self._pause
            or end != "wait"
            or self._asked_for != (look.document, look.answer)
        )  # fmt: skip
        ready = still or now - self._moved_at >= _RESTLESS
        if ready and due and since >= _FIRST_PAUSE and self._checks < _MAX_CHECKS:
            return "ask"
        return "wait"

    def _end(self, look: Look, still_for: float) -> Action:
        """What the page means if it stays as it is."""
        if look.form:
            reloaded = look.document != self._before.document or 400 <= look.answer < 500
            if still_for >= _FORM_IS_BACK and reloaded:
                return "again"
            # Without an answer the page may not have sent anything yet.
            return "again" if still_for >= _NOTHING_MOVES and look.answer else "wait"
        if still_for >= _NOTHING_MOVES and not self._expects_code:
            return "idle"
        return "wait"

    def asked(self, now: float, *, refused: bool) -> None:
        """The check did not accept the session; ``refused`` unless it had no answer."""
        self._checks += 1
        self._pause = _FIRST_PAUSE if self._checks == 1 else self._pause * 2
        self._asked_at, self._asked_for = now, (self._last.document, self._last.answer)
        if refused:
            self._refused_at = now
