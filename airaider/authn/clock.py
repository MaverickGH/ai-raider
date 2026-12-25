"""One clock for session checks and recorded results, so that they can be compared.

The system clock can be set back during a scan. A period without a session would then end
before it started, and no result would fall into it.
"""

from __future__ import annotations

import threading
import time


_lock = threading.Lock()
_offset = time.time() - time.monotonic()


def now() -> float:
    """Seconds since the epoch that never go backwards within a run."""
    return advance_to(time.time())


def advance_to(moment: float) -> float:
    """Go on from ``moment`` if it is later, for example the last time in a resumed run."""
    global _offset  # noqa: PLW0603
    with _lock:
        # The monotonic clock alone would stand still while the computer sleeps.
        elapsed = time.monotonic()
        _offset = max(_offset, moment - elapsed)
        return elapsed + _offset
