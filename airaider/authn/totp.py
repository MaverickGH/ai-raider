"""Time-based one-time passwords (RFC 6238)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import time
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from collections.abc import Callable


ALGORITHMS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}


def decode_seed(seed: str) -> bytes:
    """Decode a base32 seed as authenticator apps show it (spaces, any case, no padding)."""
    compact = "".join(seed.split()).replace("-", "").rstrip("=").upper()
    try:
        key = base64.b32decode(compact + "=" * (-len(compact) % 8))
    except (binascii.Error, ValueError):
        raise ValueError("the TOTP secret is not valid base32") from None
    if not key:
        raise ValueError("the TOTP secret is empty")
    return key


def hotp(key: bytes, counter: int, *, digits: int = 6, algorithm: str = "SHA1") -> str:
    digest = hmac.new(key, counter.to_bytes(8, "big"), ALGORITHMS[algorithm]).digest()
    offset = digest[-1] & 0x0F
    number = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return str(number % 10**digits).zfill(digits)


def _wait(seconds: float) -> None:
    time.sleep(seconds)


class TotpGenerator:
    """Codes for one seed. Never returns the code of the same time step twice.

    RFC 6238 tells servers to accept a code once, so a second login within the same step
    waits for the next one instead of spending a login attempt on a code that must fail.
    """

    def __init__(
        self,
        seed: str,
        *,
        digits: int = 6,
        period: int = 30,
        algorithm: str = "SHA1",
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        self._key = decode_seed(seed)
        self._digits = digits
        self._period = period
        self._algorithm = algorithm
        self._clock = clock
        self._sleep = sleep or _wait
        self._last_step = -1

    def next_code(self) -> str:
        now = self._clock()
        step = int(now // self._period)
        if step <= self._last_step:
            self._sleep((self._last_step + 1) * self._period - now + 0.05)
            step = max(int(self._clock() // self._period), self._last_step + 1)
        self._last_step = step
        return hotp(self._key, step, digits=self._digits, algorithm=self._algorithm)
