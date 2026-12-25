"""The one order in which text is masked before it is stored or passed on.

First the known secrets of the test identities (:mod:`airaider.authn.redaction`), then the
credentials in URLs by their form (:mod:`airaider.report.url_masking`). The other way round,
masking a URL could cut a known secret at a ``;`` or ``&``, and what remains of it would no
longer be recognized.
"""

from __future__ import annotations

from typing import Any

from airaider.authn.redaction import redact, redact_data
from airaider.report.url_masking import mask_data, mask_urls


def mask_text(text: str) -> str:
    return mask_urls(redact(text))


def mask_shared(value: Any) -> Any:
    """A copy of *value* with :func:`mask_text` applied to every string in it."""
    return mask_data(redact_data(value))


__all__ = ["mask_shared", "mask_text"]
