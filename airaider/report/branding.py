"""Client and tester names and logos for the report cover.

Logos are stored inside the run directory as data, so a report never loads anything from a
network or from a path on somebody else's machine. Only PNG and JPEG are accepted: SVG can
carry scripts and remote references.
"""

from __future__ import annotations

import base64
import binascii
import io
import json
import logging
import warnings
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from PIL import Image

from airaider.core.run_files import read_text
from airaider.report.writer import atomic_write_text


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

BRANDING_FILENAME = "report_branding.json"
MAX_LOGO_BYTES = 1_000_000
_MAX_PIXELS = 4000
_MAX_NAME = 200
_FORMATS = {"PNG": "image/png", "JPEG": "image/jpeg"}


class BrandingError(ValueError):
    """A name or logo cannot be used."""


@dataclass(frozen=True)
class Party:
    name: str = ""
    logo: bytes = b""

    @property
    def data_uri(self) -> str:
        if not self.logo:
            return ""
        kind, _, _ = inspect_logo(self.logo)
        return f"data:{kind};base64,{base64.b64encode(self.logo).decode('ascii')}"


@dataclass(frozen=True)
class Branding:
    client: Party = Party()
    tester: Party = Party()


def inspect_logo(data: bytes) -> tuple[str, int, int]:
    """Return ``(media type, width, height)``, or raise when it is not a usable image."""
    if len(data) > MAX_LOGO_BYTES:
        raise BrandingError(f"a logo must be at most {MAX_LOGO_BYTES // 1000} kB")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            with Image.open(io.BytesIO(data), formats=tuple(_FORMATS)) as image:
                kind, (width, height) = str(image.format), image.size
                fits = max(width, height) <= _MAX_PIXELS
                if fits:
                    image.load()
    except Exception as exc:
        raise BrandingError("a logo must be a valid PNG or JPEG file") from exc
    if not fits:
        raise BrandingError(f"a logo must be at most {_MAX_PIXELS} pixels wide or high")
    return _FORMATS[kind], width, height


def make_party(name: str | None, logo: Path | None, previous: Party) -> Party:
    """Build a party from options; an option that was not given keeps its earlier value."""
    data = previous.logo
    if logo is not None:
        try:
            if logo.stat().st_size > MAX_LOGO_BYTES:
                raise BrandingError(f"a logo must be at most {MAX_LOGO_BYTES // 1000} kB")
            data = logo.read_bytes()
        except OSError as exc:
            raise BrandingError(f"cannot read the logo: {exc}") from exc
        inspect_logo(data)
    label = previous.name if name is None else " ".join(name.split())
    if len(label) > _MAX_NAME:
        raise BrandingError(f"a name must be at most {_MAX_NAME} characters")
    return Party(label, data)


def write_branding(run_dir: Path, branding: Branding) -> None:
    document: dict[str, Any] = {"schema_version": 1}
    for key, party in (("client", branding.client), ("tester", branding.tester)):
        document[key] = {"name": party.name, "logo": base64.b64encode(party.logo).decode("ascii")}
    text = json.dumps(document, ensure_ascii=False, indent=2) + "\n"
    atomic_write_text(run_dir / BRANDING_FILENAME, text)


def _party(raw: Any) -> Party:
    if not isinstance(raw, dict):
        return Party()
    name = raw.get("name")
    label = " ".join(name.split())[:_MAX_NAME] if isinstance(name, str) else ""
    try:
        logo = base64.b64decode(str(raw.get("logo") or ""), validate=True)
        if logo:
            inspect_logo(logo)
    except (binascii.Error, ValueError):
        logger.warning("ignoring an invalid logo in %s", BRANDING_FILENAME)
        logo = b""
    return Party(label, logo)


def load_branding(run_dir: Path) -> Branding:
    """Read the branding of a run; anything invalid in it is left out."""
    path = run_dir / BRANDING_FILENAME
    if not path.is_file():
        return Branding()
    try:
        raw = json.loads(read_text(path))
    except (OSError, ValueError, RecursionError):
        logger.warning("%s is unreadable; the report has no branding", path)
        return Branding()
    if not isinstance(raw, dict):
        return Branding()
    return Branding(_party(raw.get("client")), _party(raw.get("tester")))


__all__ = [
    "BRANDING_FILENAME",
    "Branding",
    "BrandingError",
    "Party",
    "inspect_logo",
    "load_branding",
    "make_party",
    "write_branding",
]
