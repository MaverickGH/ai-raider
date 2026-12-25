"""Build and encrypt a branded PDF report for a run.

The layout is a professional pentest report (cover page, executive
severity grid, per-finding detail with colored severity badges) rendered
entirely locally with reportlab, so it ships without a browser or heavy system
deps and keeps the report on the user's machine.

The PDF carries FULL finding detail, including proof-of-concept scripts, so it
is encrypted end to end with AES-256. The password is generated locally with a
CSPRNG, shown only to the local browser, and never leaves the machine except in
the user's own hands. AiRaider cannot read the delivered report.
"""

from __future__ import annotations

import html
import json
import logging
import re
import secrets
from datetime import datetime
from io import BytesIO
from pathlib import Path
from typing import TYPE_CHECKING, Any

from markdown_it import MarkdownIt
from pypdf import PdfReader, PdfWriter
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as pdfcanvas
from reportlab.platypus import (
    CondPageBreak,
    Flowable,
    Image,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from airaider.core.run_files import checked
from airaider.interface.viewer.transcript import (
    read_run_summary,
    read_vulnerabilities,
)
from airaider.report.audit import (
    AuditContext,
    Block,
    branding_fields,
    coverage_blocks,
    engagement_blocks,
    load_context,
    management_blocks,
    prose,
    review_notice,
    signoff_blocks,
    standards_blocks,
    target_names,
    value_text,
)
from airaider.report.i18n import get_report_lang, set_report_lang, t
from airaider.report.retest import load_retest_document
from airaider.report.severity import count_severities, severity_of
from airaider.report.url_masking import mask_data
from airaider.report.writer import standards_rows, triage_lines


if TYPE_CHECKING:
    from markdown_it.token import Token


# Palette lifted from the cloud report theme (styles/base.ts, docx/theme.ts).
_INK = colors.HexColor("#000000")
_TEXT = colors.HexColor("#1a1a1a")
_MUTED = colors.HexColor("#666666")
_FAINT = colors.HexColor("#999999")
_BORDER = colors.HexColor("#e5e5e5")
_LIGHT_BG = colors.HexColor("#f7f7f7")

_SEVERITY_COLORS = {
    "critical": colors.HexColor("#dc2626"),
    "high": colors.HexColor("#ea580c"),
    "medium": colors.HexColor("#ca8a04"),
    "low": colors.HexColor("#2563eb"),
    "info": _MUTED,
    "unknown": colors.HexColor("#7e22ce"),
}

logger = logging.getLogger(__name__)

# Helvetica stands in for Geist: a clean sans with no font file to ship.
# These are reassigned per render by _resolve_fonts_and_lang: base-14 Helvetica has
# no Cyrillic glyphs, so a Russian report swaps in a system Unicode TTF.
_SANS = "Helvetica"
_SANS_BOLD = "Helvetica-Bold"
_MONO = "Courier"

# Candidate (regular, bold) system TTFs with Cyrillic, tried in order. No font is
# bundled, so we borrow one from the OS; if none exists, ru falls back to en labels.
_CYRILLIC_FONT_CANDIDATES: tuple[tuple[str, str], ...] = (
    (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    ),
    ("/usr/share/fonts/dejavu/DejaVuSans.ttf", "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf"),
    ("/usr/share/fonts/TTF/DejaVuSans.ttf", "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf"),
    # Arial Unicode covers the most scripts and symbols, but has no bold face of its own.
    ("/Library/Fonts/Arial Unicode.ttf", "/System/Library/Fonts/Supplemental/Arial Bold.ttf"),
    (
        "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
    ),
    ("/Library/Fonts/Arial.ttf", "/Library/Fonts/Arial Bold.ttf"),
    ("C:\\Windows\\Fonts\\arial.ttf", "C:\\Windows\\Fonts\\arialbd.ttf"),
)

# Monospace fonts for code that Courier cannot show; without one, code uses the sans font.
_MONO_FONT_CANDIDATES = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
    "/System/Library/Fonts/Supplemental/Courier New.ttf",
    "/Library/Fonts/Courier New.ttf",
    "C:\\Windows\\Fonts\\cour.ttf",
)

_cyrillic_registered: tuple[str, str] | None = None


def _register_cyrillic_fonts() -> tuple[str, str] | None:
    """Register a system Unicode TTF (regular, bold) with Cyrillic, or return None."""
    global _cyrillic_registered  # noqa: PLW0603 - one-time module-level font-registration cache
    if _cyrillic_registered is not None:
        return _cyrillic_registered
    for regular, bold in _CYRILLIC_FONT_CANDIDATES:
        if not Path(regular).exists():
            continue
        try:
            pdfmetrics.registerFont(TTFont("AiRaiderSans", regular))
            bold_path = bold if Path(bold).exists() else regular
            pdfmetrics.registerFont(TTFont("AiRaiderSans-Bold", bold_path))
            # Without a family, bold text in a paragraph falls back to the regular face.
            pdfmetrics.registerFontFamily(
                "AiRaiderSans",
                normal="AiRaiderSans",
                bold="AiRaiderSans-Bold",
                italic="AiRaiderSans",
                boldItalic="AiRaiderSans-Bold",
            )
        except Exception:  # noqa: BLE001, S112  # nosec B112 - broken font must not crash
            continue
        _cyrillic_registered = ("AiRaiderSans", "AiRaiderSans-Bold")
        return _cyrillic_registered
    return None


def _register_mono_font() -> str | None:
    for path in _MONO_FONT_CANDIDATES:
        if not Path(path).exists():
            continue
        try:
            pdfmetrics.registerFont(TTFont("AiRaiderMono", path))
        except Exception:  # noqa: BLE001, S112  # nosec B112 - broken font must not crash
            continue
        return "AiRaiderMono"
    return None


def _is_latin(content: Any) -> bool:
    """Whether the base-14 fonts can show everything a report quotes."""
    try:
        json.dumps(content, ensure_ascii=False, default=str).encode("cp1252")
    except (UnicodeEncodeError, ValueError, RecursionError):
        return False
    return True


def _resolve_fonts_and_lang(lang: str) -> tuple[str, str, str]:
    """Pick (sans, sans_bold, effective_lang) for the report.

    Latin (en) uses Helvetica as before. Russian needs a Cyrillic TTF; if the host
    has none, we fall back to English labels so the PDF stays readable instead of
    rendering boxes."""
    if lang != "ru":
        return "Helvetica", "Helvetica-Bold", lang
    fonts = _register_cyrillic_fonts()
    if fonts:
        return fonts[0], fonts[1], "ru"
    logger.warning(
        "No Cyrillic TTF found on this host; PDF report labels fall back to English. "
        "Install DejaVu Sans (or Arial) for a Russian PDF.",
    )
    return "Helvetica", "Helvetica-Bold", "en"


_PAGE_W, _PAGE_H = A4
_INLINE_MD = MarkdownIt("commonmark", {"html": False, "linkify": False}).disable(
    ["autolink", "image", "link"]
)
_UNSAFE_TEXT_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff\ufffe\uffff]")


def _code_markup(value: Any) -> str:
    """Escape code and keep its indentation, which Paragraph would collapse."""
    lines = _normalize_text(value).expandtabs(4).split("\n")
    return "<br/>".join(
        "&nbsp;" * (len(line) - len(line.lstrip(" "))) + html.escape(line.lstrip(" "))
        for line in lines
    )


def _normalize_text(value: Any) -> str:
    """Normalize characters that ReportLab cannot safely serialize."""
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    return _UNSAFE_TEXT_RE.sub("\ufffd", text)


def _esc(value: Any) -> str:
    """Escape a value for reportlab's Paragraph markup."""
    return html.escape(_normalize_text(value)).replace("\n", "<br/>")


class _NumberedCanvas(pdfcanvas.Canvas):  # type: ignore[misc]  # reportlab base is untyped
    """Two-pass canvas that prints 'Page X of Y' on every page after the cover."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._saved_states: list[dict[str, Any]] = []

    def showPage(self) -> None:  # noqa: N802 - reportlab API
        self._saved_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        total = len(self._saved_states)
        for index, state in enumerate(self._saved_states):
            self.__dict__.update(state)
            if index > 0:  # skip the cover page
                self._draw_footer(index + 1, total)
            super().showPage()
        super().save()

    def _draw_footer(self, page: int, total: int) -> None:
        self.setFont(_SANS, 8)
        self.setFillColor(_FAINT)
        self.drawCentredString(_PAGE_W / 2, 14 * mm, t("page_fmt").format(p=page, n=total))


class _LogoMark(Flowable):  # type: ignore[misc]  # reportlab base is untyped
    """The rounded-square AiRaider mark drawn inline (no raster asset to ship)."""

    def __init__(self, size: float = 30) -> None:
        super().__init__()
        self.size = size
        self.width = size
        self.height = size

    def draw(self) -> None:
        c = self.canv
        s = self.size
        c.setFillColor(_INK)
        c.roundRect(0, 0, s, s, s * 0.28, fill=1, stroke=0)
        c.setFillColor(colors.white)
        c.setFont(_SANS_BOLD, s * 0.56)
        c.drawCentredString(s / 2, s * 0.3, "A")


def _styles() -> dict[str, ParagraphStyle]:
    styles: dict[str, ParagraphStyle] = {}
    styles["wordmark"] = ParagraphStyle(
        "Wordmark", fontName=_SANS_BOLD, fontSize=17, leading=20, textColor=_INK
    )
    styles["badge_label"] = ParagraphStyle(
        "BadgeLabel", fontName=_SANS_BOLD, fontSize=9, leading=12, textColor=_MUTED
    )
    styles["cover_title"] = ParagraphStyle(
        "CoverTitle", fontName=_SANS_BOLD, fontSize=34, leading=38, textColor=_INK
    )
    styles["cover_org"] = ParagraphStyle(
        "CoverOrg", fontName=_SANS, fontSize=13, leading=18, textColor=_MUTED
    )
    styles["meta_label"] = ParagraphStyle(
        "MetaLabel", fontName=_SANS_BOLD, fontSize=8, leading=12, textColor=_MUTED
    )
    styles["meta_value"] = ParagraphStyle(
        "MetaValue", fontName=_SANS, fontSize=10.5, leading=14, textColor=_TEXT
    )
    styles["section"] = ParagraphStyle(
        "Section", fontName=_SANS_BOLD, fontSize=18, leading=22, textColor=_INK, spaceAfter=6
    )
    styles["finding"] = ParagraphStyle(
        "Finding", fontName=_SANS_BOLD, fontSize=13, leading=17, textColor=_INK, spaceBefore=6
    )
    styles["field_label"] = ParagraphStyle(
        "FieldLabel",
        fontName=_SANS_BOLD,
        fontSize=8.5,
        leading=12,
        textColor=_MUTED,
        spaceBefore=10,
        spaceAfter=2,
    )
    styles["body"] = ParagraphStyle(
        "Body", fontName=_SANS, fontSize=10, leading=15, textColor=_TEXT, spaceAfter=8
    )
    styles["md_heading"] = ParagraphStyle(
        "MdHeading",
        fontName=_SANS_BOLD,
        fontSize=11,
        leading=15,
        textColor=_INK,
        spaceBefore=10,
        spaceAfter=4,
    )
    styles["bullet"] = ParagraphStyle(
        "Bullet",
        fontName=_SANS,
        fontSize=10,
        leading=15,
        textColor=_TEXT,
        leftIndent=16,
        firstLineIndent=-11,
        spaceAfter=3,
    )
    styles["meta_inline"] = ParagraphStyle(
        "MetaInline", fontName=_SANS, fontSize=9, leading=13, textColor=_MUTED, spaceBefore=4
    )
    # spaceBefore/spaceAfter must exceed borderPadding: reportlab does not reserve
    # a bordered paragraph's top padding, so too small a gap lets the background
    # box bleed up over the field label above it.
    styles["code"] = ParagraphStyle(
        "Code",
        fontName=_MONO,
        fontSize=8,
        leading=11,
        textColor=_TEXT,
        backColor=_LIGHT_BG,
        borderColor=_BORDER,
        borderWidth=0.5,
        borderPadding=8,
        spaceBefore=12,
        spaceAfter=12,
    )
    styles["cell"] = ParagraphStyle(
        "Cell", fontName=_SANS, fontSize=8.5, leading=11.5, textColor=_TEXT
    )
    styles["cell_head"] = ParagraphStyle(
        "CellHead", fontName=_SANS_BOLD, fontSize=8, leading=11, textColor=_MUTED
    )
    styles["part"] = ParagraphStyle(
        "Part", fontName=_SANS_BOLD, fontSize=22, leading=28, textColor=_INK, spaceAfter=14
    )
    styles["count"] = ParagraphStyle(
        "Count", fontName=_SANS_BOLD, fontSize=30, leading=32, alignment=TA_CENTER
    )
    styles["count_label"] = ParagraphStyle(
        "CountLabel",
        fontName=_SANS_BOLD,
        fontSize=8,
        leading=12,
        textColor=_MUTED,
        alignment=TA_CENTER,
        spaceBefore=4,
    )
    styles["badge"] = ParagraphStyle(
        "Badge",
        fontName=_SANS_BOLD,
        fontSize=9,
        leading=11,
        textColor=colors.white,
        alignment=TA_CENTER,
    )
    styles["confidential"] = ParagraphStyle(
        "Confidential",
        fontName=_SANS_BOLD,
        fontSize=9,
        leading=12,
        textColor=colors.white,
        alignment=TA_CENTER,
    )
    return styles


def _parse_time(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    text = raw.strip().replace(" UTC", "Z").replace(" ", "T")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _fmt_time(raw: Any) -> str:
    parsed = _parse_time(raw)
    return parsed.strftime("%Y-%m-%d %H:%M UTC") if parsed else t("not_available")


def _duration(start: Any, end: Any) -> str:
    start_dt = _parse_time(start)
    end_dt = _parse_time(end)
    if not start_dt or not end_dt:
        return t("not_available")
    try:
        seconds = int((end_dt - start_dt).total_seconds())
    except (OverflowError, TypeError):
        return t("not_available")
    if seconds < 0:
        return t("not_available")
    hours, remainder = divmod(seconds, 3600)
    minutes, secs = divmod(remainder, 60)
    units = ((hours, "unit_hours"), (minutes, "unit_minutes"), (secs, "unit_seconds"))
    parts = [f"{amount}{t(unit)}" for amount, unit in units]
    if hours:
        return " ".join(parts)
    return " ".join(parts[1:] if minutes else parts[2:])


def _severity_badge(styles: dict[str, ParagraphStyle], severity: str) -> Table:
    """A colored pill matching .severity-badge in the cloud report."""
    color = _SEVERITY_COLORS[severity]
    label = t(f"sev_{severity}").upper()
    width = pdfmetrics.stringWidth(label, styles["badge"].fontName, styles["badge"].fontSize)
    table = Table([[Paragraph(_esc(label), styles["badge"])]], colWidths=[width + 20])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), color),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    table.hAlign = "LEFT"
    return table


def _severity_grid(styles: dict[str, ParagraphStyle], counts: dict[str, int]) -> Table:
    """The severity grid from the executive summary."""
    cells: list[list[Flowable]] = []
    for name, count in counts.items():
        color = _SEVERITY_COLORS[name]
        count_style = ParagraphStyle(f"Count{name}", parent=styles["count"], textColor=color)
        cells.append(
            [
                Paragraph(str(count), count_style),
                Paragraph(_esc(t(f"sev_{name}").upper()), styles["count_label"]),
            ]
        )
    col = (_PAGE_W - 40 * mm) / len(cells)
    table = Table([cells], colWidths=[col] * len(cells))
    style = [
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 16),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 16),
        ("GRID", (0, 0), (-1, -1), 0.5, _BORDER),
    ]
    for index, name in enumerate(counts):
        style.append(("LINEABOVE", (index, 0), (index, 0), 3, _SEVERITY_COLORS[name]))
    table.setStyle(TableStyle(style))
    return table


def _section(styles: dict[str, ParagraphStyle], title: str) -> Table:
    """Section title with the underline rule from h2.section-title."""
    table = Table([[Paragraph(_esc(title), styles["section"])]], colWidths=[_PAGE_W - 40 * mm])
    table.setStyle(
        TableStyle(
            [
                ("LINEBELOW", (0, 0), (-1, -1), 1, _BORDER),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    return table


_WIDTH = _PAGE_W - 40 * mm
# Sections follow each other; a new page starts only when a title would sit at the bottom.
_ROOM_FOR_SECTION = 45 * mm
_ROOM_FOR_PART = 80 * mm
# A field label and the first lines of its text or code box.
_ROOM_FOR_FIELD = 22 * mm
_NOTICE_COLORS = {"warning": colors.HexColor("#c2410c"), "good": colors.HexColor("#15803d")}
# A table row cannot break across pages, so longer values become paragraphs.
_MAX_CELL = 600


def _grid(rows: list[list[Paragraph]], widths: list[float], *, head: bool) -> Table:
    table = Table(rows, colWidths=widths, repeatRows=1 if head else 0)
    style = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.5, _BORDER),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]
    if head:
        style.append(("BACKGROUND", (0, 0), (-1, 0), _LIGHT_BG))
    table.setStyle(TableStyle(style))
    return table


def _notice(styles: dict[str, ParagraphStyle], block: Block) -> Table:
    table = Table([[Paragraph(_esc(block.text), styles["meta_value"])]], colWidths=[_WIDTH])
    color = _NOTICE_COLORS[block.kind]
    table.setStyle(
        TableStyle(
            [
                ("BOX", (0, 0), (-1, -1), 0.75, color),
                ("LINEBEFORE", (0, 0), (0, -1), 5, color),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ]
        )
    )
    return table


def _field_flowables(
    styles: dict[str, ParagraphStyle], fields: tuple[tuple[str, ...], ...]
) -> list[Flowable]:
    flow: list[Flowable] = []
    rows: list[list[Paragraph]] = []

    def flush() -> None:
        if rows:
            flow.append(_grid(list(rows), [_WIDTH * 0.3, _WIDTH * 0.7], head=False))
            rows.clear()

    for label, value in fields:
        if len(value) <= _MAX_CELL:
            rows.append(
                [
                    Paragraph(_esc(label), styles["cell_head"]),
                    Paragraph(_esc(value), styles["cell"]),
                ]
            )
            continue
        flush()
        flow.append(Paragraph(_esc(label), styles["field_label"]))
        flow.append(Paragraph(_esc(value), styles["body"]))
    flush()
    return flow


def _block_flowables(styles: dict[str, ParagraphStyle], blocks: list[Block]) -> list[Flowable]:
    flow: list[Flowable] = []
    for block in blocks:
        if block.kind == "heading":
            flow.append(CondPageBreak(30 * mm))
            flow.append(Paragraph(_esc(block.text), styles["md_heading"]))
            continue
        if block.kind in _NOTICE_COLORS:
            flow.append(_notice(styles, block))
        elif block.kind == "fields":
            flow.extend(_field_flowables(styles, block.rows))
        elif block.kind == "list":
            flow.extend(
                Paragraph(f"•\u00a0{_esc(item)}", styles["bullet"]) for (item,) in block.rows
            )
        elif block.kind == "table":
            rows = [[Paragraph(_esc(cell), styles["cell_head"]) for cell in block.head]]
            rows += [[Paragraph(_esc(cell), styles["cell"]) for cell in row] for row in block.rows]
            flow.append(_grid(rows, [_WIDTH * share / 100 for share in block.widths], head=True))
        else:
            style = "meta_inline" if block.kind == "note" else "body"
            flow.append(Paragraph(_esc(block.text), styles[style]))
        flow.append(Spacer(1, 8))
    return flow


def _audit_section(
    styles: dict[str, ParagraphStyle], title: str, blocks: list[Block]
) -> list[Flowable]:
    return [
        Spacer(1, 16),
        CondPageBreak(_ROOM_FOR_SECTION),
        _section(styles, title),
        Spacer(1, 10),
        *_block_flowables(styles, blocks),
    ]


def _logo_row(context: AuditContext) -> list[Flowable]:
    images = []
    for party in (context.branding.tester, context.branding.client):
        if not party.logo:
            continue
        width, height = ImageReader(BytesIO(party.logo)).getSize()
        scale = min(150 / width, 48 / height)
        images.append(Image(BytesIO(party.logo), width=width * scale, height=height * scale))
    if not images:
        return []
    table = Table([images], colWidths=[_WIDTH / len(images)] * len(images))
    style = [("LEFTPADDING", (0, 0), (-1, -1), 0), ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]
    if len(images) > 1:
        style.append(("ALIGN", (-1, 0), (-1, 0), "RIGHT"))
    table.setStyle(TableStyle(style))
    table.hAlign = "LEFT"
    for image in images[:1]:
        image.hAlign = "LEFT"
    return [table]


def _brand_mark(size: float, style: ParagraphStyle) -> Table:
    label = Paragraph(_esc(t("brand")), style)
    table = Table([[_LogoMark(size), label]], colWidths=[size + 8, _WIDTH - size - 8])
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    return table


def _cover(
    styles: dict[str, ParagraphStyle], context: AuditContext, run_name: str
) -> list[Flowable]:
    record = context.record
    logos = _logo_row(context)
    # The logos of the parties lead; the tool that made the report then moves to the bottom.
    mark = _brand_mark(12, styles["meta_inline"]) if logos else _brand_mark(30, styles["wordmark"])

    # Bounded, because the cover is laid out as one page.
    target = ", ".join(target_names(record))
    target = f"{target[:200]}…" if len(target) > 200 else target
    meta_rows = [
        *((label.upper(), value[:200]) for label, value in branding_fields(context)),
        (t("m_target"), target or "unknown target"),
        (t("m_run"), run_name),
        (t("m_scan_mode"), value_text("mode", record.get("scan_mode"))),
        (t("m_status"), value_text("status", record.get("status"))),
        (t("m_started"), _fmt_time(record.get("start_time"))),
        (t("m_completed"), _fmt_time(record.get("end_time"))),
        (t("m_duration"), _duration(record.get("start_time"), record.get("end_time"))),
    ]
    meta_table = Table(
        [
            [
                Paragraph(_esc(label), styles["meta_label"]),
                Paragraph(_esc(value), styles["meta_value"]),
            ]
            for label, value in meta_rows
        ],
        colWidths=[38 * mm, _PAGE_W - 40 * mm - 38 * mm],
    )
    meta_table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LINEBELOW", (0, 0), (-1, -2), 0.5, _BORDER),
            ]
        )
    )

    confidential = Table(
        [[Paragraph(_esc(t("confidential")), styles["confidential"])]], colWidths=[120]
    )
    confidential.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _INK),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    confidential.hAlign = "CENTER"

    return [
        *(logos or [mark]),
        Spacer(1, 80 if logos else 114),
        Paragraph(_esc(t("pdf_kicker")), styles["badge_label"]),
        Spacer(1, 20),
        Paragraph(_esc(t("pdf_cover_title")), styles["cover_title"]),
        Spacer(1, 8),
        Paragraph(_esc(target or "Target"), styles["cover_org"]),
        Spacer(1, 22),
        _notice(styles, review_notice(context)),
        Spacer(1, 22),
        meta_table,
        Spacer(1, 40),
        confidential,
        *([Spacer(1, 24), mark] if logos else []),
        PageBreak(),
    ]


def _inline_md(text: str) -> str:
    """Render a safe subset of inline Markdown as ReportLab markup."""
    tokens = _INLINE_MD.parseInline(_normalize_text(text))[0].children or []
    return "".join(_inline_token_markup(token) for token in tokens)


def _inline_token_markup(token: Token) -> str:
    fixed_markup = {
        "strong_open": "<b>",
        "strong_close": "</b>",
        "em_open": "<i>",
        "em_close": "</i>",
        "hardbreak": "<br/>",
        "softbreak": " ",
    }.get(token.type)
    if fixed_markup is not None:
        return fixed_markup
    if token.type == "code_inline":
        return f'<font face="{_MONO}" color="#b31d28">{html.escape(token.content)}</font>'
    # Unsupported token content remains escaped so parser extensions cannot
    # expose ReportLab tags.
    return html.escape(token.content)


def _markdown_paragraph(text: str, style: ParagraphStyle) -> Paragraph:
    """Build a Markdown paragraph, falling back to escaped source text."""
    source = _normalize_text(text)
    try:
        return Paragraph(_inline_md(source), style)
    except ValueError:
        return Paragraph(_esc(source), style)


def _strip_leading_heading(md: str) -> str:
    """Drop a single leading markdown heading (each section adds its own title)."""
    lines = md.lstrip("\n").split("\n")
    if lines and re.match(r"^#{1,6}\s+", lines[0].strip()):
        return "\n".join(lines[1:]).lstrip("\n")
    return md


def _markdown_flowables(  # noqa: PLR0915 - cohesive block parser, splitting hurts clarity
    md: str, styles: dict[str, ParagraphStyle]
) -> list[Flowable]:
    """Render a markdown block (headings, lists, fenced code, prose) to flowables."""
    flow: list[Flowable] = []
    para: list[str] = []
    bullets: list[tuple[str, str]] = []

    def flush_para() -> None:
        if para:
            flow.append(_markdown_paragraph(" ".join(para), styles["body"]))
            para.clear()

    def flush_bullets() -> None:
        for marker, item in bullets:
            flow.append(_markdown_paragraph(f"{marker}\u00a0{item}", styles["bullet"]))
        bullets.clear()

    lines = md.replace("\r\n", "\n").split("\n")
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        if stripped.startswith("```"):
            flush_para()
            flush_bullets()
            i += 1
            code: list[str] = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code.append(lines[i])
                i += 1
            i += 1  # closing fence
            flow.append(Paragraph(_code_markup("\n".join(code)) or "&nbsp;", styles["code"]))
            continue
        if not stripped:
            flush_para()
            flush_bullets()
            i += 1
            continue
        heading = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if heading:
            flush_para()
            flush_bullets()
            flow.append(_markdown_paragraph(heading.group(2), styles["md_heading"]))
            i += 1
            continue
        ordered = re.match(r"^(\d+)\.\s+(.*)$", stripped)
        unordered = re.match(r"^[-*+]\s+(.*)$", stripped)
        if ordered:
            flush_para()
            bullets.append((f"{ordered.group(1)}.", ordered.group(2)))
            i += 1
            continue
        if unordered:
            flush_para()
            bullets.append(("•", unordered.group(1)))
            i += 1
            continue
        flush_bullets()
        para.append(stripped)
        i += 1

    flush_para()
    flush_bullets()
    return flow


_FENCE_RE = re.compile(r"^```([^\n`]*)\n(.*?)\n?```$", re.DOTALL)


def _strip_code_fence(value: Any) -> Any:
    """Drop a wrapping markdown code fence so raw-code fields don't show the
    ``` ```lang ``` marker lines literally in the PDF."""
    if not isinstance(value, str):
        return value
    match = _FENCE_RE.match(value.strip())
    return match.group(2) if match else value


def _field_block(
    styles: dict[str, ParagraphStyle], label: str, value: Any, *, code: bool = False
) -> list[Flowable]:
    if value is None or (isinstance(value, str) and not value.strip()):
        return []
    flow: list[Flowable] = [
        CondPageBreak(_ROOM_FOR_FIELD),
        Paragraph(label.upper(), styles["field_label"]),
    ]
    if code:
        flow.append(Paragraph(_code_markup(value), styles["code"]))
    else:
        flow.extend(_markdown_flowables(str(value), styles))
    return flow


def _finding_flowables(
    styles: dict[str, ParagraphStyle], index: int, vuln: dict[str, Any], review: str
) -> list[Flowable]:
    title = vuln.get("title") or t("untitled_finding")
    severity = severity_of(vuln)

    meta_bits = []
    if vuln.get("cvss") is not None:
        meta_bits.append(f"<b>CVSS</b> {_esc(vuln.get('cvss'))}")
    meta_bits.extend(
        f"<b>{_esc(t(key))}</b> {_esc(vuln.get(key))}"
        for key in ("target", "endpoint", "method")
        if vuln.get(key)
    )

    header: list[Flowable] = [
        Paragraph(f"{index}. {_esc(title)}", styles["finding"]),
        Spacer(1, 4),
        _severity_badge(styles, severity),
    ]
    if meta_bits:
        header.append(Paragraph("&nbsp;&nbsp;".join(meta_bits), styles["meta_inline"]))

    story: list[Flowable] = [KeepTogether(header)]
    story.extend(
        Paragraph(f"<b>{_esc(label)}:</b> {_esc(value)}", styles["meta_inline"])
        for label, value in (
            *triage_lines(vuln),
            (t("tester_review"), t(f"review_{review}")),
        )
    )
    story.extend(_field_block(styles, t("description"), vuln.get("description")))
    story.extend(_field_block(styles, t("impact"), vuln.get("impact")))
    story.extend(_field_block(styles, t("technical_analysis"), vuln.get("technical_analysis")))
    story.extend(_field_block(styles, t("poc"), vuln.get("poc_description")))
    poc_script = _strip_code_fence(vuln.get("poc_script_code"))
    story.extend(_field_block(styles, t("poc_script"), poc_script, code=True))
    story.extend(_field_block(styles, t("evidence"), vuln.get("evidence"), code=True))

    remediation = vuln.get("remediation_steps")
    if isinstance(remediation, list):
        remediation = "\n".join(str(step) for step in remediation)
    story.extend(_field_block(styles, t("remediation"), remediation))
    story.append(CondPageBreak(_ROOM_FOR_FIELD))
    story.append(Paragraph(_esc(t("part_standards").upper()), styles["field_label"]))
    story.extend(
        Paragraph(f"<b>{_esc(name)}:</b> {_esc(value)}", styles["meta_inline"])
        for name, value in standards_rows(vuln)
    )

    story.append(Spacer(1, 22))
    return story


def _retest_flowables(
    styles: dict[str, ParagraphStyle], document: dict[str, Any]
) -> list[Flowable]:
    """The retest section: original finding, verdict, date and evidence."""
    run = document["original_run"].get("run_name") or "unknown"
    counts = "&nbsp;&nbsp;".join(
        f"<b>{_esc(t(f'retest_{verdict}'))}</b> {_esc(count)}"
        for verdict, count in document["summary"].items()
    )
    story: list[Flowable] = [
        Spacer(1, 24),
        CondPageBreak(_ROOM_FOR_PART),
        _section(styles, t("retest_section")),
        Spacer(1, 12),
        Paragraph(_esc(t("retest_of_fmt").format(run=run)), styles["body"]),
        Paragraph(counts, styles["body"]),
    ]
    for result in document["results"]:
        verdict = t(f"retest_{result['verdict']}")
        if result.get("reason"):
            verdict = f"{verdict}. {t('retest_why_' + result['reason'])}"
        title = f"{result['finding_id']}: {result.get('title') or t('untitled_finding')}"
        story.append(Paragraph(_esc(title), styles["finding"]))
        story.extend(
            Paragraph(f"<b>{_esc(label)}:</b> {_esc(value)}", styles["meta_inline"])
            for label, value in (
                (t("retest_verdict"), verdict),
                (t("retest_date"), result.get("date")),
                (t("severity"), result.get("severity")),
                (t("detected"), result.get("detected")),
                (t("target"), result.get("target")),
                (t("endpoint"), result.get("endpoint")),
            )
            if value
        )
        for key in ("original_evidence", "evidence", "control_evidence"):
            if result.get(key):
                label = t("retest_control" if key == "control_evidence" else f"retest_{key}")
                story.append(Paragraph(_esc(label.upper()), styles["field_label"]))
                # Body font rather than code: Courier has no Cyrillic glyphs.
                story.append(Paragraph(_esc(result[key]), styles["body"]))
        story.append(Spacer(1, 14))
    return story


def _agent_section(styles: dict[str, ParagraphStyle], title: str, text: str) -> list[Flowable]:
    return [
        Spacer(1, 16),
        CondPageBreak(_ROOM_FOR_SECTION),
        _section(styles, title),
        Paragraph(_esc(t("ai_written")), styles["meta_inline"]),
        Spacer(1, 10),
        *_markdown_flowables(_strip_leading_heading(text), styles),
    ]


def _overview_flowables(
    styles: dict[str, ParagraphStyle], context: AuditContext, counts: dict[str, int]
) -> list[Flowable]:
    """The part for management, then the technical part up to the findings."""
    summary, details = prose(context.record)
    story: list[Flowable] = [
        Paragraph(_esc(t("part_management")), styles["part"]),
        _severity_grid(styles, counts),
        Spacer(1, 10),
        Paragraph(t("total_findings_fmt").format(n=len(context.findings)), styles["body"]),
        *_block_flowables(styles, management_blocks(context)),
    ]
    if summary:
        story.extend(_agent_section(styles, t("exec_summary"), summary))
    story += [
        Spacer(1, 24),
        CondPageBreak(_ROOM_FOR_PART),
        Paragraph(_esc(t("part_technical")), styles["part"]),
    ]
    story.extend(_audit_section(styles, t("part_engagement"), engagement_blocks(context)))
    for label, text in details:
        story.extend(_agent_section(styles, label, text))
    story.extend(_audit_section(styles, t("part_coverage"), coverage_blocks(context)))
    story.extend(_audit_section(styles, t("part_standards"), standards_blocks(context)))
    return story


def generate_report_pdf(run_dir: Path, *, show_cost: bool | None = None) -> bytes:
    """Render a branded, full-detail PDF report for the run at ``run_dir``."""
    # The viewer reads an unusable file as empty. A report must not say "no findings" then.
    for name in ("run.json", "vulnerabilities.json"):
        checked(run_dir / name)
    record = read_run_summary(run_dir)
    vulns = [v for v in read_vulnerabilities(run_dir) if isinstance(v, dict)]
    context = load_context(run_dir, record, vulns, show_cost=show_cost)
    retest = load_retest_document(run_dir, record)
    # The PDF matches the language the scan was run with (persisted in run.json).
    # Cyrillic needs a Unicode TTF; if the host lacks one, labels fall back to English.
    lang = str(record.get("report_lang") or get_report_lang())
    sans, sans_bold, effective_lang = _resolve_fonts_and_lang(lang)
    mono = "Courier"
    names = [context.branding.client.name, context.branding.tester.name]
    if effective_lang == "ru" or not _is_latin(
        [record, vulns, retest, context.signoff, context.coverage, names]
    ):
        # An English report can quote text the base-14 fonts would show as boxes.
        if fonts := _register_cyrillic_fonts():
            sans, sans_bold = fonts
        mono = _register_mono_font() or sans
    global _SANS, _SANS_BOLD, _MONO
    _SANS, _SANS_BOLD, _MONO = sans, sans_bold, mono
    set_report_lang(effective_lang)
    try:
        return _build_pdf(run_dir, context, retest)
    finally:
        _SANS, _SANS_BOLD, _MONO = "Helvetica", "Helvetica-Bold", "Courier"


def _build_pdf(run_dir: Path, context: AuditContext, retest: dict[str, Any] | None) -> bytes:
    vulns, retest = context.findings, mask_data(retest)
    counts = count_severities(vulns)
    run_name = str(context.record.get("run_name") or run_dir.name)

    styles = _styles()
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        title=t("pdf_doc_title"),
        author=t("brand"),
        leftMargin=20 * mm,
        rightMargin=20 * mm,
        topMargin=22 * mm,
        bottomMargin=24 * mm,
    )

    story: list[Flowable] = []
    story.extend(_cover(styles, context, run_name))
    story.extend(_overview_flowables(styles, context, counts))
    if retest is not None:
        story.extend(_retest_flowables(styles, retest))

    story.append(Spacer(1, 24))
    story.append(CondPageBreak(_ROOM_FOR_PART))
    story.append(_section(styles, t("findings_section")))
    story.append(Spacer(1, 16))
    if vulns:
        for index, vuln in enumerate(vulns, start=1):
            story.extend(_finding_flowables(styles, index, vuln, context.review(vuln)))
    else:
        story.append(Paragraph(t("no_findings"), styles["body"]))
    story.extend(_audit_section(styles, t("part_signoff"), signoff_blocks(context)))

    doc.build(story, canvasmaker=_NumberedCanvas)
    return buffer.getvalue()


def generate_password() -> str:
    """Return a >=20 character URL-safe password from a CSPRNG."""
    return secrets.token_urlsafe(16)


def encrypt_pdf(pdf_bytes: bytes, password: str) -> bytes:
    """Encrypt a PDF with AES-256 using ``password`` as the user password."""
    reader = PdfReader(BytesIO(pdf_bytes))
    writer = PdfWriter()
    writer.append(reader)
    writer.encrypt(user_password=password, algorithm="AES-256")
    out = BytesIO()
    writer.write(out)
    return out.getvalue()


def build_encrypted_report(run_dir: Path) -> tuple[bytes, str, str]:
    """Build, encrypt, and name the report. Returns (pdf_bytes, password, filename)."""
    record = read_run_summary(run_dir)
    run_name = str(record.get("run_name") or run_dir.name)
    pdf_bytes = generate_report_pdf(run_dir)
    password = generate_password()
    encrypted = encrypt_pdf(pdf_bytes, password)
    filename = f"airaider-report-{run_name}.pdf"
    return encrypted, password, filename


__all__ = [
    "build_encrypted_report",
    "encrypt_pdf",
    "generate_password",
    "generate_report_pdf",
]
