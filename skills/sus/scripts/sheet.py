#!/usr/bin/env python3
"""The printable sheet for sus: one page to keep by the phone.

Writes a PDF with no dependencies. Text is drawn with the fonts every PDF
viewer already has, so nothing is embedded and the file opens anywhere. For
languages whose letters those fonts lack (Arabic, Hindi, Chinese and so on)
it fills an HTML page instead, which any browser can print.

Used by `sus.py sheet`. Apache License 2.0. https://github.com/aijacob/sus
"""
from __future__ import annotations

import html
import re
import zlib
from pathlib import Path

PAPER = {"a4": (595.28, 841.89), "letter": (612.0, 792.0)}
PAPER_MM = {"a4": (210.0, 297.0), "letter": (215.9, 279.4)}
LETTER_COUNTRIES = frozenset({"US", "CA"})

BLACK = (0.0, 0.0, 0.0)
RED = (0.78, 0.06, 0.18)
GREY = (0.36, 0.36, 0.36)

# Every word printed on the sheet. Translate these (sus.py sheet --print-strings)
# and pass the result back with --strings to make the sheet in another language.
STRINGS = {
    "lang": "en",
    "dir": "ltr",
    "kicker": "Keep this by the phone",
    "for": "For",
    "title": "Asked to pay, click or share a code?",
    "stop": "Stop. Hang up. It is never rude. A real problem can wait ten minutes while you check with someone below.",
    "nevers_title": "No bank, police officer or company will ever",
    "nevers": [
        "Ask for your PIN, your password or a code sent to your phone.",
        "Tell you to move your money to a \u201csafe account\u201d.",
        "Take payment in gift cards, crypto or cash handed to a courier.",
        "Ask to see your screen or have you install an app.",
        "Tell you to keep it secret, or what to say to your bank.",
    ],
    "word_title": "Our family safe word",
    "word_body": "If someone who says they are family needs money in a hurry, ask for our safe word. "
                 "No word, no money. It is not written here on purpose.",
    "call_title": "Check with one of us first",
    "call_empty": "Write two names and numbers here.",
    "bank_title": "My bank\u2019s real number",
    "bank_empty": "Copy it from the back of your card. Never use a number from a message.",
    "gone_title": "If money or details have already gone",
    "numbers_for": "Numbers for {country}, checked {date}",
    "gone_generic": [
        "Call your bank now, on the number printed on your card. Minutes matter.",
        "Send nothing more, not even to \u201cget it back\u201d.",
        "Report it to the police.",
    ],
    "gone_last": "Then tell one of us. You are not in trouble.",
    "footer": "Made with sus, the free scam checker. github.com/aijacob/sus",
}

# Advance widths of Helvetica (R) and Helvetica-Bold (B) for character codes 32 to 255 in the
# Windows Latin encoding, in thousandths of the font size. From Adobe's Core 14 font metrics.
_W = {
    "R": [int(n) for n in (
        "278 278 355 556 556 889 667 191 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 "
        "278 278 584 584 584 556 1015 667 667 722 722 667 611 778 722 278 500 667 556 833 722 778 667 778 722 667 "
        "611 722 667 944 667 667 611 278 278 278 469 556 333 556 556 500 556 556 278 556 556 222 222 500 222 833 "
        "556 556 556 556 333 500 278 556 500 722 500 500 500 334 260 334 584 761 556 0 222 556 333 1000 556 556 "
        "333 1000 667 333 1000 0 611 0 0 222 222 333 333 350 556 1000 333 1000 500 333 944 0 500 667 278 333 556 "
        "556 556 556 260 556 333 737 370 556 584 333 737 333 400 584 333 333 333 556 537 278 333 333 365 556 834 "
        "834 834 611 667 667 667 667 667 667 1000 722 667 667 667 667 278 278 278 278 722 722 778 778 778 778 778 "
        "584 778 722 722 722 722 667 667 611 556 556 556 556 556 556 889 500 556 556 556 556 278 278 278 278 556 "
        "556 556 556 556 556 556 584 611 556 556 556 556 500 556 500").split()],
    "B": [int(n) for n in (
        "278 333 474 556 556 889 722 238 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 "
        "333 333 584 584 584 611 975 722 722 722 722 667 611 778 722 278 556 722 611 833 722 778 667 778 722 667 "
        "611 722 667 944 667 667 611 333 278 333 584 556 333 556 611 556 611 556 333 611 611 278 278 556 278 889 "
        "611 611 611 611 389 556 333 611 556 778 556 556 500 389 280 389 584 761 556 0 278 556 500 1000 556 556 "
        "333 1000 667 333 1000 0 611 0 0 278 278 500 500 350 556 1000 333 1000 556 333 944 0 500 667 278 333 556 "
        "556 556 556 280 556 333 737 370 556 584 333 737 333 400 584 333 333 333 611 556 278 333 333 365 556 834 "
        "834 834 611 722 722 722 722 722 722 1000 722 667 667 667 667 278 278 278 278 722 722 778 778 778 778 778 "
        "584 778 722 722 722 722 667 667 611 556 556 556 556 556 556 889 556 556 556 556 556 278 278 278 278 611 "
        "611 611 611 611 611 611 584 611 611 611 611 611 556 611 556").split()],
}


class NeedsHtml(Exception):
    """Raised when the wording has letters the PDF fonts cannot draw."""


def _enc(text: str) -> bytes:
    try:
        return text.encode("cp1252")
    except UnicodeEncodeError as exc:
        raise NeedsHtml(f"The built-in PDF writer cannot draw the character {text[exc.start]!r}.") from None


def text_width(text: str, font: str, size: float) -> float:
    table = _W[font]
    return sum(table[b - 32] for b in _enc(text) if b >= 32) * size / 1000.0


_MONTHS = ("January February March April May June July August September October November December").split()


def keep_numbers_whole(text: str) -> str:
    """A phone number split over two lines gets misdialled, so its spaces become non-breaking ones."""
    return re.sub(r"(?<=\d) (?=\d)", "\u00a0", text)


def friendly_date(iso: str, lang: str) -> str:
    m = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", iso or "")
    if not m or lang != "en" or not 1 <= int(m.group(2)) <= 12:
        return iso
    return f"{int(m.group(3))} {_MONTHS[int(m.group(2)) - 1]} {m.group(1)}"


def wrap(text: str, font: str, size: float, max_w: float) -> list:
    lines, cur = [], ""
    for word in keep_numbers_whole(text).split(" "):
        if not word:
            continue
        while text_width(word, font, size) > max_w and len(word) > 1:   # a word wider than the column
            cut = len(word) - 1
            while cut > 1 and text_width(word[:cut], font, size) > max_w:
                cut -= 1
            if cur:
                lines.append(cur)
                cur = ""
            lines.append(word[:cut])
            word = word[cut:]
        trial = word if not cur else cur + " " + word
        if not cur or text_width(trial, font, size) <= max_w:
            cur = trial
        else:
            lines.append(cur)
            cur = word
    if cur:
        lines.append(cur)
    return lines or [""]


class Canvas:
    """Just enough PDF drawing for one page of type, rules and boxes."""

    def __init__(self) -> None:
        self.ops: list = []

    @staticmethod
    def _n(*nums) -> bytes:
        return " ".join(f"{n:.2f}".rstrip("0").rstrip(".") for n in nums).encode("ascii")

    def text(self, x, y, s, font="R", size=11.0, color=BLACK) -> None:
        esc = _enc(s).replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
        self.ops.append(b"BT /" + font.encode() + b" " + self._n(size) + b" Tf " + self._n(*color) + b" rg "
                        + self._n(x, y) + b" Td (" + esc + b") Tj ET")

    def line(self, x1, y1, x2, y2, w=1.0, color=BLACK) -> None:
        self.ops.append(self._n(*color) + b" RG " + self._n(w) + b" w " + self._n(x1, y1) + b" m "
                        + self._n(x2, y2) + b" l S")

    def box(self, x, y, w, h, lw=1.0, color=BLACK) -> None:
        self.ops.append(self._n(*color) + b" RG " + self._n(lw) + b" w " + self._n(x, y, w, h) + b" re S")

    def fill(self, x, y, w, h, color=BLACK) -> None:
        self.ops.append(self._n(*color) + b" rg " + self._n(x, y, w, h) + b" re f")

    def nope(self, cx, cy, r, lw, color=RED) -> None:
        """The 'not allowed' sign: a ring with a bar across it."""
        k = 0.5523 * r
        pts = [(cx + r, cy), (cx + r, cy + k, cx + k, cy + r, cx, cy + r), (cx - k, cy + r, cx - r, cy + k, cx - r, cy),
               (cx - r, cy - k, cx - k, cy - r, cx, cy - r), (cx + k, cy - r, cx + r, cy - k, cx + r, cy)]
        path = self._n(*pts[0]) + b" m " + b" ".join(self._n(*p) + b" c" for p in pts[1:])
        d = r * 0.7071
        self.ops.append(self._n(*color) + b" RG " + self._n(lw) + b" w " + path + b" S "
                        + self._n(cx - d, cy + d) + b" m " + self._n(cx + d, cy - d) + b" l S")

    def pdf(self, size, title: str) -> bytes:
        stream = zlib.compress(b"\n".join(self.ops), 9)
        info_title = title.encode("latin-1", "replace").replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
        objects = [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 " + self._n(*size) + b"] "
            b"/Resources << /Font << /R 5 0 R /B 6 0 R >> >> /Contents 4 0 R >>",
            b"<< /Length " + str(len(stream)).encode() + b" /Filter /FlateDecode >>\nstream\n" + stream + b"\nendstream",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
            b"<< /Title (" + info_title + b") /Producer (sus) >>",
        ]
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for i, body in enumerate(objects, 1):
            offsets.append(len(out))
            out += str(i).encode() + b" 0 obj\n" + body + b"\nendobj\n"
        xref = len(out)
        out += b"xref\n0 " + str(len(objects) + 1).encode() + b"\n0000000000 65535 f \n"
        for off in offsets:
            out += f"{off:010d} 00000 n \n".encode()
        out += (b"trailer\n<< /Size " + str(len(objects) + 1).encode() + b" /Root 1 0 R /Info 7 0 R >>\nstartxref\n"
                + str(xref).encode() + b"\n%%EOF\n")
        return bytes(out)


# Where extra white space goes when the page has room to spare, as shares of one unit.
_GAPS = {"after_rule": 0.6, "after_title": 0.5, "after_stop": 1.0, "after_nevers": 1.0, "in_columns": 1.0}
MARGIN, FOOT = 42.0, 36.0


def _compose(k: float, gap: float, size, st: dict, steps: list, note: str, name, contacts, bank, left: float = 0.5):
    """Lay the page out at scale k, the left column taking `left` of the width.
    Returns (canvas, y of the lowest thing drawn)."""
    page_w, page_h = size
    c = Canvas()
    x0, w = MARGIN, page_w - 2 * MARGIN
    y = page_h - 40.0

    def para(x, y, width, text, font, fs, lead, color=BLACK):
        for ln in wrap(text, font, fs, width):
            c.text(x, y - fs * 0.76, ln, font, fs, color)
            y -= lead
        return y

    # running line
    fs = 10.5 * k
    c.text(x0, y - fs * 0.76, st["kicker"], "R", fs, GREY)
    if name:
        label = f'{st["for"]} {name}'
        c.text(x0 + w - text_width(label, "B", fs), y - fs * 0.76, label, "B", fs)
    y -= fs + 7 * k
    c.fill(x0, y - 3.2 * k, w, 3.2 * k)
    y -= 3.2 * k + 15 * k + gap * _GAPS["after_rule"]

    # the question
    y = para(x0, y, w, st["title"], "B", 38 * k, 40.5 * k)
    y -= 5 * k + gap * _GAPS["after_title"]

    # the answer
    pad, bar, fs, lead = 13 * k, 7 * k, 17 * k, 21.5 * k
    lines = wrap(st["stop"], "B", fs, w - bar - 2 * pad)
    h = 2 * pad + len(lines) * lead - (lead - fs) * 0.6
    c.fill(x0, y - h, bar, h, RED)
    c.box(x0, y - h, w, h, 1.6 * k)
    ty = y - pad
    for ln in lines:
        c.text(x0 + bar + pad, ty - fs * 0.76, ln, "B", fs)
        ty -= lead
    y -= h + 21 * k + gap * _GAPS["after_stop"]

    # the five nevers
    fs = 15 * k
    c.text(x0, y - fs * 0.76, st["nevers_title"], "B", fs)
    y -= fs + 10 * k
    fs, lead, indent = 13.5 * k, 17.5 * k, 27 * k
    for item in st["nevers"]:
        c.nope(x0 + 8 * k, y - fs * 0.40, 6.3 * k, 1.7 * k)
        y = para(x0 + indent, y, w - indent, item, "R", fs, lead)
        y -= 6.5 * k
    y -= 13 * k + gap * _GAPS["after_nevers"]

    # two columns
    col_gap = 22 * k
    col_w = (w - col_gap) * left
    right_w = (w - col_gap) - col_w
    top = y
    head, body, lead_b, small = 13.5 * k, 11.5 * k, 15.2 * k, 9.5 * k
    part = 15 * k + gap * _GAPS["in_columns"] / 2

    def heading(x, y, width, text):
        return para(x, y, width, text, "B", head, head * 1.22) - 3.5 * k

    yl = heading(x0, top, col_w, st["word_title"])
    yl = para(x0, yl, col_w, st["word_body"], "R", body, lead_b) - part
    yl = heading(x0, yl, col_w, st["call_title"])
    if contacts:
        for person in contacts[:3]:
            yl = para(x0, yl, col_w, person, "B", 13 * k, 16.5 * k) - 3 * k
    else:
        yl = para(x0, yl, col_w, st["call_empty"], "R", small, small * 1.3, GREY)
        for _ in range(2):
            yl -= 23 * k
            c.line(x0, yl, x0 + col_w, yl, 0.8 * k, GREY)
    yl -= part
    yl = heading(x0, yl, col_w, st["bank_title"])
    if bank:
        yl = para(x0, yl, col_w, bank, "B", 13 * k, 16.5 * k)
    else:
        yl = para(x0, yl, col_w, st["bank_empty"], "R", small, small * 1.3, GREY)
        yl -= 23 * k
        c.line(x0, yl, x0 + col_w, yl, 0.8 * k, GREY)

    xr, pad = x0 + col_w + col_gap, 13 * k
    inner = right_w - 2 * pad
    yr = heading(xr + pad, top - pad, inner, st["gone_title"])
    if note:
        yr = para(xr + pad, yr, inner, note, "R", small, small * 1.3, GREY) - 4 * k
    num_w = 17 * k
    for i, step in enumerate(steps, 1):
        c.text(xr + pad, yr - body * 0.76, f"{i}.", "B", body)
        if isinstance(step, (tuple, list)):
            yr = para(xr + pad + num_w, yr, inner - num_w, step[0], "B", body, lead_b)
            yr = para(xr + pad + num_w, yr, inner - num_w, step[1], "R", body, lead_b)
        else:
            yr = para(xr + pad + num_w, yr, inner - num_w, step, "R", body, lead_b)
        yr -= 6 * k
    box_h = top - yr + pad - 6 * k
    c.box(xr, top - box_h, right_w, box_h, 1.6 * k)
    return c, min(yl, top - box_h)


def build_pdf(st: dict, steps: list, note: str, name, contacts, bank, paper: str, footer_right: str) -> bytes:
    size = PAPER[paper]
    floor = FOOT + 24.0
    scales = [1.18, 1.14, 1.10, 1.06, 1.03, 1.0, 0.97, 0.94, 0.91, 0.88, 0.85, 0.82, 0.79, 0.76, 0.73, 0.70, 0.66, 0.62]
    # The biggest type that fits wins. A long list of numbers gets a wider right-hand column.
    k, left = scales[-1], 0.38
    for trial in scales:
        fits = [split for split in (0.5, 0.44, 0.38)
                if _compose(trial, 0.0, size, st, steps, note, name, contacts, bank, split)[1] >= floor]
        if fits:
            k, left = trial, fits[0]
            break
    canvas, low = _compose(k, 0.0, size, st, steps, note, name, contacts, bank, left)
    spare = low - floor
    if spare > 1:
        gap = min(spare / sum(_GAPS.values()), 30.0)
        canvas, low = _compose(k, gap, size, st, steps, note, name, contacts, bank, left)
    x0, w = MARGIN, size[0] - 2 * MARGIN
    canvas.line(x0, FOOT + 13, x0 + w, FOOT + 13, 0.6, GREY)
    canvas.text(x0, FOOT, st["footer"], "R", 8.5, GREY)
    if footer_right:
        canvas.text(x0 + w - text_width(footer_right, "R", 8.5), FOOT, footer_right, "R", 8.5, GREY)
    return canvas.pdf(size, st["title"])


def build_html(st: dict, steps: list, note: str, name, contacts, bank, paper: str, footer_right: str,
               template: Path) -> bytes:
    pw, ph = PAPER_MM[paper]

    def esc(text):
        # Numbers stay left-to-right and in one piece, even inside right-to-left text.
        safe = html.escape(keep_numbers_whole(str(text)))
        return re.sub(r"\+?\d[\d\u00a0-]{2,}\d", lambda m: f'<bdi dir="ltr">{m.group(0)}</bdi>', safe)

    def li(step):
        if isinstance(step, (tuple, list)):
            return f"<li><strong>{esc(step[0])}</strong><br>{esc(step[1])}</li>"
        return f"<li>{esc(step)}</li>"

    if contacts:
        people = "".join(f'<p class="filled">{esc(p)}</p>' for p in contacts[:3])
    else:
        people = f'<p class="hint">{esc(st["call_empty"])}</p><div class="write"></div><div class="write"></div>'
    if bank:
        bank_html = f'<p class="filled">{esc(bank)}</p>'
    else:
        bank_html = f'<p class="hint">{esc(st["bank_empty"])}</p><div class="write"></div>'
    fills = {
        "LANG": esc(st["lang"]), "DIR": esc(st["dir"]), "PAPER": paper,
        "PAGE_W": f"{pw - 24:.1f}mm", "PAGE_H": f"{ph - 24:.1f}mm",
        "KICKER": esc(st["kicker"]),
        "FOR": f'{esc(st["for"])} {esc(name)}' if name else "",
        "TITLE": esc(st["title"]), "STOP": esc(st["stop"]),
        "NEVERS_TITLE": esc(st["nevers_title"]),
        "NEVERS": "".join(f"<li>{esc(n)}</li>" for n in st["nevers"]),
        "WORD_TITLE": esc(st["word_title"]), "WORD_BODY": esc(st["word_body"]),
        "CALL_TITLE": esc(st["call_title"]), "PEOPLE": people,
        "BANK_TITLE": esc(st["bank_title"]), "BANK": bank_html,
        "GONE_TITLE": esc(st["gone_title"]),
        "NOTE": f'<p class="hint">{esc(note)}</p>' if note else "",
        "STEPS": "".join(li(s) for s in steps),
        "FOOTER": esc(st["footer"]), "FOOTER_RIGHT": esc(footer_right),
    }
    page = template.read_text(encoding="utf-8")
    for key, value in fills.items():
        page = page.replace("{{" + key + "}}", value)
    return page.encode("utf-8")


def build(fmt: str, strings: dict, country, verified: str, name=None, contacts=None, bank=None,
          paper: str = "a4", max_channels: int = 4, template: Path | None = None) -> bytes:
    """Make the sheet. `country` is one entry of report.json, or None for the general steps."""
    st = dict(STRINGS)
    st.update(strings or {})
    contacts = [c for c in (contacts or []) if c and c.strip()]
    note = footer_right = ""
    if country:
        try:
            note = st["numbers_for"].format(country=country["name"], date=friendly_date(verified, st.get("lang", "en")))
        except (KeyError, IndexError, ValueError):      # a translation that lost or mangled a placeholder
            note = st["numbers_for"]
    if st.get("gone_steps"):                      # a translated list replaces the English directory
        steps = list(st["gone_steps"])
    elif country:
        steps = [country["first"]] + [(ch["what"], ch["how"]) for ch in country["channels"][:max_channels]]
    else:
        steps = list(st["gone_generic"])
    steps.append(st["gone_last"])
    if fmt == "html":
        if template is None:
            template = Path(__file__).resolve().parent.parent / "assets" / "sheet.html"
        return build_html(st, steps, note, name, contacts, bank, paper, footer_right, template)
    return build_pdf(st, steps, note, name, contacts, bank, paper, footer_right)
