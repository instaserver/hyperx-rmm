#!/usr/bin/env python3
"""A small PDF writer for HyperX RMM reports: headings, paragraphs, figure tiles and tables, standard library only.

The pages are A4 landscape and use the two built-in PDF fonts Helvetica and Helvetica-Bold (WinAnsi encoding), so no
font file is embedded and every PDF reader shows them. Text that does not fit a table cell is cut with an ellipsis;
long tables continue on the next page with their header row repeated. Characters outside Windows-1252 print as "?".

    doc = hxpdf.Document('Patch compliance', subtitle='Week to 14 Dec 2026')
    doc.heading('Summary')
    doc.tiles([('Devices', '42'), ('Compliant', '95%')])
    doc.paragraph('Every device that reported a patch scan.')
    doc.table(['Device', 'Status'], [['FS01', 'Up to date']], widths=[2, 3])
    data = doc.render()          # bytes of the PDF file

Branded reports (HX CLIENT REPORTS 1.0) pass brand (an accent colour) and logo (a baseline JPEG, see jpeg_info) and
start with doc.cover(...), a title page with the logo, the company name, who the report is for and the period.
"""
import time, zlib

PAGE_W, PAGE_H = 842.0, 595.0          # A4 landscape, in points
MARGIN = 40.0
TOP = PAGE_H - MARGIN
BOTTOM = MARGIN + 18                    # room for the footer
WIDTH = PAGE_W - 2 * MARGIN

# Glyph widths (1/1000 em) of the standard Helvetica fonts for characters 32-126; anything else uses 556.
_HELV = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278] + [556] * 10 + [
    278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667,
    778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556,
    556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584]
_BOLD = [278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278] + [556] * 10 + [
    333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667,
    778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611,
    611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584]

# Colours (RGB 0-1)
INK = (0.09, 0.13, 0.18)
MUTED = (0.38, 0.44, 0.50)
RULE = (0.82, 0.86, 0.89)
BAND = (0.95, 0.96, 0.97)
BRAND = (0.03, 0.32, 0.45)
LEVEL = {'critical': (0.80, 0.13, 0.22), 'high': (0.85, 0.35, 0.10), 'warning': (0.76, 0.52, 0.02),
         'medium': (0.76, 0.52, 0.02), 'healthy': (0.09, 0.55, 0.29), 'low': (0.30, 0.45, 0.60)}


def _clean(text):
    s = '' if text is None else str(text)
    s = s.replace('→', '->').replace('›', '>').replace('…', '...')
    s = ''.join(c if c >= ' ' else ' ' for c in s)
    return s.encode('cp1252', 'replace').decode('cp1252')


def width(text, size, bold=False):
    table = _BOLD if bold else _HELV
    return sum(table[ord(c) - 32] if 32 <= ord(c) <= 126 else 556 for c in _clean(text)) * size / 1000.0


def fit(text, size, room, bold=False):
    """The text, cut with "..." so that it is at most room points wide."""
    text = _clean(text)
    if width(text, size, bold) <= room:
        return text
    while text and width(text + '...', size, bold) > room:
        text = text[:-1]
    return text.rstrip() + '...' if text else ''


def wrap(text, size, room, bold=False):
    lines = []
    for para in _clean(text).split('\n'):
        line = ''
        for word in para.split(' '):
            trial = (line + ' ' + word) if line else word
            if width(trial, size, bold) <= room or not line:
                line = trial
            else:
                lines.append(line); line = word
            while width(line, size, bold) > room and len(line) > 1:   # one very long word
                cut = len(line)
                while cut > 1 and width(line[:cut], size, bold) > room: cut -= 1
                lines.append(line[:cut]); line = line[cut:]
        lines.append(line)
    return lines


def jpeg_info(data):
    """(width, height, components) of a baseline or progressive JPEG, or None when data is not one we can embed
    (greyscale or RGB only)."""
    if not isinstance(data, (bytes, bytearray)) or data[:2] != b'\xff\xd8':
        return None
    i, n = 2, len(data)
    while i + 4 <= n:
        if data[i] != 0xFF:
            return None
        marker = data[i + 1]
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            i += 2; continue
        size = int.from_bytes(data[i + 2:i + 4], 'big')
        if size < 2:
            return None
        if marker in (0xC0, 0xC1, 0xC2) and i + 10 <= n:
            h = int.from_bytes(data[i + 5:i + 7], 'big'); w = int.from_bytes(data[i + 7:i + 9], 'big'); comp = data[i + 9]
            return (w, h, comp) if w and h and comp in (1, 3) else None
        if marker == 0xDA:
            return None
        i += 2 + size
    return None


def hex_color(value, default=BRAND):
    """'#RRGGBB' as an RGB tuple (0-1), or default."""
    if isinstance(value, str) and len(value) == 7 and value[0] == '#':
        try:
            return tuple(int(value[k:k + 2], 16) / 255.0 for k in (1, 3, 5))
        except ValueError:
            pass
    return default


def _esc(s):
    return s.encode('cp1252', 'replace').replace(b'\\', b'\\\\').replace(b'(', b'\\(').replace(b')', b'\\)')


class Document:
    def __init__(self, title, subtitle='', author='HyperX RMM', brand=None, logo=None, cover=False, footer=''):
        """brand: accent colour (RGB 0-1) for bars, tiles and table headers. logo: JPEG bytes (see jpeg_info).
        cover: leave the first page empty for cover()."""
        self.title, self.subtitle, self.author = _clean(title), _clean(subtitle), _clean(author)
        self.brand = brand or BRAND
        self.footer = _clean(footer)
        self.logo = (logo, jpeg_info(logo)) if logo and jpeg_info(logo) else None
        self.pages = []
        if cover:
            self.ops = []; self.pages.append(self.ops); self.y = TOP
        else:
            self._new_page(first=True)

    # ------------------------------------------------------------------ drawing primitives
    def _new_page(self, first=False):
        self.ops = []; self.pages.append(self.ops); self.y = TOP
        if first:
            self.rect(MARGIN, TOP - 4, WIDTH, 4, self.brand)
            self.y = TOP - 30
            self.text(MARGIN, self.y, self.title, 20, bold=True)
            self.y -= 18
            if self.subtitle:
                self.text(MARGIN, self.y, self.subtitle, 10.5, color=MUTED); self.y -= 14
            self.y -= 10
        else:
            self.text(MARGIN, TOP - 8, self.title, 8.5, bold=True, color=MUTED)
            self.y = TOP - 24

    def rect(self, x, y, w, h, color):
        self.ops.append(b'%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f' % (color + (x, y, w, h)))

    def line(self, x1, y1, x2, y2, color=RULE, w=0.6):
        self.ops.append(b'%.3f %.3f %.3f RG %.2f w %.2f %.2f m %.2f %.2f l S' % (color + (w, x1, y1, x2, y2)))

    def text(self, x, y, s, size, bold=False, color=INK):
        self.ops.append(b'BT /%s %.2f Tf %.3f %.3f %.3f rg %.2f %.2f Td (%s) Tj ET' % (
            b'F2' if bold else b'F1', size, color[0], color[1], color[2], x, y, _esc(_clean(s))))

    def need(self, h):
        """Start a new page unless h points still fit."""
        if self.y - h < BOTTOM:
            self._new_page()

    # ------------------------------------------------------------------ content
    def heading(self, s, size=14):
        self.need(size + 40)
        self.y -= 8
        self.text(MARGIN, self.y - size, s, size, bold=True)
        self.y -= size + 6
        self.line(MARGIN, self.y, MARGIN + WIDTH, self.y)
        self.y -= 10

    def paragraph(self, s, size=9.5, color=MUTED, bold=False):
        for ln in wrap(s, size, WIDTH, bold):
            self.need(size + 4)
            self.text(MARGIN, self.y - size, ln, size, bold=bold, color=color)
            self.y -= size + 3.5
        self.y -= 5

    def tiles(self, items, per_row=6):
        """Figure tiles: [(label, value)] or [(label, value, level)]."""
        items = list(items)
        gap = 8.0; w = (WIDTH - gap * (per_row - 1)) / per_row; h = 46.0
        for i in range(0, len(items), per_row):
            self.need(h + 8)
            for j, it in enumerate(items[i:i + per_row]):
                label, value = it[0], it[1]; lvl = it[2] if len(it) > 2 else None
                x = MARGIN + j * (w + gap); y = self.y - h
                self.rect(x, y, w, h, BAND)
                self.rect(x, y, 3, h, LEVEL.get(lvl, self.brand))
                self.text(x + 10, y + h - 22, fit(value, 17, w - 16, True), 17, bold=True, color=LEVEL.get(lvl, INK))
                self.text(x + 10, y + 9, fit(label, 8, w - 16), 8, color=MUTED)
            self.y -= h + gap
        self.y -= 4

    def table(self, header, rows, widths=None, size=8, levels=None, empty='Nothing to report.'):
        """A table that spans the page width. widths: relative column widths. levels: an optional column index whose
        value (critical, high, warning, ...) colours that cell."""
        n = len(header); widths = widths or [1] * n
        total = float(sum(widths)); cols = [WIDTH * w / total for w in widths]
        row_h = size + 7.0
        if not rows:
            self.paragraph(empty); return

        def head():
            self.need(row_h * 2)
            self.rect(MARGIN, self.y - row_h, WIDTH, row_h, self.brand)
            x = MARGIN
            for c, w in zip(header, cols):
                self.text(x + 4, self.y - row_h + 4.5, fit(c, size, w - 8, True), size, bold=True, color=(1, 1, 1))
                x += w
            self.y -= row_h
        head()
        for i, r in enumerate(rows):
            if self.y - row_h < BOTTOM:
                self._new_page(); head()
            if i % 2:
                self.rect(MARGIN, self.y - row_h, WIDTH, row_h, BAND)
            x = MARGIN
            for k, (c, w) in enumerate(zip(r, cols)):
                color = LEVEL.get(str(c).lower(), INK) if levels is not None and k == levels else INK
                self.text(x + 4, self.y - row_h + 4.5, fit('' if c is None else c, size, w - 8), size,
                          bold=color is not INK, color=color)
                x += w
            self.y -= row_h
        self.line(MARGIN, self.y, MARGIN + WIDTH, self.y)
        self.y -= 12

    def space(self, h=8):
        self.y -= h

    def image(self, x, y, w, h):
        """Draw the logo in the box (x, y, w, h), keeping its proportions, centred vertically and left-aligned."""
        if not self.logo:
            return 0
        iw, ih, _ = self.logo[1]
        k = min(w / iw, h / ih)
        dw, dh = iw * k, ih * k
        self.ops.append(b'q %.2f 0 0 %.2f %.2f %.2f cm /Im1 Do Q' % (dw, dh, x, y + (h - dh) / 2))
        return dw

    def cover(self, kicker, title, lines=(), prepared_for='', figures=(), note=''):
        """The title page: logo and company at the top, the report title, who it is for, the period lines, headline
        figures and a closing note. Then a new page starts for the content."""
        self.ops = self.pages[0]
        self.rect(0, PAGE_H - 10, PAGE_W, 10, self.brand)
        top = PAGE_H - 46
        drawn = self.image(MARGIN, top - 58, 220, 58)
        if self.author:
            x = MARGIN + (drawn + 18 if drawn else 0)
            self.text(x, top - 36, fit(self.author, 18, WIDTH - x + MARGIN, True), 18, bold=True)
        y = top - 150
        self.text(MARGIN, y, fit(kicker.upper(), 10.5, WIDTH, True), 10.5, bold=True, color=self.brand)
        y -= 34
        for ln in wrap(title, 30, WIDTH, True)[:2]:
            self.text(MARGIN, y, ln, 30, bold=True); y -= 36
        if prepared_for:
            y -= 4
            self.text(MARGIN, y, fit('Prepared for ' + prepared_for, 15, WIDTH), 15); y -= 24
        for ln in lines:
            self.text(MARGIN, y, fit(ln, 11, WIDTH), 11, color=MUTED); y -= 16
        self.y = y - 18
        if figures:
            self.tiles(figures)
        self.rect(MARGIN, BOTTOM + 30, 60, 3, self.brand)
        for i, ln in enumerate(wrap(note, 9, WIDTH)[:3]):
            self.text(MARGIN, BOTTOM + 16 - i * 12, ln, 9, color=MUTED)
        self._new_page(first=False)

    # ------------------------------------------------------------------ output
    def render(self, now=None):
        now = time.time() if now is None else now
        stamp = time.strftime('%Y-%m-%d %H:%M', time.localtime(now))
        total = len(self.pages)
        objs = []                                   # object bodies, numbered from 1

        def add(body):
            objs.append(body); return len(objs)
        catalog = add(b''); pages_id = add(b'')
        f1 = add(b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>')
        f2 = add(b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>')
        xobj = b''
        if self.logo:
            data, (iw, ih, comp) = self.logo
            img = add(b'<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /%s /BitsPerComponent 8 /Filter /DCTDecode /Length %d >>\nstream\n'
                      % (iw, ih, b'DeviceRGB' if comp == 3 else b'DeviceGray', len(data)) + bytes(data) + b'\nendstream')
            xobj = b' /XObject << /Im1 %d 0 R >>' % img
        kids = []
        for i, ops in enumerate(self.pages):
            foot = []
            self.ops = foot
            self.line(MARGIN, MARGIN + 8, MARGIN + WIDTH, MARGIN + 8)
            label = f'Page {i + 1} of {total}'
            left = self.footer or (self.title if self.title.startswith(self.author) else f'{self.author} · {self.title}') + f' · generated {stamp}'
            self.text(MARGIN, MARGIN - 4, fit(left, 7.5, WIDTH - width(label, 7.5) - 20), 7.5, color=MUTED)
            self.text(MARGIN + WIDTH - width(label, 7.5), MARGIN - 4, label, 7.5, color=MUTED)
            content = zlib.compress(b'\n'.join(ops + foot))
            stream = add(b'<< /Length %d /Filter /FlateDecode >>\nstream\n' % len(content) + content + b'\nendstream')
            kids.append(add(b'<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %d %d] /Resources << /Font << /F1 %d 0 R /F2 %d 0 R >>%s >> /Contents %d 0 R >>'
                            % (pages_id, PAGE_W, PAGE_H, f1, f2, xobj, stream)))
        objs[catalog - 1] = b'<< /Type /Catalog /Pages %d 0 R >>' % pages_id
        objs[pages_id - 1] = b'<< /Type /Pages /Kids [%s] /Count %d >>' % (b' '.join(b'%d 0 R' % k for k in kids), len(kids))
        info = add(b'<< /Title (%s) /Producer (HyperX RMM) /CreationDate (D:%s) >>' % (
            _esc(self.title), time.strftime('%Y%m%d%H%M%S', time.gmtime(now)).encode() + b'Z'))
        out = bytearray(b'%PDF-1.4\n%\xe2\xe3\xcf\xd3\n'); offsets = []
        for n, body in enumerate(objs, 1):
            offsets.append(len(out)); out += b'%d 0 obj\n' % n + body + b'\nendobj\n'
        xref = len(out)
        out += b'xref\n0 %d\n0000000000 65535 f \n' % (len(objs) + 1)
        out += b''.join(b'%010d 00000 n \n' % o for o in offsets)
        out += b'trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n' % (len(objs) + 1, catalog, info, xref)
        return bytes(out)
