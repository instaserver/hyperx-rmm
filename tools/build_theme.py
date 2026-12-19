#!/usr/bin/env python3
"""Build the light theme of the HyperX RMM console from its dark stylesheets.

Python standard library only. The console was designed dark, and its stylesheets name their colors directly. For
every console page this tool reads the stylesheets the page links, in order, and writes one generated stylesheet that
repeats every rule touching a color, under :root[data-theme=light], with each color moved to the light palette:

    python3 tools/build_theme.py           # rewrite src/identity/theme/*.css and the link to them in each page
    python3 tools/build_theme.py --check   # exit 1 when anything is missing or out of date (the tests run this)

Run it after changing any console stylesheet or the stylesheets a page links. The generated files are never edited
by hand: a light-theme fix that the mapping cannot make goes in src/ops/web/theme.css (or in the page's own
stylesheet), as a rule under :root[data-theme=light], which the tool leaves as it is.

Identity serves the files as /auth/theme/<page>.css; each page links its own as its last stylesheet, with a version
taken from the content. /auth/theme.js sets <html data-theme> from the choice kept in the browser.

How a color moves (OKLab, so lightness is perceived lightness):
  * lightness is mirrored on a curve: near-black backgrounds become near-white, light text becomes dark text, and
    accents and status colors become their darker shade, readable on white;
  * light backgrounds and borders keep only a little of their tint;
  * shadows stay dark, only softer;
  * everything stays inside sRGB.
Every declaration of a color property is repeated, also one without a literal color (background:var(--panel),
border:0), so the light rules cascade among themselves exactly as the dark ones do.
"""
import math, pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCOPE = ':root[data-theme=light]'

# Every console page. Not the client portal or the setup page: they follow the system theme on their own.
PAGES = sorted([ROOT / 'src/ops/web/index.html', ROOT / 'src/ops/web/mobile.html']
               + [p for d in ('src/command', 'src/update-center', 'src/identity', 'src/remote') for p in (ROOT / d).glob('*.html')])
OUT = ROOT / 'src/identity/theme'  # served as /auth/theme/<page>.css

COLOR_PROPS = re.compile(r'^(--[\w-]+|color|background(-color|-image)?|border(-(top|right|bottom|left|block|inline)'
                         r'(-start|-end)?)?(-color)?|outline(-color)?|box-shadow|text-shadow|fill|stroke|caret-color|'
                         r'accent-color|text-decoration(-color)?|column-rule(-color)?|scrollbar-color|stop-color|'
                         r'-webkit-text-fill-color)$')
NAMED = {'white': (255, 255, 255, 1.0), 'black': (0, 0, 0, 1.0)}
COLOR = re.compile(r'#[0-9a-fA-F]{8}\b|#[0-9a-fA-F]{6}\b|#[0-9a-fA-F]{3,4}\b|rgba?\([^()]*\)|\b(?:white|black)\b')


# ---------------------------------------------------------------- color math
def _lin(c):
    c /= 255
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def _gam(c):
    c = 12.92 * c if c <= 0.0031308 else 1.055 * c ** (1 / 2.4) - 0.055
    return c * 255


def to_oklab(r, g, b):
    r, g, b = _lin(r), _lin(g), _lin(b)
    l = (0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b) ** (1 / 3)
    m = (0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b) ** (1 / 3)
    s = (0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b) ** (1 / 3)
    return (0.2104542553 * l + 0.7936177850 * m - 0.0040720468 * s,
            1.9779984951 * l - 2.4285922050 * m + 0.4505937099 * s,
            0.0259040371 * l + 0.7827717662 * m - 0.8086757660 * s)


def from_oklab(L, a, b):
    l = (L + 0.3963377774 * a + 0.2158037573 * b) ** 3
    m = (L - 0.1055613458 * a - 0.0638541728 * b) ** 3
    s = (L - 0.0894841775 * a - 1.2914855480 * b) ** 3
    return (_gam(4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s),
            _gam(-1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s),
            _gam(-0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s))


# Dark-theme lightness -> light-theme lightness. Backgrounds (0.1-0.35) land on 0.995-0.9, borders (0.35-0.5) on
# 0.87-0.77, muted text and status colors (0.7-0.86) on 0.5-0.55, readable on white, and body text (~0.94) near 0.3.
CURVE = [(0.0, 1.0), (0.2, 0.99), (0.28, 0.968), (0.34, 0.935), (0.42, 0.87), (0.5, 0.77), (0.6, 0.63),
         (0.7, 0.55), (0.8, 0.52), (0.86, 0.5), (0.9, 0.39), (0.93, 0.31), (0.96, 0.27), (1.0, 0.22)]


def curve(L):
    for (x0, y0), (x1, y1) in zip(CURVE, CURVE[1:]):
        if L <= x1:
            return y0 + (y1 - y0) * (L - x0) / (x1 - x0)
    return CURVE[-1][1]


def in_gamut(L, a, b):
    return all(-0.5 <= c <= 255.5 for c in from_oklab(L, a, b))


def light(rgb, shadow=False):
    r, g, b, alpha = rgb
    L, A, B = to_oklab(r, g, b)
    C, h = math.hypot(A, B), math.atan2(B, A)
    if shadow and L < 0.4:
        # A shadow stays a shadow: a dark slate, at a bit under half its strength.
        return (30, 41, 59, round(alpha * 0.45, 3))
    L2 = curve(L)
    if L2 > 0.75:
        C *= 1 - 0.5 * min(1, (L2 - 0.75) / 0.15)  # light backgrounds and borders keep only a hint of their tint
    while C > 0.001 and not in_gamut(L2, C * math.cos(h), C * math.sin(h)):
        C *= 0.95
    r2, g2, b2 = (min(255, max(0, round(c))) for c in from_oklab(L2, C * math.cos(h), C * math.sin(h)))
    return (r2, g2, b2, alpha)


def parse(tok):
    t = tok.lower()
    if t in NAMED:
        return NAMED[t]
    if t.startswith('#'):
        h = t[1:]
        if len(h) in (3, 4):
            h = ''.join(c * 2 for c in h)
        a = int(h[6:8], 16) / 255 if len(h) == 8 else 1.0
        return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), a)
    parts = [p.strip() for p in re.split(r'[,/\s]+', t[t.index('(') + 1:-1]) if p.strip()]
    if len(parts) not in (3, 4) or any('var' in p or 'calc' in p for p in parts):
        return None
    def chan(p):
        return float(p[:-1]) * 2.55 if p.endswith('%') else float(p)
    a = parts[3] if len(parts) == 4 else '1'
    return (chan(parts[0]), chan(parts[1]), chan(parts[2]), float(a[:-1]) / 100 if a.endswith('%') else float(a))


def fmt(c):
    r, g, b, a = c
    if a >= 0.999:
        return '#%02x%02x%02x' % (r, g, b)
    return '#%02x%02x%02x%02x' % (r, g, b, max(0, min(255, round(a * 255))))


def convert(value, prop):
    shadow = prop in ('box-shadow', 'text-shadow')
    def sub(m):
        c = parse(m.group(0))
        return m.group(0) if c is None else fmt(light(c, shadow))
    # url(...) keeps its text: an image path may contain anything.
    out, pos = [], 0
    for u in re.finditer(r'url\([^)]*\)', value):
        out.append(COLOR.sub(sub, value[pos:u.start()])); out.append(u.group(0)); pos = u.end()
    out.append(COLOR.sub(sub, value[pos:]))
    return ''.join(out)


# ---------------------------------------------------------------- CSS
def strip_comments(css):
    out, i, n = [], 0, len(css)
    while i < n:
        if css.startswith('/*', i):
            j = css.find('*/', i + 2); i = n if j < 0 else j + 2; continue
        if css[i] in '"\'':
            q, j = css[i], i + 1
            while j < n and css[j] != q:
                j += 2 if css[j] == '\\' else 1
            out.append(css[i:j + 1]); i = j + 1; continue
        out.append(css[i]); i += 1
    return ''.join(out)


def blocks(css):
    """Yield (prelude, body, is_leaf) for the top level of css; body of an at-rule is raw text."""
    i, n = 0, len(css)
    while i < n:
        j = i
        while j < n and css[j] not in '{;':
            if css[j] in '"\'':
                q = css[j]; j += 1
                while j < n and css[j] != q:
                    j += 2 if css[j] == '\\' else 1
            j += 1
        if j >= n:
            return
        if css[j] == ';':  # @import / @charset
            i = j + 1; continue
        prelude, depth, k = css[i:j].strip(), 1, j + 1
        while k < n and depth:
            if css[k] in '"\'':
                q = css[k]; k += 1
                while k < n and css[k] != q:
                    k += 2 if css[k] == '\\' else 1
            elif css[k] == '{':
                depth += 1
            elif css[k] == '}':
                depth -= 1
            k += 1
        yield prelude, css[j + 1:k - 1]
        i = k


def declarations(body):
    out, cur, depth, q = [], [], 0, None
    for ch in body:
        if q:
            cur.append(ch); q = None if ch == q else q; continue
        if ch in '"\'':
            q = ch
        elif ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
        elif ch == ';' and depth == 0:
            out.append(''.join(cur)); cur = []; continue
        cur.append(ch)
    out.append(''.join(cur))
    return [d.strip() for d in out if ':' in d and d.strip()]


def scope(selector):
    sel = selector.strip()
    m = re.match(r'^(:root|html)(?![\w-])', sel)
    if m:
        return SCOPE + sel[m.end():]
    return SCOPE + ' ' + sel


def split_selectors(prelude):
    parts, cur, depth = [], [], 0
    for ch in prelude:
        if ch in '([':
            depth += 1
        elif ch in ')]':
            depth -= 1
        if ch == ',' and depth == 0:
            parts.append(''.join(cur)); cur = []; continue
        cur.append(ch)
    parts.append(''.join(cur))
    return [p.strip() for p in parts if p.strip()]


def rules(css, kept=None):
    """The light copies of the rules in css. Rules already written for the light theme go to kept (when given), in
    order, so the caller can put them after every generated rule: a hand-made exception wins over the generated one."""
    out = []
    for prelude, body in blocks(css):
        if prelude.startswith('@'):
            name = prelude.split()[0].lower()
            if name in ('@media', '@supports', '@container', '@layer'):
                k = []
                inner = rules(body, k)
                if inner:
                    out.append(prelude + '{' + ''.join(inner) + '}')
                if k and kept is not None:
                    kept.append(prelude + '{' + ''.join(k) + '}')
            continue  # @keyframes, @font-face, @page: not themed
        if SCOPE in prelude:
            if kept is not None:
                kept.append(prelude + '{' + body.strip() + '}')
            continue
        decls = []
        for d in declarations(body):
            prop, value = d.split(':', 1)
            prop = prop.strip().lower() if not prop.strip().startswith('--') else prop.strip()
            if not COLOR_PROPS.match(prop):
                continue
            if prop.startswith('--') and not COLOR.search(value):
                continue  # a custom property without a color (a size, a font) does not change
            decls.append(prop + ':' + convert(value.strip(), prop))
        if decls:
            out.append(','.join(scope(s) for s in split_selectors(prelude)) + '{' + ';'.join(decls) + '}')
    return out


def generated(css):
    return '\n'.join(rules(strip_comments(css)))


# ---------------------------------------------------------------- pages
def page_key(html_path):
    rel = html_path.relative_to(ROOT / 'src')
    parts = [x for x in rel.with_suffix('').parts if x not in ('web',)]
    return '-'.join(parts).replace('_', '-').lower()


def resolve(html_path, href):
    """The source file of a stylesheet the page links, or None (a vendor file, another origin)."""
    name = href.split('?')[0].split('#')[0].rstrip('/').rsplit('/', 1)[-1]
    if not name.endswith('.css') or '://' in href:
        return None
    for d in (html_path.parent, ROOT / 'src/ops/web', ROOT / 'src/command'):
        if (d / name).is_file():
            return d / name
    return None


LINK = re.compile(r'<link\b[^>]*\brel=["\']?stylesheet["\']?[^>]*>', re.I)
HREF = re.compile(r'\bhref=["\']([^"\']+)["\']', re.I)
OURS = re.compile(r'<link rel="stylesheet" href="/auth/theme/[\w-]+\.css\?v=\w+">')


def stylesheets(html_path, text):
    out = []
    for tag in LINK.findall(OURS.sub('', text)):
        m = HREF.search(tag)
        src = resolve(html_path, m.group(1)) if m else None
        if src and src not in out:
            out.append(src)
    return out


def light_css(sources):
    head = '/* HyperX RMM light theme, generated by tools/build_theme.py from:\n * ' + '\n * '.join(
        str(p.relative_to(ROOT)) for p in sources) + '\n * Do not edit: change the stylesheets (or src/ops/web/theme.css) and run the tool again. */\n'
    kept = []
    body = [r for p in sources for r in rules(strip_comments(p.read_text(encoding='utf-8')), kept)]
    return head + '\n'.join(body + ['/* Hand-made exceptions, copied from the stylesheets: */'] * bool(kept) + kept) + '\n'


def link_into(text, href):
    """The page with exactly one link to its light stylesheet: last of the stylesheets, before the scripts at the end of <head>."""
    text = OURS.sub('', text)
    tag = '<link rel="stylesheet" href="%s">' % href
    m = re.search(r'<script src="/auth/readonly\.js', text)
    i = m.start() if m else text.lower().index('</head>')
    return text[:i] + tag + text[i:]


def build(check=False):
    """Write (or with check, only compare) every light stylesheet and the link to it. Returns the stale paths."""
    import hashlib
    stale, keep = [], set()
    OUT.mkdir(exist_ok=True)
    for html_path in PAGES:
        text = html_path.read_text(encoding='utf-8')
        sources = stylesheets(html_path, text)
        if not sources:
            continue
        css = light_css(sources)
        key = page_key(html_path); keep.add(key + '.css')
        out = OUT / (key + '.css')
        page = link_into(text, '/auth/theme/%s.css?v=%s' % (key, hashlib.sha256(css.encode()).hexdigest()[:10]))
        for path, new in ((out, css), (html_path, page)):
            old = path.read_text(encoding='utf-8') if path.exists() else None
            if old != new:
                stale.append(path.relative_to(ROOT))
                if not check:
                    path.write_text(new, encoding='utf-8')
    for extra in OUT.glob('*.css'):
        if extra.name not in keep:
            stale.append(extra.relative_to(ROOT))
            if not check:
                extra.unlink()
    return stale


def main(argv):
    check = '--check' in argv
    stale = build(check)
    if check and stale:
        print('Light theme out of date; run python3 tools/build_theme.py:\n  ' + '\n  '.join(map(str, stale)))
        return 1
    print(('Checked ' if check else 'Built ') + '%d console pages%s' % (len(PAGES), '' if check else ', %d files changed' % len(stale)))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
