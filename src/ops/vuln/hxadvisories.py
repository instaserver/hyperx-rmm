"""Vendor advisories for Vulnerability Intelligence: Proxmox VE and Proxmox Backup Server, and Synology DSM.

Neither vendor publishes an OSV or CSAF feed, so each advisory is read from the vendor's own public page and cached:

  Proxmox   The official "Security Advisories" threads on forum.proxmox.com (one locked thread per product, one post per
            advisory, written by Proxmox staff). Each post names the packages and the fixed versions ("Fixed:
            pve-manager >= 8.3.6"), sometimes per release ("(PVE 9.x)"), and the CVEs under References. A Proxmox host
            (an enrolled agent that reports Proxmox VE or Backup Server) is affected when it has one of the packages
            installed below the fixed version. Its Debian packages are still checked with OSV.dev, as before.
  Synology  The Product Security Advisory RSS feed on synology.com lists the advisories; each advisory page has an
            "Affected Products" table (product, severity, fixed release). A NAS added under Integrations > Synology is
            affected when its DSM version is in a listed release below the fixed one, or the fix is still ongoing.

Only the public pages are downloaded, at most every 12 hours, with conditional requests and a bounded number of pages
per run. No device or NAS information is sent. Standard library only.
"""
import html.parser, json, re, time, xml.etree.ElementTree as ET

import hxversion as V

PROXMOX_THREADS = {
    'pve': ('Proxmox VE', 'https://forum.proxmox.com/threads/proxmox-virtual-environment-security-advisories.149331/'),
    'pbs': ('Proxmox Backup Server', 'https://forum.proxmox.com/threads/proxmox-backup-server-security-advisories.149332/'),
}
PROXMOX_PRODUCTS = {'Proxmox VE': 'PVE', 'Proxmox Backup Server': 'PBS', 'Proxmox Datacenter Manager': 'PDM'}
SYNOLOGY_RSS = 'https://www.synology.com/api/rssfeed/security/en-global'
SYNOLOGY_PAGE = re.compile(r'https://(?:www\.)?synology\.com/[A-Za-z-]{0,12}/?security/advisory/[A-Za-z0-9_]{4,40}')
PSA = re.compile(r'PSA-(\d{4})-(\d{5})-(\d+)')
CVE = re.compile(r'CVE-\d{4}-\d{4,7}')
PKG = r'[a-z0-9][a-z0-9+.-]{1,80}'
PRODUCT = r'(PVE|PBS|PDM|Proxmox VE|Proxmox Backup Server|Proxmox Datacenter Manager)'
FIX = re.compile(r'(' + PKG + r')\s*(?:>=|≥)\s*([0-9][A-Za-z0-9.+~:-]{0,60}?)(?=[\s,;)]|$)(?:[^\n(]{0,40}\(\s*(?:for\s+)?' + PRODUCT + r'\s*(\d+)(?:\.x)?\s*\))?', re.I)
RELEASE = re.compile(r'\s*(?:for\s+)?' + PRODUCT + r'\s*(\d+)(?:\.x)?\s*(?::|$)', re.I)


def _prod(p):
    p = (p or '').lower()
    return {'pve': 'PVE', 'proxmox ve': 'PVE', 'pbs': 'PBS', 'proxmox backup server': 'PBS', 'pdm': 'PDM', 'proxmox datacenter manager': 'PDM'}.get(p, '')
LABELS = ('Advisory date', 'Packages', 'Package', 'Details', 'Detail', 'Note', 'Notes', 'Fixed', 'References', 'Workaround', 'Mitigation')


# ---------------------------------------------------------------------------------------------- HTML to text
class _Text(html.parser.HTMLParser):
    """Text of selected elements, with line breaks for block elements. `want(tag, attrs)` picks the roots."""
    BLOCK = {'br', 'p', 'div', 'li', 'tr', 'h1', 'h2', 'h3', 'h4', 'h5', 'ul', 'ol', 'table', 'blockquote', 'pre', 'section', 'article'}
    VOID = {'br', 'img', 'hr', 'meta', 'link', 'input', 'wbr', 'source', 'col', 'area', 'base', 'embed', 'param', 'track'}

    def __init__(self, want):
        super().__init__(convert_charrefs=True); self.want = want; self.stack = []; self.parts = []; self.out = []; self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in self.VOID:
            if self.stack and tag == 'br': self.parts.append('\n')
            return
        if tag in ('script', 'style'): self.skip += 1
        if self.stack:
            self.stack.append(tag)
            if tag in self.BLOCK: self.parts.append('\n')
        elif self.want(tag, dict(attrs)):
            self.stack.append(tag); self.parts = []

    def handle_endtag(self, tag):
        if tag in ('script', 'style') and self.skip: self.skip -= 1
        if not self.stack or tag in self.VOID: return
        if tag in self.stack:
            while self.stack:
                t = self.stack.pop()
                if t in self.BLOCK: self.parts.append('\n')
                if t == tag: break
        if not self.stack:
            self.out.append(_squash(''.join(self.parts)))

    def handle_data(self, data):
        if self.stack and not self.skip: self.parts.append(data)


def _squash(t):
    lines = [' '.join(x.split()) for x in t.replace('\xa0', ' ').splitlines()]
    return '\n'.join(x for x in lines if x)


def texts(page, want):
    p = _Text(want)
    try: p.feed(page); p.close()
    except Exception: pass
    return p.out


def _has_class(name):
    return lambda tag, a: tag == 'div' and name in (a.get('class') or '').split()


# ---------------------------------------------------------------------------------------------- Proxmox
def proxmox_last_page(page, url):
    """Highest page number linked from a forum thread page (1 when the thread has one page)."""
    tid = re.escape(url.rstrip('/').rsplit('.', 1)[-1])
    return max([1] + [int(x) for x in re.findall(r'\.' + tid + r'/page-(\d{1,3})\b', page)])


def _section(text, label):
    """The text after 'Label:' up to the next known label."""
    m = re.search(r'(?im)^\s*' + re.escape(label) + r'\s*:\s*', text)
    if not m: return ''
    rest = text[m.end():]
    nxt = re.search(r'(?im)^\s*(?:' + '|'.join(re.escape(x) for x in LABELS) + r')\s*:', rest)
    return rest[:nxt.start()] if nxt else rest


def proxmox_parse_post(text, product):
    """One advisory post -> dict, or None when the post is not an advisory."""
    m = PSA.search(text)
    if not m: return None
    fixed_txt = _section(text, 'Fixed')
    fixes = []; ctx = ('', '')
    for line in fixed_txt.splitlines():
        h = RELEASE.match(line)
        if h: ctx = (_prod(h.group(1)), h.group(2))
        for f in FIX.finditer(line):
            own = (_prod(f.group(3)), f.group(4)) if f.group(3) else ctx
            fixes.append(dict(package=f.group(1), fixed=f.group(2).rstrip('.'), product=own[0], major=own[1] or ''))
    if not fixes: return None
    title = text[m.end():].split('\n', 1)[0].strip(' :-–')[:200]
    date = re.search(r'(?i)Advisory date\s*:\s*(\d{4}-\d{2}-\d{2})', text)
    details = ' '.join(_section(text, 'Details').split())[:600] or ' '.join(_section(text, 'Detail').split())[:600]
    refs = _section(text, 'References')
    return dict(id=m.group(0), base='PSA-%s-%s' % (m.group(1), m.group(2)), revision=int(m.group(3)), title=title, product=product,
                published=date.group(1) if date else '', summary=details or title, fixes=fixes[:40],
                packages=sorted({x['package'] for x in fixes}), cves=sorted(set(CVE.findall(refs or text)))[:40],
                url='')


def proxmox_parse_page(page, product, url=''):
    """Every advisory on one page of a Security Advisories thread."""
    out = []
    chunks = re.split(r'(?=<article\b[^>]*\bdata-content="post-\d{1,10}")', page)
    for chunk in chunks:
        m = re.match(r'<article\b[^>]*\bdata-content="post-(\d{1,10})"', chunk)
        if not m: continue
        bodies = texts(chunk, _has_class('bbWrapper'))  # the first is the post; a signature may follow
        a = proxmox_parse_post(bodies[0], product) if bodies else None
        if not a: continue
        if url: a['url'] = 'https://forum.proxmox.com/posts/%s/' % m.group(1)
        out.append(a)
    return out


def proxmox_merge(cache, found):
    """Keep the newest revision of each advisory."""
    for a in found:
        old = cache.get(a['base'])
        if not old or a['revision'] >= old.get('revision', 0): cache[a['base']] = a
    return cache


def proxmox_host(h):
    """('PVE', '9') for a Proxmox host, or None."""
    o = h.get('os') or {}
    p = PROXMOX_PRODUCTS.get(o.get('product', ''))
    if not p: return None
    return p, (o.get('product_version', '').split('.')[0] if o.get('product_version') else '')


def match_proxmox(advisories, h):
    """Findings for one Proxmox host from the cached advisories."""
    who = proxmox_host(h)
    if not who: return []
    prod, major = who
    installed = {}
    for n, v, a, sn, sv, _ in h['packages']: installed.setdefault(n, v)
    found = []
    for a in sorted(advisories.values(), key=lambda x: x['base']):
        for pkg in a['packages']:
            if pkg not in installed: continue
            lines = [f for f in a['fixes'] if f['package'] == pkg]
            labelled = [f for f in lines if f['product'] or f['major']]
            mine = [f for f in labelled if (not f['product'] or f['product'] == prod) and (not f['major'] or f['major'] == major)]
            use = mine or [f for f in lines if not (f['product'] or f['major'])]
            if not use: continue  # the advisory lists fixes for other releases only
            fix = min(use, key=lambda f: _k(f['fixed']))
            try:
                if V.compare('dpkg', installed[pkg], fix['fixed']) >= 0: continue
            except ValueError: continue
            for cve in a['cves'] or [a['base']]:
                found.append(dict(cve=cve, package=pkg, binaries=[pkg], installed=installed[pkg], fixed=fix['fixed'], source='proxmox:' + a['id'], advisory=a['id'],
                                  confidence='confirmed', urgency='', words='', vector='', summary=(a['title'] + ': ' + a['summary'])[:600] if a['summary'] != a['title'] else a['title'],
                                  published=a['published'], refs=[a['url']] if a.get('url') else [], scheme='dpkg', eol=False, vendor='Proxmox'))
    return found


def _k(v):
    import functools
    return functools.cmp_to_key(lambda x, y: V.dpkg_compare(x, y))(v)


# ---------------------------------------------------------------------------------------------- Synology
def synology_rss(xml_text):
    """[{id, title, url, updated}] from the advisory RSS feed."""
    out = []
    root = ET.fromstring(xml_text)
    for it in root.iter('item'):
        title = (it.findtext('title') or '').strip(); link = (it.findtext('link') or it.findtext('guid') or '').strip()
        m = re.search(r'Synology-SA-(\d{2}):(\d{2,3})', title)
        if not m or not SYNOLOGY_PAGE.fullmatch(link.rstrip('/')): continue
        out.append(dict(id=m.group(0), title=title[:200], url=link.rstrip('/'), updated=(it.findtext('pubDate') or '').strip()[:40],
                        cves=sorted(set(CVE.findall(it.findtext('description') or '')))[:60]))
    return out


class _Tables(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True); self.tables = []; self.row = None; self.cell = None; self.depth = 0

    def handle_starttag(self, tag, attrs):
        if tag == 'table': self.depth += 1; self.tables.append([])
        elif self.depth and tag == 'tr': self.row = []
        elif self.depth and tag in ('td', 'th') and self.row is not None: self.cell = []
        elif tag == 'br' and self.cell is not None: self.cell.append(' ')

    def handle_endtag(self, tag):
        if tag in ('td', 'th') and self.cell is not None and self.row is not None:
            self.row.append(' '.join(''.join(self.cell).split())); self.cell = None
        elif tag == 'tr' and self.row is not None:
            if self.row and self.tables: self.tables[-1].append(self.row)
            self.row = None
        elif tag == 'table' and self.depth: self.depth -= 1

    def handle_data(self, data):
        if self.cell is not None: self.cell.append(data)


def synology_parse_page(page):
    """Affected Products rows [{product, severity, fixed}] and per-CVE CVSS vectors from one advisory page."""
    p = _Tables()
    try: p.feed(page); p.close()
    except Exception: pass
    rows = []
    for t in p.tables:
        if not t: continue
        head = [x.lower() for x in t[0]]
        if not any('product' in x for x in head) or not any('fixed' in x for x in head): continue
        ip = next(i for i, x in enumerate(head) if 'product' in x); ifx = next(i for i, x in enumerate(head) if 'fixed' in x)
        isv = next((i for i, x in enumerate(head) if 'severity' in x), None)
        for r in t[1:]:
            if len(r) <= max(ip, ifx): continue
            rows.append(dict(product=r[ip][:80], severity=(r[isv] if isv is not None and isv < len(r) else '')[:40], fixed=r[ifx][:160]))
    text = ' '.join(texts(page, lambda tag, a: tag == 'body')) or page
    vectors = {}
    for m in CVE.finditer(text):
        v = re.search(r'CVSS:3\.[01]/[A-Z:/]{20,80}', text[m.end():m.end() + 1500])
        if v and m.group(0) not in vectors: vectors[m.group(0)] = v.group(0).rstrip('/')
    sev = re.search(r'(?i)Severity\s*:?\s*(Critical|Important|Moderate|Low|Not affected)', text)
    return dict(rows=rows, vectors=vectors, severity=sev.group(1) if sev else '')


DSM = re.compile(r'(?i)\b(DSM(?:\s*UC)?|SRM|BSM|BeeStation(?:\s*OS)?|DSM\s*Enterprise)\s*(\d+(?:\.\d+){1,3})(?:-(\d+))?(?:\s*Update\s*(\d+)|-(\d+))?')


def nas_version(firmware):
    """'DSM 7.2.2-72806 Update 3' -> ('DSM', (7, 2, 2), 72806, 3), or None."""
    m = DSM.search(firmware or '')
    if not m: return None
    prod = re.sub(r'\s+', ' ', m.group(1)).upper().replace('DSM UC', 'DSMUC').replace('BEESTATION OS', 'BEESTATION')
    return prod, tuple(int(x) for x in m.group(2).split('.')), int(m.group(3) or 0), int(m.group(4) or m.group(5) or 0)


def _fixed_version(text):
    m = re.search(r'(\d+(?:\.\d+){1,3})-(\d+)(?:-(\d+))?', text or '')
    if not m: return None
    return tuple(int(x) for x in m.group(1).split('.')), int(m.group(2)), int(m.group(3) or 0)


def _row_product(text):
    m = re.fullmatch(r'(?i)\s*(DSM(?:\s*UC)?|SRM|BSM|BeeStation(?:\s*OS)?|DSM\s*Enterprise)\s*(\d+(?:\.\d+){0,3})\s*', text or '')
    if not m: return None
    prod = re.sub(r'\s+', ' ', m.group(1)).upper().replace('DSM UC', 'DSMUC').replace('BEESTATION OS', 'BEESTATION')
    return prod, tuple(int(x) for x in m.group(2).split('.'))


def match_synology(advisories, name, firmware):
    """Findings for one NAS. Rows that say "Not affected" are skipped; "Ongoing" or "Pending" means affected, no fix yet."""
    nv = nas_version(firmware)
    if not nv: return None
    prod, ver, build, upd = nv
    label = firmware.strip()[:80]
    found = []
    for a in sorted(advisories.values(), key=lambda x: x['id']):
        best = None
        for r in a.get('rows') or []:
            rp = _row_product(r['product'])
            if not rp or rp[0] != prod or ver[:len(rp[1])] != rp[1]: continue
            if best is None or len(rp[1]) > len(_row_product(best['product'])[1]): best = r
        if not best: continue
        fixed_txt = best['fixed'].lower()
        if 'not affected' in fixed_txt or 'not affected' in best['severity'].lower(): continue
        fx = _fixed_version(best['fixed'])
        if fx:
            if (ver, build, upd) >= fx: continue
            fixed = '%s-%d%s' % ('.'.join(map(str, fx[0])), fx[1], '-%d' % fx[2] if fx[2] else '')
        elif re.search(r'ongoing|pending|in progress|plan', fixed_txt): fixed = None
        else: continue  # a fix text we cannot read (for example "Upgrade to DSM 8"): not guessed
        for cve in a.get('cves') or [a['id']]:
            found.append(dict(cve=cve, package=prod, binaries=[], installed=label, fixed=fixed, source='synology:' + a['id'], advisory=a['id'], confidence='confirmed',
                              urgency='', words=(best['severity'] if best['severity'] not in ('-', '') else a.get('severity', '')).lower(), vector=(a.get('vectors') or {}).get(cve, ''),
                              summary=a.get('title', ''), published=a.get('published', ''), refs=[a['url']] if a.get('url') else [], scheme='synology', eol=False, vendor='Synology'))
    return found


def rfc822_date(s):
    try: return time.strftime('%Y-%m-%d', time.strptime(' '.join(s.split()[1:4]), '%d %b %Y'))
    except (ValueError, IndexError): return ''


def dumps(x): return json.dumps(x, sort_keys=True)
