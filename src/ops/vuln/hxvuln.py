#!/usr/bin/env python3
"""HyperX RMM software inventory and Vulnerability Intelligence 1.1.

Run by hyperx-rmm-vuln.timer (every 15 minutes) as root:

  hxvuln.py run          inventory, then (when turned on) feeds, matching, alerts and the dashboard snapshot
  hxvuln.py inventory    only rebuild the software inventory
  hxvuln.py status       print the state of each feed
  hxvuln.py bundle ...   offline feed bundles for sites without internet access (see hxbundle.py and `bundle help`)

Inventory (always on). Agents send their installed packages and programs after every patch scan (every 6 hours).
This collects the newest report of every enrolled agent into /var/lib/hyperx-rmm/ops/inventory.db (read by the
dashboard) and inventory.json (one summary row per device).

Vulnerability Intelligence (off until an administrator turns it on under Integrations > Vulnerability feeds; the
settings live in /etc/hyperx-rmm/integrations/vulnerabilities.json, root only). Feeds are downloaded whole, so no
device name, package list or other inventory data ever leaves this server:

  OSV.dev        distribution advisories (Debian, Ubuntu, Rocky Linux, AlmaLinux) from its public download bucket;
                 Linux packages are compared with the distribution's fixed version, which handles backports
  MSRC           Microsoft's monthly security update documents (CVRF); Windows builds are compared with the fixed
                 build of each CVE
  CISA KEV       known exploited vulnerabilities, with CISA's due date
  FIRST EPSS     the daily probability of exploitation
  NVD            optional: CVSS scores for CVEs that have none (sends CVE ids, never device data)
  Proxmox        the official Proxmox VE and Backup Server security advisories, for hosts that report a Proxmox product
  Synology       Synology's Product Security Advisories, for each NAS added under Integrations > Synology (DSM version)

Container images (Integrations > Docker hosts): the operating system packages inside the images that the containers
use are read through the Script Library's audited path (hxcontainers.py) and checked with OSV.dev like a Linux device.

Offline mode: with "offline" in the settings nothing is downloaded; the feeds come from a signed bundle made on a
connected computer and imported with `hyperx-rmm-vuln bundle import` (hxbundle.py).

Results go to /var/lib/hyperx-rmm/vuln/vuln.db (findings with first seen, last seen and resolved times) and to
/var/lib/hyperx-rmm/ops/vulnerabilities.json, which the dashboard shows. New findings at or above the alert level are
sent through the notification channels (hxnotify). Nothing is ever fixed automatically: proposed fixes are shown for
an administrator to approve and run through Patch management.
"""
import csv, fcntl, gzip, json, math, os, pathlib, re, sqlite3, sys, tempfile, time, urllib.error, urllib.parse, urllib.request, zipfile

HERE = pathlib.Path(__file__).resolve().parent
for _p in (HERE, HERE.parent / 'sentinel', HERE.parent.parent / 'common', pathlib.Path('/opt/hyperx-rmm/ops/sentinel'), pathlib.Path('/opt/hyperx-rmm/common')):
    if str(_p) not in sys.path: sys.path.append(str(_p))
import hxversion as V
import hxadvisories as A
import hxcontainers as C

VERSION = '1.1.0'
OPS = pathlib.Path(os.environ.get('HX_VULN_OPS', '/var/lib/hyperx-rmm/ops'))
STATE = pathlib.Path(os.environ.get('HX_VULN_STATE', '/var/lib/hyperx-rmm/vuln'))
SETTINGS = pathlib.Path(os.environ.get('HX_VULN_SETTINGS', '/etc/hyperx-rmm/integrations/vulnerabilities.json'))
EXCEPTIONS = pathlib.Path(os.environ.get('HX_VULN_EXCEPTIONS', '/etc/hyperx-rmm/integrations/vulnerability-exceptions.json'))
INTEGRATIONS = pathlib.Path(os.environ.get('HX_INTEGRATIONS_DIR', '/etc/hyperx-rmm/integrations'))
FEEDS = STATE / 'feeds'
USER_AGENT = 'HyperX-RMM/' + VERSION + ' (vulnerability feeds; +https://github.com/instaserver/hyperx-rmm)'

OSV_BUCKET = 'https://osv-vulnerabilities.storage.googleapis.com/'
KEV_URLS = ('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
            'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json')
EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz'
MSRC_UPDATES = 'https://api.msrc.microsoft.com/cvrf/v3.0/updates'
NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId='

LEVELS = ('none', 'low', 'medium', 'high', 'critical')
HIDDEN_URGENCY = ('unimportant', 'negligible')  # the distribution says the CVE does not matter in practice
DEFAULTS = {'enabled': False, 'feeds': {'osv': True, 'msrc': True, 'kev': True, 'epss': True, 'nvd': False, 'proxmox': True, 'synology': True, 'docker': True},
            'nvd_api_key': '', 'notify': 'high', 'msrc_months': 6, 'hide_unimportant': True, 'offline': False,
            'sla': {'critical': 7, 'high': 30, 'medium': 90, 'low': 180}}
REFRESH = {'osv': 6 * 3600, 'msrc': 12 * 3600, 'kev': 3 * 3600, 'epss': 12 * 3600, 'proxmox': 12 * 3600, 'synology': 12 * 3600}
SYNOLOGY_PAGES_PER_RUN = 25
INVENTORY_STALE = 7 * 86400
MAX_DOWNLOAD = 1536 * 1024 * 1024
ATTRIBUTION = ['Vulnerability data from OSV.dev (osv.dev), Microsoft Security Response Center (MSRC), the CISA Known '
               'Exploited Vulnerabilities catalog, FIRST EPSS (first.org/epss), the Proxmox security advisories (forum.proxmox.com) and '
               'Synology Product Security Advisories (synology.com).',
               'This product uses the NVD API but is not endorsed or certified by the NVD.']


def log(*a): print(*a, flush=True)


# ---------------------------------------------------------------------------------------------- settings
def settings(path=None):
    path = path or SETTINGS
    s = json.loads(json.dumps(DEFAULTS))
    try:
        d = json.loads(path.read_text())
        if isinstance(d, dict):
            s['enabled'] = d.get('enabled') is True
            for k in s['feeds']:
                if isinstance((d.get('feeds') or {}).get(k), bool): s['feeds'][k] = d['feeds'][k]
            if isinstance(d.get('nvd_api_key'), str) and re.fullmatch(r'[A-Za-z0-9-]{0,64}', d['nvd_api_key']): s['nvd_api_key'] = d['nvd_api_key']
            if d.get('notify') in ('off',) + LEVELS[1:]: s['notify'] = d['notify']
            if type(d.get('msrc_months')) is int and 1 <= d['msrc_months'] <= 24: s['msrc_months'] = d['msrc_months']
            if isinstance(d.get('hide_unimportant'), bool): s['hide_unimportant'] = d['hide_unimportant']
            if isinstance(d.get('offline'), bool): s['offline'] = d['offline']
            for k, v in (d.get('sla') or {}).items() if isinstance(d.get('sla'), dict) else ():
                if k in s['sla'] and type(v) is int and 1 <= v <= 365: s['sla'][k] = v
    except (OSError, ValueError): pass
    return s


def exceptions(now, path=None):
    """Accepted risks recorded by an administrator (Vulnerabilities page): {(cve, host or '*'): entry}. Expired ones are
    returned separately so the page can show that they ended; they no longer hide anything."""
    active, expired = {}, []
    try:
        d = json.loads((path or EXCEPTIONS).read_text())
        for e in d.get('exceptions') or [] if isinstance(d, dict) else []:
            if not (isinstance(e, dict) and isinstance(e.get('cve'), str) and isinstance(e.get('host'), str) and isinstance(e.get('until'), (int, float))): continue
            e = dict(cve=e['cve'][:64], host=e['host'][:64], until=float(e['until']), reason=_txt(e.get('reason'), 300), by=_txt(e.get('by'), 120),
                     created=e.get('created') if isinstance(e.get('created'), (int, float)) else None)
            if e['until'] > now: active[(e['cve'], e['host'] or '*')] = e
            elif e['until'] > now - 30 * 86400: expired.append(e)
    except (OSError, ValueError): pass
    return active, expired


def due_date(first, level, kev, sla):
    """When a finding should be fixed: the SLA for its level from when it was first seen, or the CISA KEV due date if earlier."""
    due = first + sla.get(level if level in sla else 'low', 180) * 86400
    if kev and kev.get('due'):
        try: due = min(due, time.mktime(time.strptime(kev['due'], '%Y-%m-%d')) + 86399)
        except ValueError: pass
    return due


def atomic(path, data, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.' + path.name + '.')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data if isinstance(data, bytes) else data.encode()); f.flush(); os.fchmod(f.fileno(), mode); os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


# ---------------------------------------------------------------------------------------------- inventory
def _txt(v, n=200): return v[:n] if isinstance(v, str) else ''


def host_record(r):
    """A validated inbox report (protocol.validate_inventory) -> one host with its packages as tuples
    (name, version, arch, source, source_version, vendor)."""
    pk = []
    if r.get('kind') == 'linux':
        for row in r.get('packages') or []:
            n, v, a = row[0], row[1], row[2] if len(row) > 2 else ''
            sn = row[3] if len(row) > 3 and row[3] else n
            sv = row[4] if len(row) > 4 and row[4] else v
            pk.append((n, v, a, sn, sv, ''))
    else:
        for row in r.get('programs') or []: pk.append((row[0], row[1], row[3], '', '', row[2]))
    return dict(host=r['host'], kind=r['kind'], received=r.get('received'), sampled=r.get('sampled'), manager=r.get('manager', ''),
                os=r.get('os') or {}, kernel=r.get('kernel', ''), hardware=r.get('hardware') or {}, hotfixes=r.get('hotfixes') or [],
                truncated=r.get('truncated') is True, packages=pk)


def read_inventories():
    """Newest inventory of every enrolled agent, straight from the Sentinel inbox."""
    import protocol as p
    agents = p.enrolled(); out = []
    for host, kind in sorted(agents.items()):
        r = p.report(host, 'inventory')
        if isinstance(r, dict) and r.get('host') == host and r.get('kind') == kind and r.get('mode') == 'inventory': out.append(host_record(r))
    return agents, out


def os_label(h):
    o = h['os']
    if h['kind'] == 'windows':
        cap = re.sub(r'^Microsoft\s+', '', o.get('caption', ''))
        return ' '.join(x for x in (cap, o.get('display_version', '')) if x) or 'Windows'
    if o.get('product') and o.get('product_version'): return o['product'] + ' ' + o['product_version']
    return o.get('pretty') or ' '.join(x for x in (o.get('name', ''), o.get('version_id', '')) if x) or 'Linux'


def write_inventory(agents, hosts, now):
    tmp = OPS / '.inventory.db.new'
    tmp.unlink(missing_ok=True)
    con = sqlite3.connect(tmp)
    con.executescript('''CREATE TABLE hosts(host TEXT PRIMARY KEY, kind TEXT, received REAL, sampled REAL, manager TEXT, os TEXT, os_label TEXT,
                         kernel TEXT, hardware TEXT, hotfixes TEXT, truncated INTEGER, packages INTEGER);
                         CREATE TABLE packages(host TEXT, name TEXT, version TEXT, arch TEXT, source TEXT, source_version TEXT, vendor TEXT);
                         CREATE INDEX packages_name ON packages(name COLLATE NOCASE); CREATE INDEX packages_host ON packages(host);''')
    for h in hosts:
        con.execute('INSERT INTO hosts VALUES(?,?,?,?,?,?,?,?,?,?,?,?)', (h['host'], h['kind'], h['received'], h['sampled'], h['manager'], json.dumps(h['os']),
                    os_label(h), h['kernel'], json.dumps(h['hardware']), json.dumps(h['hotfixes']), int(h['truncated']), len(h['packages'])))
        con.executemany('INSERT INTO packages VALUES(?,?,?,?,?,?,?)', [(h['host'],) + p for p in h['packages']])
    con.commit(); con.close(); os.chmod(tmp, 0o644); os.replace(tmp, OPS / 'inventory.db')
    have = {h['host'] for h in hosts}
    rows = [dict(name=h['host'], kind=h['kind'], os=os_label(h), received=h['received'], stale=not (now - (h['received'] or 0) <= INVENTORY_STALE),
                 manager=h['manager'], packages=len(h['packages']), hotfixes=len(h['hotfixes']), kernel=h['kernel'], hardware=h['hardware'],
                 truncated=h['truncated']) for h in hosts]
    rows += [dict(name=n, kind=k, os=None, received=None, stale=True, manager='', packages=0, hotfixes=0, kernel='', hardware={}, truncated=False, waiting=True)
             for n, k in sorted(agents.items()) if n not in have]
    atomic(OPS / 'inventory.json', json.dumps(dict(schema=1, version=VERSION, sampled=now, hosts=rows), allow_nan=False))
    return rows


# ---------------------------------------------------------------------------------------------- downloads
class _Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != 'https': return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(_Redirect())


def _meta():
    try: return json.loads((FEEDS / 'meta.json').read_text())
    except (OSError, ValueError): return {}


def download(url, dest, headers=None, max_age=0, limit=MAX_DOWNLOAD):
    """Fetch url into dest (conditional GET). Returns True when dest changed. Skips the request while dest is younger
    than max_age seconds. In offline mode nothing is fetched: the file must come from an imported bundle."""
    if OFFLINE:
        if dest.exists(): return False
        raise FileNotFoundError('Not in the imported offline bundle: ' + dest.name)
    meta = _meta(); m = meta.get(url) or {}
    if dest.exists() and max_age and 0 <= time.time() - m.get('checked', 0) < max_age: return False
    h = {'User-Agent': USER_AGENT, **(headers or {})}
    if dest.exists() and m.get('etag'): h['If-None-Match'] = m['etag']
    if dest.exists() and m.get('modified'): h['If-Modified-Since'] = m['modified']
    req = urllib.request.Request(url, headers=h); changed = False
    try:
        with OPENER.open(req, timeout=90) as r:
            dest.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix='.dl-'); size = 0
            try:
                with os.fdopen(fd, 'wb') as f:
                    while True:
                        b = r.read(1 << 20)
                        if not b: break
                        size += len(b)
                        if size > limit: raise ValueError('Download larger than expected: ' + url)
                        f.write(b)
                os.replace(tmp, dest); changed = True
            finally:
                if os.path.exists(tmp): os.unlink(tmp)
            m = dict(etag=r.headers.get('ETag'), modified=r.headers.get('Last-Modified'))
    except urllib.error.HTTPError as e:
        if e.code != 304: raise
    m['checked'] = time.time(); meta = _meta(); meta[url] = m
    atomic(FEEDS / 'meta.json', json.dumps(meta), 0o600)
    return changed


OFFLINE = False  # set by run() from the settings, and by `bundle create` (never offline there)


def get_json(url, headers=None, timeout=60):
    if OFFLINE: raise FileNotFoundError('Offline mode: ' + urllib.parse.urlsplit(url).netloc + ' is not contacted')
    req = urllib.request.Request(url, headers={'User-Agent': USER_AGENT, 'Accept': 'application/json', **(headers or {})})
    with OPENER.open(req, timeout=timeout) as r: return json.loads(r.read(64 * 1024 * 1024))


# ---------------------------------------------------------------------------------------------- CVSS
_W = {'AV': {'N': .85, 'A': .62, 'L': .55, 'P': .2}, 'AC': {'L': .77, 'H': .44}, 'UI': {'N': .85, 'R': .62},
      'C': {'H': .56, 'L': .22, 'N': 0}, 'I': {'H': .56, 'L': .22, 'N': 0}, 'A': {'H': .56, 'L': .22, 'N': 0}}


def _roundup(x):
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3(vector):
    """Base score of a CVSS 3.0/3.1 vector, or None."""
    try:
        m = dict(x.split(':', 1) for x in vector.split('/')[1:])
        if not vector.startswith('CVSS:3'): return None
        changed = m['S'] == 'C'
        pr = {'N': .85, 'L': .68 if changed else .62, 'H': .5 if changed else .27}[m['PR']]
        iss = 1 - (1 - _W['C'][m['C']]) * (1 - _W['I'][m['I']]) * (1 - _W['A'][m['A']])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        expl = 8.22 * _W['AV'][m['AV']] * _W['AC'][m['AC']] * pr * _W['UI'][m['UI']]
        if impact <= 0: return 0.0
        return _roundup(min(1.08 * (impact + expl), 10)) if changed else _roundup(min(impact + expl, 10))
    except (KeyError, ValueError, AttributeError): return None


def level_of(score):
    if score is None: return None
    return 'critical' if score >= 9 else 'high' if score >= 7 else 'medium' if score >= 4 else 'low' if score > 0 else 'none'


WORDS = {'critical': 'critical', 'high': 'high', 'important': 'high', 'medium': 'medium', 'moderate': 'medium', 'low': 'low', 'negligible': 'low', 'unimportant': 'low'}


# ---------------------------------------------------------------------------------------------- OSV (Linux)
def ecosystem(h):
    """OSV ecosystem of a Linux host and the version scheme of its packages, or (None, reason)."""
    o = h['os']; ident = o.get('id', '').lower(); ver = o.get('version_id', '')
    major = ver.split('.')[0]
    if h['manager'] == 'dpkg' and ident == 'debian' and major.isdigit(): return 'Debian:' + major, 'dpkg'
    if h['manager'] == 'dpkg' and ident == 'ubuntu' and re.fullmatch(r'\d\d\.\d\d', ver):
        return 'Ubuntu:' + ver + (':LTS' if 'LTS' in o.get('pretty', '') else ''), 'dpkg'
    if h['manager'] == 'rpm' and ident == 'rocky' and major.isdigit(): return 'Rocky Linux:' + major, 'rpm'
    if h['manager'] == 'rpm' and ident == 'almalinux' and major.isdigit(): return 'AlmaLinux:' + major, 'rpm'
    if h['manager'] == 'apk' and ident == 'alpine' and re.fullmatch(r'\d+\.\d+(?:\.\d+)?', ver): return 'Alpine:v' + '.'.join(ver.split('.')[:2]), 'apk'
    # HX VULNERABILITY COVERAGE 1.1: Red Hat Enterprise Linux, SUSE Linux Enterprise and openSUSE through OSV.dev. RHEL
    # and SLE publish one ecosystem per repository or module; the family key below collects them (eco_family).
    if h['manager'] == 'rpm' and ident == 'rhel' and major.isdigit(): return 'Red Hat:enterprise_linux:' + major, 'rpm'
    if h['manager'] == 'rpm' and ident == 'opensuse-leap' and re.fullmatch(r'\d+\.\d+', ver): return 'openSUSE:Leap ' + ver, 'rpm'
    if h['manager'] == 'rpm' and ident == 'opensuse-tumbleweed': return 'openSUSE:Tumbleweed', 'rpm'
    m = re.fullmatch(r'(\d+)(?:\.(\d+))?', ver)
    if h['manager'] == 'rpm' and ident in ('sles', 'sled', 'sles_sap') and m:
        return 'SUSE:Linux Enterprise ' + m[1] + (' SP' + m[2] if m[2] and m[2] != '0' else ''), 'rpm'
    return None, (os_label(h) + ' is not covered by the distribution feeds yet')


def eco_family(key):
    """The OSV ecosystems a family key stands for, as a regular expression; None for an exact ecosystem."""
    if key.startswith('Red Hat:enterprise_linux:'):
        return re.compile(re.escape(key) + r'(?:::[a-z0-9_]+|\.\d+)')
    m = re.fullmatch(r'SUSE:Linux Enterprise (\d+)( SP\d+)?', key)
    if m:
        rel = re.escape(m[1]) + (re.escape(m[2]) if m[2] else r'(?:\.0)?')
        return re.compile(r'SUSE:Linux Enterprise (?:Server|Desktop|Module for [^:]{1,60}?) ' + rel)
    return None


def eco_key(pkg_eco, want):
    """The ecosystem (or family key) in want that an OSV record's ecosystem belongs to, or None."""
    if pkg_eco in want: return pkg_eco
    for w in want:
        rx = eco_family(w)
        if rx and rx.fullmatch(pkg_eco or ''): return w
    return None


def osv_sources(eco):
    """Every OSV download that holds records of an ecosystem: SUSE publishes SUSE Linux Enterprise and openSUSE records in
    both the SUSE and the openSUSE download."""
    if eco.startswith(('SUSE:', 'openSUSE:')): return [('SUSE/all.zip', None), ('openSUSE/all.zip', None)]
    return [osv_source(eco)]


def osv_source(eco):
    """Which OSV download holds an ecosystem, and which record ids to read from it."""
    if eco.startswith('Debian:'): return 'Debian/all.zip', ('DEBIAN-CVE-',)
    if eco.startswith('Ubuntu:'): return eco + '/all.zip', ('UBUNTU-CVE-',)
    return eco.split(':')[0] + '/all.zip', None


def _ranges(affected):
    out = []
    for r in affected.get('ranges') or []:
        if r.get('type') != 'ECOSYSTEM': continue
        intro = None
        for e in r.get('events') or []:
            if 'introduced' in e: intro = e['introduced']
            elif 'fixed' in e: out.append([intro or '0', e['fixed'], None]); intro = None
            elif 'last_affected' in e: out.append([intro or '0', None, e['last_affected']]); intro = None
        if intro is not None: out.append([intro, None, None])
    return out


def osv_db():
    STATE.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(STATE / 'osv.db')
    con.executescript('''CREATE TABLE IF NOT EXISTS adv(src TEXT, eco TEXT, pkg TEXT, id TEXT, cves TEXT, ranges TEXT, urgency TEXT, severity TEXT,
                         vector TEXT, summary TEXT, published TEXT, refs TEXT);
                         CREATE INDEX IF NOT EXISTS adv_pkg ON adv(eco, pkg);
                         CREATE TABLE IF NOT EXISTS loaded(src TEXT PRIMARY KEY, mtime REAL, records INTEGER, loaded REAL);''')
    return con


def osv_index(con, src, path, ecos, prefixes):
    """Read one OSV zip into the adv table (only the ecosystems in use). Skipped when the zip is unchanged."""
    mtime = path.stat().st_mtime; row = con.execute('SELECT mtime FROM loaded WHERE src=?', (src,)).fetchone()
    want = set(ecos)
    if row and row[0] == mtime and all(con.execute('SELECT 1 FROM adv WHERE src=? AND eco=? LIMIT 1', (src, e)).fetchone() for e in want): return 0
    con.execute('DELETE FROM adv WHERE src=?', (src,)); n = 0
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            if not name.endswith('.json') or (prefixes and not name.startswith(prefixes)): continue
            try: d = json.loads(z.read(name))
            except ValueError: continue
            m = re.fullmatch(r'(?:DEBIAN|UBUNTU)-(CVE-\d{4}-\d+)', d.get('id', ''))
            cves = sorted({x for x in [d.get('id', ''), m.group(1) if m else ''] + (d.get('aliases') or []) + (d.get('upstream') or []) if isinstance(x, str) and x.startswith('CVE-')})
            vector = next((s.get('score') for s in d.get('severity') or [] if s.get('type') == 'CVSS_V3'), None)
            words = next((s.get('score') for s in d.get('severity') or [] if s.get('type') == 'Ubuntu'), None)
            refs = [r['url'] for r in (d.get('references') or []) if isinstance(r, dict) and isinstance(r.get('url'), str) and r['url'].startswith('https://')][:8]
            summary = (d.get('summary') or d.get('details') or '')[:600]
            for a in d.get('affected') or []:
                pkg = a.get('package') or {}
                key = eco_key(pkg.get('ecosystem'), want)
                if key is None: continue
                es = a.get('ecosystem_specific') or {}
                urg = es.get('urgency') or es.get('ubuntu_priority') or ''
                con.execute('INSERT INTO adv VALUES(?,?,?,?,?,?,?,?,?,?,?,?)', (src, key, pkg.get('name', ''), d.get('id', ''), json.dumps(cves),
                            json.dumps(_ranges(a)), urg, words or '', vector or '', summary, d.get('published', '')[:10], json.dumps(refs)))
                n += 1
    con.execute('INSERT OR REPLACE INTO loaded VALUES(?,?,?,?)', (src, mtime, n, time.time())); con.commit()
    return n


def affected(version, ranges, scheme):
    """(True, fixed version or None) when version falls in one of the ranges, else (False, None)."""
    for intro, fixed, last in ranges:
        try:
            if intro not in ('0', '') and V.compare(scheme, version, intro) < 0: continue
            if fixed is not None and V.compare(scheme, version, fixed) >= 0: continue
            if last is not None and V.compare(scheme, version, last) > 0: continue
        except ValueError: continue
        return True, fixed
    return False, None


def match_linux(con, h, cfg):
    eco, scheme = ecosystem(h)
    if not eco: return None, scheme
    found = []; by_source = {}; seen = set()
    for n, v, a, sn, sv, _ in h['packages']: by_source.setdefault((sn, sv), []).append(n)
    for (sn, sv), binaries in by_source.items():
        for aid, cves, rng, urg, words, vector, summary, published, refs in con.execute(
                'SELECT id,cves,ranges,urgency,severity,vector,summary,published,refs FROM adv WHERE eco=? AND pkg=?', (eco, sn)):
            if cfg['hide_unimportant'] and urg in HIDDEN_URGENCY: continue
            hit, fixed = affected(sv, json.loads(rng), scheme)
            if not hit: continue
            for cve in json.loads(cves) or [aid]:
                if (cve, sn, aid) in seen: continue   # one advisory listed for several repositories of a family
                seen.add((cve, sn, aid))
                found.append(dict(cve=cve, package=sn, binaries=sorted(binaries)[:20], installed=sv, fixed=fixed, source='osv:' + eco, advisory=aid,
                                  confidence='confirmed', urgency=urg, words=words, vector=vector, summary=summary, published=published, refs=json.loads(refs),
                                  scheme=scheme, eol=urg == 'end-of-life'))
    return found, eco


# ---------------------------------------------------------------------------------------------- MSRC (Windows)
WIN_BUILDS = {10240: '1507', 14393: '1607', 17763: '1809', 19044: '21H2', 19045: '22H2', 22000: '21H2', 22621: '22H2', 22631: '23H2', 26100: '24H2', 26200: '25H2'}


def windows_products(h):
    """MSRC product names a Windows host may appear under (most specific first)."""
    o = h['os']; cap = o.get('caption', ''); arch = o.get('arch', '').lower()
    try: build = int(o.get('build', '0'))
    except ValueError: build = 0
    core = o.get('installation', '').lower() == 'server core'
    m = re.search(r'Windows Server (\d{4}(?: R2)?)', cap)
    if m:
        base = 'Windows Server ' + m.group(1)
        names = [base + ' (Server Core installation)'] if core else [base]
        if m.group(1) == '2022' and build == 25398: names.insert(0, 'Windows Server 2022, 23H2 Edition (Server Core installation)')
        return names
    ver = WIN_BUILDS.get(build) or o.get('display_version', '')
    plat = 'ARM64-based Systems' if 'arm' in arch else 'x64-based Systems' if '64' in arch else '32-bit Systems'
    gen = '11' if build >= 22000 else '10'
    return ['Windows %s Version %s for %s' % (gen, ver, plat)] if ver else []


def msrc_parse(doc):
    """A CVRF document (JSON) -> compact {id, released, products: {name: [ids]}, vulns: [...]}."""
    ident = (((doc.get('DocumentTracking') or {}).get('Identification') or {}).get('ID') or {}).get('Value', '')
    products = {}
    for p in (doc.get('ProductTree') or {}).get('FullProductName') or []:
        if isinstance(p, dict) and p.get('ProductID') and p.get('Value'): products.setdefault(p['Value'], []).append(str(p['ProductID']))
    vulns = []
    for v in doc.get('Vulnerability') or []:
        cve = v.get('CVE') or ''
        if not cve.startswith('CVE-'): continue
        sev, exploited, cvss = {}, {}, {}
        for t in v.get('Threats') or []:
            desc = ((t.get('Description') or {}).get('Value') or '')
            for pid in t.get('ProductID') or ['*']:
                if t.get('Type') == 3: sev[str(pid)] = desc
                elif t.get('Type') == 1: exploited[str(pid)] = 'Exploited:Yes' in desc.replace(' ', '')
        vector = ''
        for c in v.get('CVSSScoreSets') or []:
            for pid in c.get('ProductID') or ['*']:
                if isinstance(c.get('BaseScore'), (int, float)): cvss[str(pid)] = float(c['BaseScore'])
            vector = vector or c.get('Vector') or ''
        fixes = []
        for r in v.get('Remediations') or []:
            if r.get('Type') != 2 or not r.get('FixedBuild'): continue
            kb = ((r.get('Description') or {}).get('Value') or '').strip()
            fixes.append(dict(kb=('KB' + kb) if kb.isdigit() else kb[:40], build=str(r['FixedBuild'])[:40], products=[str(x) for x in r.get('ProductID') or []],
                              url=r.get('URL') if isinstance(r.get('URL'), str) and r['URL'].startswith('https://') else ''))
        if fixes: vulns.append(dict(cve=cve, title=((v.get('Title') or {}).get('Value') or '')[:200], severity=sev, exploited=exploited, cvss=cvss, vector=vector, fixes=fixes))
    return dict(id=ident, products=products, vulns=vulns)


def msrc_load(cfg):
    """Fetch the newest msrc_months CVRF documents into compact cache files and return them parsed."""
    d = FEEDS / 'msrc'; d.mkdir(parents=True, exist_ok=True)
    listing = d / 'updates.json'
    if OFFLINE:
        docs = []
        for f in d.glob('20[0-9][0-9]-[A-Z][a-z][a-z].json'):
            try: docs.append((time.strptime(f.stem, '%Y-%b'), json.loads(f.read_text())))
            except (OSError, ValueError): pass
        if not docs: raise FileNotFoundError('No Microsoft documents in the imported offline bundle')
        return [x for _, x in sorted(docs, key=lambda x: x[0], reverse=True)][:cfg['msrc_months']]
    if not listing.exists() or time.time() - listing.stat().st_mtime > REFRESH['msrc']:
        atomic(listing, json.dumps(get_json(MSRC_UPDATES)), 0o600)
    items = [x for x in json.loads(listing.read_text()).get('value') or [] if isinstance(x, dict) and re.fullmatch(r'\d{4}-[A-Z][a-z]{2}', str(x.get('ID', '')))]
    items.sort(key=lambda x: x.get('InitialReleaseDate') or '', reverse=True)
    docs = []
    for it in items[:cfg['msrc_months']]:
        f = d / (it['ID'] + '.json'); stamp = it.get('CurrentReleaseDate') or ''
        cached = None
        try: cached = json.loads(f.read_text())
        except (OSError, ValueError): pass
        if not cached or cached.get('stamp') != stamp:
            url = it.get('CvrfUrl') or ('https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/' + it['ID'])
            if not url.startswith('https://api.msrc.microsoft.com/'): continue
            cached = dict(msrc_parse(get_json(url, timeout=120)), stamp=stamp); atomic(f, json.dumps(cached), 0o600)
        docs.append(cached)
    return docs


def match_windows(docs, h):
    o = h['os']; names = windows_products(h)
    host_build = '.'.join(x for x in (o.get('version', ''), o.get('ubr', '')) if x)
    if not names or V.build_tuple(host_build) is None or not o.get('ubr'):
        return None, 'Windows build or update level not reported yet'
    hb = V.build_tuple(host_build); found = []; product = None
    for doc in docs:
        pids = next((doc['products'][n] for n in names if n in doc['products']), None)
        if not pids: continue
        product = next(n for n in names if n in doc['products'])
        for v in doc['vulns']:
            fixes = [f for f in v['fixes'] if set(f['products']) & set(pids) and V.build_tuple(f['build']) and V.build_tuple(f['build'])[:3] == hb[:3]]
            if not fixes: continue
            fix = max(fixes, key=lambda f: V.build_tuple(f['build']))
            if hb >= V.build_tuple(fix['build']): continue
            pid = next((p for p in pids if p in v['cvss'] or p in v['severity']), pids[0])
            found.append(dict(cve=v['cve'], package=product, binaries=[], installed=host_build, fixed=fix['build'], kb=fix['kb'], kb_url=fix['url'],
                              source='msrc:' + doc['id'], advisory=doc['id'], confidence='confirmed', urgency='', words=v['severity'].get(pid) or v['severity'].get('*', ''),
                              vector=v['vector'], cvss=v['cvss'].get(pid) or v['cvss'].get('*'), exploited=v['exploited'].get(pid) or v['exploited'].get('*') or False,
                              summary=v['title'], published='', refs=['https://msrc.microsoft.com/update-guide/vulnerability/' + v['cve']], scheme='build', eol=False))
    if product is None: return None, 'No Microsoft security updates listed for ' + (names[0] if names else os_label(h))
    return found, product


# ---------------------------------------------------------------------------------------------- KEV, EPSS, NVD
def kev_load():
    f = FEEDS / 'kev.json'; err = None
    for url in KEV_URLS:
        try: download(url, f, max_age=REFRESH['kev'], limit=64 * 1024 * 1024); err = None; break
        except Exception as e: err = e
    if err and not f.exists(): raise err
    out = {}
    for v in json.loads(f.read_text()).get('vulnerabilities') or []:
        if isinstance(v, dict) and str(v.get('cveID', '')).startswith('CVE-'):
            out[v['cveID']] = dict(added=v.get('dateAdded', ''), due=v.get('dueDate', ''), ransomware=v.get('knownRansomwareCampaignUse') == 'Known',
                                   action=str(v.get('requiredAction', ''))[:300], name=str(v.get('vulnerabilityName', ''))[:200])
    return out


def epss_load(wanted):
    f = FEEDS / 'epss.csv.gz'
    download(EPSS_URL, f, max_age=REFRESH['epss'], limit=256 * 1024 * 1024)
    out = {}
    with gzip.open(f, 'rt', newline='') as g:
        for row in csv.reader(g):
            if len(row) >= 3 and row[0] in wanted:
                try: out[row[0]] = (float(row[1]), float(row[2]))
                except ValueError: pass
    return out


def nvd_fill(cves, cfg, budget_seconds=240):
    """CVSS and description from the NVD for CVEs that have no score, cached for 30 days. Throttled to the public
    rate limit (or the API key's)."""
    cache_f = FEEDS / 'nvd.json'
    try: cache = json.loads(cache_f.read_text())
    except (OSError, ValueError): cache = {}
    start = time.time(); pause = 0.7 if cfg['nvd_api_key'] else 6.5
    headers = {'apiKey': cfg['nvd_api_key']} if cfg['nvd_api_key'] else {}
    for cve in sorted(cves):
        c = cache.get(cve)
        if c and time.time() - c.get('at', 0) < 30 * 86400: continue
        if time.time() - start > budget_seconds: break
        try:
            d = get_json(NVD_URL + urllib.parse.quote(cve), headers, timeout=30)
            item = ((d.get('vulnerabilities') or [{}])[0] or {}).get('cve') or {}
            metrics = item.get('metrics') or {}; score = vector = None
            for k in ('cvssMetricV31', 'cvssMetricV30'):
                for m in metrics.get(k) or []:
                    if m.get('type') == 'Primary' or score is None:
                        score = (m.get('cvssData') or {}).get('baseScore'); vector = (m.get('cvssData') or {}).get('vectorString')
            desc = next((x.get('value') for x in item.get('descriptions') or [] if x.get('lang') == 'en'), '')
            cache[cve] = dict(at=time.time(), score=score, vector=vector, summary=(desc or '')[:600], published=(item.get('published') or '')[:10])
        except Exception as e:
            log('NVD lookup failed for', cve, type(e).__name__); break
        time.sleep(pause)
    atomic(cache_f, json.dumps(cache), 0o600)
    return cache


# ---------------------------------------------------------------------------------------------- Proxmox, Synology
def _read_json(path, default):
    try:
        d = json.loads(path.read_text()); return d if isinstance(d, type(default)) else default
    except (OSError, ValueError): return default


def proxmox_load(products=None):
    """The Proxmox advisories, refreshed from the Security Advisories threads at most every 12 hours. The first run reads
    every page of each thread; later runs only the last two pages, where new advisories appear."""
    d = FEEDS / 'proxmox'; cache_f = d / 'advisories.json'
    cache = _read_json(cache_f, {})
    if OFFLINE:
        if not cache_f.exists(): raise FileNotFoundError('No Proxmox advisories in the imported offline bundle')
        return cache
    pages = _read_json(d / 'pages.json', {})
    for key, (product, url) in sorted(A.PROXMOX_THREADS.items()):
        if products is not None and product not in products: continue
        first = d / (key + '-1.html')
        changed = download(url, first, max_age=REFRESH['proxmox'], limit=16 * 1024 * 1024)
        if not changed and str(key) in pages: continue
        page = first.read_text(errors='replace')
        last = A.proxmox_last_page(page, url); seen = pages.get(key, 0)
        found = A.proxmox_parse_page(page, product, url)
        for n in range(max(2, seen - 1 if seen else 2), last + 1):
            f = d / ('%s-%d.html' % (key, n))
            download(url + 'page-%d' % n, f, limit=16 * 1024 * 1024); time.sleep(1)
            found += A.proxmox_parse_page(f.read_text(errors='replace'), product, url)
        A.proxmox_merge(cache, found); pages[key] = last
    atomic(cache_f, json.dumps(cache), 0o600); atomic(d / 'pages.json', json.dumps(pages), 0o600)
    return cache


def synology_systems():
    """{name: firmware} of every NAS under Integrations > Synology. The collector's last read (every 5 minutes) wins
    over the version seen when the NAS was added."""
    systems = (_read_json(INTEGRATIONS / 'synology.json', {}).get('systems') or {})
    seen = _read_json(OPS / 'synology-systems.json', {}).get('systems') or {}
    out = {}
    for name, v in systems.items():
        if not isinstance(v, dict) or not re.fullmatch(r'[A-Z0-9][A-Z0-9-]{0,62}', name): continue
        fw = ((seen.get(name) or {}).get('firmware') if isinstance(seen.get(name), dict) else None) or (v.get('info') or {}).get('firmware') or ''
        out[name] = dict(firmware=str(fw)[:80], model=str((seen.get(name) or {}).get('model') or (v.get('info') or {}).get('model') or '')[:80])
    return out


def synology_load():
    """Synology advisories: the RSS list every 12 hours, then each advisory page that is new or changed (a bounded
    number per run, so the first fill is spread over a few runs)."""
    d = FEEDS / 'synology'; cache_f = d / 'advisories.json'
    cache = _read_json(cache_f, {})
    if OFFLINE:
        if not cache_f.exists(): raise FileNotFoundError('No Synology advisories in the imported offline bundle')
        return cache
    rss = d / 'rss.xml'
    download(A.SYNOLOGY_RSS, rss, max_age=REFRESH['synology'], limit=16 * 1024 * 1024)
    items = A.synology_rss(rss.read_text(errors='replace')); fetched = 0
    for it in items:
        old = cache.get(it['id'])
        if old and old.get('updated') == it['updated'] and old.get('rows') is not None: continue
        if fetched >= SYNOLOGY_PAGES_PER_RUN: break
        try:
            req = urllib.request.Request(it['url'], headers={'User-Agent': USER_AGENT, 'Accept': 'text/html'})
            with OPENER.open(req, timeout=60) as r: page = r.read(8 * 1024 * 1024).decode('utf-8', 'replace')
        except Exception as e:
            log('Synology advisory', it['id'], 'not read:', type(e).__name__); break
        fetched += 1; p = A.synology_parse_page(page)
        cache[it['id']] = dict(it, rows=p['rows'], vectors=p['vectors'], severity=p['severity'], published=A.rfc822_date(it['updated']),
                               cves=sorted(set(it['cves']) | set(p['vectors']))[:60])
        time.sleep(1)
    atomic(cache_f, json.dumps(cache), 0o600)
    return cache


# ---------------------------------------------------------------------------------------------- container images
def docker_hosts():
    return sorted(h for h in ((_read_json(INTEGRATIONS / 'docker.json', {}).get('hosts') or {})) if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,62}', h))


def containers_state():
    return _read_json(STATE / 'containers.json', {})


def containers_scan(agents, now, call=None, force=False):
    """Read new container images on the Docker hosts that are due. Returns the stored state."""
    state = containers_state(); hosts = [h for h in docker_hosts() if agents.get(h) == 'linux']
    for host in [h for h in list((state.get('hosts') or {})) if h not in hosts]: del state['hosts'][host]
    for host in C.due(state, hosts, now, force):
        try:
            res = C.scan_host(host, set(state.get('images') or {}), call or C.broker)
            C.update(state, host, res, now)
            log('Container images on %s: %d containers, %d image(s) read, %d pending' % (host, len(res['containers']), len(res['images']), len(res['pending'])))
        except Exception as e:
            h = state.setdefault('hosts', {}).setdefault(host, {})
            h.update(scanned=now, error=str(e)[:240]); log('Container images on', host, 'not read:', h['error'])
    atomic(STATE / 'containers.json', json.dumps(state), 0o600)
    return state


def image_records(state):
    """[(docker host, image id, containers, pseudo host record or None, reason)] for OSV matching."""
    out = []
    for host, iid, cs, im in C.image_hosts(state):
        if not im: out.append((host, iid, cs, None, 'Not read yet')); continue
        if im.get('error'): out.append((host, iid, cs, None, im['error'])); continue
        if im.get('manager') == 'rpm': out.append((host, iid, cs, None, 'rpm-based images are not read yet')); continue
        if im.get('manager') not in ('dpkg', 'apk'): out.append((host, iid, cs, None, 'No package database in the image')); continue
        pk = [(b, sv, '', sn, sv, '') for sn, sv, bins in im['packages'] for b in (bins or [sn])]
        rec = dict(host=host, kind='linux', manager=im['manager'], os=C.os_record(im), packages=pk)
        out.append((host, iid, cs, rec, ''))
    return out


# ---------------------------------------------------------------------------------------------- findings store
def vuln_db():
    STATE.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(STATE / 'vuln.db')
    con.executescript('''CREATE TABLE IF NOT EXISTS findings(host TEXT, cve TEXT, package TEXT, installed TEXT, fixed TEXT, source TEXT, confidence TEXT,
                         first_seen REAL, last_seen REAL, resolved_at REAL, notified INTEGER DEFAULT 0, kev_notified INTEGER DEFAULT 0,
                         PRIMARY KEY(host, cve, package));
                         CREATE INDEX IF NOT EXISTS findings_open ON findings(resolved_at);''')
    return con


def rank(f, kev, epss):
    """Risk level and the reasons for it: known exploitation first, then severity, raised one step by a high EPSS."""
    score = f.get('cvss')
    if score is None and f.get('vector'): score = cvss3(f['vector'])
    base = level_of(score) or WORDS.get((f.get('words') or '').lower()) or WORDS.get((f.get('urgency') or '').lower()) or 'medium'
    why = []; lvl = base
    k = kev.get(f['cve'])
    if k or f.get('exploited'):
        lvl = 'critical'; why.append('Known exploited' + (' (CISA KEV, due ' + k['due'] + ')' if k and k.get('due') else ' (Microsoft)'))
    e = epss.get(f['cve'])
    if e and e[0] >= 0.1 and lvl != 'critical':
        lvl = LEVELS[min(LEVELS.index(lvl) + 1, 4)]; why.append('EPSS %.0f%%' % (e[0] * 100))
    if score is not None: why.append('CVSS %.1f' % score)
    elif base: why.append('Vendor rating ' + base)
    return lvl, score, why


def remediation(f, host):
    if f.get('image'):
        im = f['image']; names = ', '.join(c['name'] for c in im['containers'][:8]) + (' and more' if len(im['containers']) > 8 else '')
        projects = sorted({c['project'] for c in im['containers'] if c.get('project')})
        how = ('with docker compose pull and docker compose up -d in the folder of the Compose project ' + ', '.join(projects[:3])) if projects else 'with docker pull, then remove and create them again'
        if not f.get('fixed'):
            return dict(kind='image', text='No fixed %s package for this image\'s release yet. Watch the advisory, or move to an image based on a newer release. Used by %s on %s.' % (f['package_name'], names, host))
        return dict(kind='image', text='Use a newer %s image whose %s is %s or later (a new tag or a rebuilt image), then recreate %s on %s %s. '
                    'HyperX RMM does not pull images or restart containers.' % (im['ref'], f['package_name'], f['fixed'], names, host, how))
    if f['scheme'] == 'synology':
        if not f.get('fixed'): return dict(kind='none', text='Synology has no fixed DSM release for this yet. Apply the mitigation in the advisory.')
        return dict(kind='nas', text='Update DSM to %s or later in DSM: Control Panel > Update & Restore. HyperX RMM does not update DSM.' % f['fixed'], url=(f.get('refs') or [''])[0])
    if f['scheme'] == 'build':
        return dict(kind='windows-update', text=('Install %s or a later cumulative update' % f['kb']) + ' through Patch management, then restart.',
                    kb=f.get('kb'), url=f.get('kb_url') or '')
    if not f.get('fixed'):
        return dict(kind='none', text='No fixed package yet' + (' (the release is end of life for this package)' if f.get('eol') else '') +
                    '. Watch the advisory, or apply a mitigation.')
    pk = ' '.join(f['binaries'][:20])
    cmd = ('apt-get update && apt-get install --only-upgrade ' + pk) if f['scheme'] == 'dpkg' else ('dnf upgrade --refresh ' + pk)
    return dict(kind='package', text='Update %s to %s or later through Patch management.' % (f['package'], f['fixed']), command=cmd)


def scope_of(source):
    """Which check a finding comes from: the device's own inventory, one of its container images, or a Synology NAS."""
    return 'image' if source.startswith('image:') else 'nas' if source.startswith('synology:') else 'proxmox' if source.startswith('proxmox:') else 'agent'


def run_match(cfg, hosts, now, scopes=None, images=None, nas=None):
    """images: image_records() of the Docker hosts; nas: synology_systems(). scopes, when given, receives the
    (host, scope) pairs that were checked this run, so findings of a check that did not run stay open."""
    status = {}; scopes = scopes if scopes is not None else set()

    def feed(name, fn):
        try:
            v = fn(); status[name] = dict(ok=True, checked=now); return v
        except Exception as e:
            status[name] = dict(ok=False, checked=now, error=(type(e).__name__ + ': ' + str(e))[:240]); log('Feed', name, 'failed:', status[name]['error']); return None

    results = {}; coverage = {}
    linux = [h for h in hosts if h['kind'] == 'linux']; windows = [h for h in hosts if h['kind'] == 'windows']
    image_recs = [r for r in images or [] if r[3]] if cfg['feeds'].get('docker') else []
    if cfg['feeds']['osv'] and (linux or image_recs):
        con = osv_db(); groups = {}
        for h in linux + [r[3] for r in image_recs]:
            eco, _ = ecosystem(h)
            if eco:
                for src in osv_sources(eco): groups.setdefault(src, set()).add(eco)
        ok_ecos = set(); failed = set()
        for (src, prefixes), ecos in sorted(groups.items()):
            def load(src=src, prefixes=prefixes, ecos=ecos):
                path = FEEDS / 'osv' / src.replace('/', '_').replace(':', '_')
                download(OSV_BUCKET + urllib.parse.quote(src), path, max_age=REFRESH['osv'])
                return osv_index(con, src, path, ecos, prefixes)
            if feed('osv:' + src.split('/')[0], load) is not None: ok_ecos |= ecos
            else: failed |= ecos
        ok_ecos -= failed   # an ecosystem read from two downloads needs both
        for h in linux:
            eco, _ = ecosystem(h)
            if eco and eco not in ok_ecos: coverage[h['host']] = 'Feed for ' + eco + ' unavailable'; continue
            found, note = match_linux(con, h, cfg)
            if found is None: coverage[h['host']] = note
            else: results[h['host']] = found; coverage[h['host']] = 'OSV ' + note; scopes.add((h['host'], 'agent'))
        images_ok = {}; IMAGE_NOTES.clear()
        for host, iid, cs, rec, _ in image_recs:
            eco, _ = ecosystem(rec)
            if not eco: continue
            if eco not in ok_ecos: IMAGE_NOTES[(host, iid)] = 'Feed for ' + eco + ' unavailable'; continue
            found, _ = match_linux(con, rec, cfg)
            if found is None: continue
            ref = C.label(cs, iid)
            for f in found:
                f.update(package_name=f['package'], package=f['package'] + ' in ' + ref, source='image:' + f['source'], binaries=[],
                         image=dict(ref=ref, id=iid, containers=[dict(name=c['name'], state=c['state'], project=c['project']) for c in cs][:20], os=eco))
            images_ok.setdefault(host, []).extend(found)
        for host in {r[0] for r in images or []} if cfg['feeds'].get('docker') else ():
            results.setdefault(host, []).extend(images_ok.get(host, []))
            # Stale image findings resolve only when every image of the host could be checked against its feed.
            if all(r[3] is None or ecosystem(r[3])[0] is None or ecosystem(r[3])[0] in ok_ecos for r in images if r[0] == host): scopes.add((host, 'image'))
        con.close()
    if cfg['feeds']['msrc'] and windows:
        docs = feed('msrc', lambda: msrc_load(cfg))
        for h in windows:
            if docs is None: coverage[h['host']] = 'Microsoft feed unavailable'; continue
            found, note = match_windows(docs, h)
            if found is None: coverage[h['host']] = note
            else: results[h['host']] = found; coverage[h['host']] = 'MSRC ' + note; scopes.add((h['host'], 'agent'))
    prox = [h for h in linux if A.proxmox_host(h)]
    if cfg['feeds'].get('proxmox') and prox:
        products = {h['os'].get('product') for h in prox}
        adv = feed('proxmox', lambda: proxmox_load(products))
        for h in prox:
            if adv is None: coverage[h['host']] = (coverage.get(h['host'], '') + '; Proxmox advisories unavailable').lstrip('; '); continue
            found = A.match_proxmox(adv, h)
            have = {(f['cve'], f['package']) for f in results.get(h['host'], [])}
            results.setdefault(h['host'], []).extend(f for f in found if (f['cve'], f['package']) not in have)
            scopes.add((h['host'], 'proxmox')); coverage[h['host']] = (coverage.get(h['host'], '') + ' + Proxmox advisories').lstrip(' +')
    if cfg['feeds'].get('synology') and nas:
        adv = feed('synology', synology_load)
        for name, info in sorted(nas.items()):
            if adv is None: coverage[name] = 'Synology advisories unavailable'; continue
            found = A.match_synology(adv, name, info.get('firmware', ''))
            if found is None: coverage[name] = 'DSM version not read yet (Integrations > Synology)'; continue
            results.setdefault(name, []).extend(found); scopes.add((name, 'nas')); coverage[name] = 'Synology advisories: ' + info['firmware']
    cves = {f['cve'] for fs in results.values() for f in fs}
    kev = (feed('kev', kev_load) or {}) if cfg['feeds']['kev'] else {}
    epss = (feed('epss', lambda: epss_load(cves)) or {}) if cfg['feeds']['epss'] and cves else {}
    nvd = {}
    if cfg['feeds']['nvd']:
        missing = {f['cve'] for fs in results.values() for f in fs if f.get('cvss') is None and not f.get('vector') and f['cve'].startswith('CVE-')}
        nvd = feed('nvd', lambda: nvd_fill(missing, cfg)) or {}
    for fs in results.values():
        for f in fs:
            n = nvd.get(f['cve']) or {}
            if f.get('cvss') is None and not f.get('vector') and n.get('score') is not None: f['cvss'] = float(n['score']); f['vector'] = n.get('vector') or ''
            if not f.get('summary') and n.get('summary'): f['summary'] = n['summary']
            if not f.get('published') and n.get('published'): f['published'] = n['published']
    return results, coverage, status, kev, epss


def record(con, results, evaluated, now):
    """Store this run's findings. A finding that is no longer found on a host evaluated this run is resolved."""
    current = set()
    for host, fs in results.items():
        for f in fs:
            key = (host, f['cve'], f['package']); current.add(key)
            row = con.execute('SELECT first_seen, resolved_at FROM findings WHERE host=? AND cve=? AND package=?', key).fetchone()
            if row is None or row[1] is not None:
                con.execute('INSERT OR REPLACE INTO findings(host,cve,package,installed,fixed,source,confidence,first_seen,last_seen,resolved_at,notified,kev_notified) VALUES(?,?,?,?,?,?,?,?,?,NULL,0,0)',
                            key + (f['installed'], f.get('fixed') or '', f['source'], f['confidence'], now, now))
            else:
                con.execute('UPDATE findings SET installed=?, fixed=?, source=?, last_seen=? WHERE host=? AND cve=? AND package=?', (f['installed'], f.get('fixed') or '', f['source'], now) + key)
    for host, cve, package, source in con.execute('SELECT host,cve,package,source FROM findings WHERE resolved_at IS NULL').fetchall():
        if (host in evaluated or (host, scope_of(source or '')) in evaluated) and (host, cve, package) not in current:
            con.execute('UPDATE findings SET resolved_at=? WHERE host=? AND cve=? AND package=?', (now, host, cve, package))
    con.commit()


def notify(con, rows, cfg, now, send=None):
    """One message for findings that are new (or newly known exploited) at or above the alert level."""
    if cfg['notify'] == 'off': return None
    floor = LEVELS.index(cfg['notify']); fresh = []
    for c in rows:
        # Findings without a fix are listed on the page but only alert when the CVE is known to be exploited.
        if LEVELS.index(c['level']) < floor or (c['no_fix'] and not c['kev'] and not c.get('exploited')): continue
        for h in c['hosts']:
            if h.get('accepted'): continue  # an administrator accepted this risk until a date
            if (h.get('exposure') or {}).get('state') == 'mitigated': continue  # the vendor's mitigation is in place (detection template)
            st = con.execute('SELECT notified, kev_notified FROM findings WHERE host=? AND cve=? AND package=?', (h['host'], c['cve'], h['package'])).fetchone()
            if not st: continue
            if not st[0] or (c['kev'] and not st[1]): fresh.append((c, h))
    if not fresh: return None
    by = {}
    for c, h in fresh: by.setdefault(c['cve'], (c, []))[1].append(h['host'])
    crit = any(c['level'] == 'critical' for c, _ in by.values())
    hosts = sorted({h for _, hs in by.values() for h in hs})
    subject = 'HyperX RMM: %d new vulnerabilit%s on %d device%s' % (len(by), 'y' if len(by) == 1 else 'ies', len(hosts), '' if len(hosts) == 1 else 's')
    lines = []
    for c, hs in sorted(by.values(), key=lambda x: (-LEVELS.index(x[0]['level']), x[0]['cve']))[:25]:
        lines.append('%s [%s] %s' % (c['cve'], c['level'].upper(), '; '.join(c['why'])))
        lines.append('  %s on %s' % (c['package'], ', '.join(sorted(set(hs))[:10]) + (' and more' if len(set(hs)) > 10 else '')))
        lines.append('  Proposed fix: ' + c['fix']['text'])
    if len(by) > 25: lines.append('... and %d more. See Security › Vulnerabilities.' % (len(by) - 25))
    lines += ['', 'Nothing has been changed on any device. Review and approve fixes in HyperX RMM under Security › Vulnerabilities and Patch management.']
    if send is None:
        import hxnotify
        send = hxnotify.send
    try: outcome = send(subject, '\n'.join(lines), severity='critical' if crit else 'warning')
    except TypeError: outcome = send(subject, '\n'.join(lines))
    for c, h in fresh:
        con.execute('UPDATE findings SET notified=1, kev_notified=? WHERE host=? AND cve=? AND package=?', (1 if c['kev'] else 0, h['host'], c['cve'], h['package']))
    con.commit(); return outcome


def webhooks(con, rows, now, emit=None):
    """finding.opened for findings first seen in this run, finding.resolved for those closed in it (hxwebhooks).
    Independent of the notification setting; never raises."""
    try:
        if emit is None:
            import hxwebhooks
            emit = hxwebhooks.emit
        n = 0
        for c in rows:
            for h in c['hosts']:
                if h.get('first_seen') != now or n >= 500: continue
                n += 1
                emit('finding.opened', dict(cve=c['cve'], level=c['level'], cvss=c.get('cvss'), kev=bool(c.get('kev')), exploited=bool(c.get('exploited')),
                                            epss=c.get('epss'), summary=(c.get('summary') or '')[:500], device=h['host'], package=h['package'],
                                            installed=h.get('installed'), fixed=h.get('fixed'), fix=(h.get('fix') or {}).get('text'), due=h.get('due'),
                                            accepted=bool(h.get('accepted'))), [h['host']], now)
        for host, cve, package in con.execute('SELECT host,cve,package FROM findings WHERE resolved_at=? LIMIT 500', (now,)).fetchall():
            emit('finding.resolved', dict(cve=cve, device=host, package=package, resolved_at=now), [host], now)
    except Exception as e:
        log('Finding webhooks not queued:', type(e).__name__)


FEED_STALE = 86400   # a feed with no successful read for a day is stale


def feed_health(status, previous, now, send=None):
    """HX VULN FEEDS 1.1: carry each feed's last successful read across runs, mark a feed stale after a day without
    one, and send one warning when a feed becomes stale (and nothing more until it has read again). Changes status in
    place; returns the notification outcome or None."""
    prev = (previous or {}).get('feeds') or {}
    newly = []
    for name, st in status.items():
        old = prev.get(name) or {}
        ok = bool(st.get('ok'))
        st['last_ok'] = now if ok else old.get('last_ok')
        st['first_failed'] = None if ok else (old.get('first_failed') if old and not old.get('ok') and old.get('first_failed') else now)
        st['stale'] = not ok and now - (st['last_ok'] or st['first_failed']) >= FEED_STALE
        st['stale_notified'] = bool(st['stale'] and old.get('stale_notified'))
        if st['stale'] and not st['stale_notified']:
            newly.append(name); st['stale_notified'] = True
    if not newly:
        return None
    lines = ['%s: %s, last good read %s' % (n, status[n].get('error') or 'failed',
             time.strftime('%Y-%m-%d %H:%M', time.localtime(status[n]['last_ok'])) if status[n]['last_ok'] else 'never') for n in sorted(newly)]
    lines += ['', 'Findings from these feeds are not current: new CVEs are not found and fixed ones are not closed. Check the '
              "server's internet access, or the feed under Integrations › Vulnerability feeds."]
    if send is None:
        import hxnotify
        send = hxnotify.send
    try: return send('HyperX RMM: %d vulnerability feed%s not updated for a day' % (len(newly), '' if len(newly) == 1 else 's'),
                     '\n'.join(lines), severity='warning')
    except Exception as e: return 'failed: ' + type(e).__name__


def overdue_reminder(data, cfg, now, send=None, path=None):
    """At most once a day: one message listing findings past their fix-by date, so they do not go quiet after the first alert."""
    if cfg['notify'] == 'off': return None
    path = path or (STATE / 'reminder.json')
    try: last = json.loads(path.read_text()).get('sent', 0)
    except (OSError, ValueError): last = 0
    if now - last < 23 * 3600: return None
    late = [(c, h) for c in data['cves'] for h in c['hosts'] if h.get('overdue')]
    if not late: return None
    late.sort(key=lambda x: (x[1]['due'], -LEVELS.index(x[0]['level'])))
    hosts = sorted({h['host'] for _, h in late})
    subject = 'HyperX RMM: %d vulnerabilit%s past the fix-by date on %d device%s' % (len(late), 'y' if len(late) == 1 else 'ies', len(hosts), '' if len(hosts) == 1 else 's')
    lines = ['%s [%s] %s on %s: due %s. %s' % (c['cve'], c['level'].upper(), h['package'], h['host'], time.strftime('%Y-%m-%d', time.localtime(h['due'])), h['fix']['text']) for c, h in late[:30]]
    if len(late) > 30: lines.append('... and %d more. See Security › Vulnerabilities (Status: Overdue).' % (len(late) - 30))
    lines += ['', 'Nothing has been changed on any device. Approve the fixes in Patch management, or record an accepted risk with a reason and an end date.']
    if send is None:
        import hxnotify
        send = hxnotify.send
    try: outcome = send(subject, '\n'.join(lines), severity='warning')
    except TypeError: outcome = send(subject, '\n'.join(lines))
    atomic(path, json.dumps(dict(sent=now, count=len(late))), 0o600)
    return outcome


def protected(name):
    try:
        import hxsettings
        return hxsettings.protected(name) is True
    except Exception: return False


def host_facts(host):
    """Configuration facts the agent reported (HX CONFIG CHECKS), or None."""
    try:
        import protocol as p
        r = p.report(host, 'config')
        return r.get('facts') if isinstance(r, dict) and isinstance(r.get('facts'), dict) else None
    except Exception: return None


def exposure(cve, kind, facts):
    try:
        import hxchecks
        return hxchecks.exposure(cve, kind, facts)
    except Exception: return None


# ---------------------------------------------------------------------------------------------- device risk
RISK_WEIGHT = {'critical': 10.0, 'high': 5.0, 'medium': 2.0, 'low': 0.5, 'none': 0.0}
RISK_SCALE = 50.0  # raw points at which a device reaches 63 of 100: about five critical findings with a fix


def risk_band(score):
    return 'critical' if score >= 70 else 'high' if score >= 40 else 'medium' if score >= 15 else 'low' if score > 0 else 'none'


def device_risk(rows, kinds=None):
    """Risk of each device from its open findings (accepted risks left out), so devices can be ranked.

    Each finding counts by its risk level (critical 10, high 5, medium 2, low 0.5), doubled when the CVE is known to be
    exploited, half again when a configuration check shows the device is exposed (halved when it shows a mitigation),
    and half again when it is past its fix-by date. The sum becomes a score from 0 to 100 that rises quickly for the
    first findings and flattens out, so one device with 200 medium findings does not hide one with three exploited
    critical ones. Returns {host: {...}} with the counts the page shows and the reasons, worst first."""
    kinds = kinds or {}
    out = {}
    for c in rows:
        for h in c['hosts']:
            if h['accepted']: continue
            p = out.get(h['host'])
            if p is None:
                p = out[h['host']] = dict(open=0, critical=0, high=0, medium=0, low=0, kev=0, no_fix=0, fixable=0, overdue=0, exposed=0,
                                          kind=h.get('kind') or kinds.get(h['host'], ''), raw=0.0, top=[])
            lvl = c['level']; exploited = bool(c['kev'] or c['exploited'])
            state = (h.get('exposure') or {}).get('state')
            w = RISK_WEIGHT.get(lvl, 2.0) * (2 if exploited else 1)
            if state == 'exposed': w *= 1.5
            elif state == 'mitigated': w *= 0.5
            if h.get('overdue'): w *= 1.5
            p['raw'] += w; p['open'] += 1
            p[lvl if lvl in ('critical', 'high', 'medium') else 'low'] += 1
            p['kev'] += exploited; p['no_fix'] += bool(c['no_fix']); p['fixable'] += not c['no_fix']
            p['overdue'] += bool(h.get('overdue')); p['exposed'] += state == 'exposed'
            p['top'].append((w, c['cve']))
    for p in out.values():
        score = int(round(100 * (1 - math.exp(-p['raw'] / RISK_SCALE))))
        if p['raw'] > 0: score = max(score, 1)
        p['score'] = score; p['risk'] = risk_band(score); p['raw'] = round(p['raw'], 1)
        p['top'] = [cve for w, cve in sorted(p['top'], key=lambda t: (-t[0], t[1]))[:3]]
        why = []
        if p['kev']: why.append('%d known exploited' % p['kev'])
        if p['exposed']: why.append('%d exposed by its configuration' % p['exposed'])
        if p['overdue']: why.append('%d past the fix-by date' % p['overdue'])
        if p['critical']: why.append('%d critical' % p['critical'])
        if p['high']: why.append('%d high' % p['high'])
        if not why: why.append('%d open' % p['open'])
        p['why'] = why
    return out


def snapshot(con, results, coverage, status, kev, epss, hosts, cfg, now, accepted=None, images=None, nas=None, bundle=None, facts=None):
    accepted, expired = accepted if accepted is not None else exceptions(now)
    facts = facts if facts is not None else {h['host']: host_facts(h['host']) for h in hosts}
    sla = cfg.get('sla') or DEFAULTS['sla']
    meta = {}
    for host, fs in results.items():
        for f in fs: meta.setdefault((host, f['cve'], f['package']), f)
    cves = {}
    kinds = {h['host']: h['kind'] for h in hosts}
    for host, cve, package, installed, fixed, source, conf, first, last in con.execute(
            'SELECT host,cve,package,installed,fixed,source,confidence,first_seen,last_seen FROM findings WHERE resolved_at IS NULL'):
        f = meta.get((host, cve, package))
        if f is None: continue  # host not evaluated this run (offline, no inventory): kept open in the store, not shown as current
        c = cves.get(cve)
        if c is None:
            lvl, score, why = rank(f, kev, epss)
            c = cves[cve] = dict(cve=cve, level=lvl, cvss=score, vector=f.get('vector') or '', why=why, summary=f.get('summary') or '', published=f.get('published') or '',
                                 kev=kev.get(cve), exploited=bool(f.get('exploited')), epss=(epss.get(cve) or (None, None))[0], epss_percentile=(epss.get(cve) or (None, None))[1], package=package,
                                 refs=(f.get('refs') or [])[:6], fix=remediation(f, host), no_fix=not f.get('fixed'), hosts=[], first_seen=first)
        c['first_seen'] = min(c['first_seen'], first)
        acc = accepted.get((cve, host)) or accepted.get((cve, '*'))
        due = None if fixed in (None, '') and not (kev.get(cve) or f.get('exploited')) else due_date(first, c['level'], kev.get(cve), sla)
        c['hosts'].append(dict(host=host, kind='nas' if f['scheme'] == 'synology' else kinds.get(host, ''), image=f.get('image'), vendor=f.get('vendor', ''), package=package, binaries=f.get('binaries') or [], installed=installed, fixed=fixed or None,
                               confidence=conf, first_seen=first, advisory=f.get('advisory', ''), protected=protected(host), fix=remediation(f, host),
                               accepted=acc, due=due, overdue=bool(due and due < now and not acc), exposure=exposure(cve, kinds.get(host, ''), facts.get(host))))
    for c in cves.values():
        live = [h for h in c['hosts'] if not h['accepted']]
        c['accepted'] = not live
        dues = [h['due'] for h in live if h['due']]
        c['due'] = min(dues) if dues else None
        c['overdue'] = any(h['overdue'] for h in live)
    rows = sorted(cves.values(), key=lambda c: (c['accepted'], -LEVELS.index(c['level']), c['no_fix'], not (c['kev'] or c['exploited']), -(c['epss'] or 0), -(c['cvss'] or 0), c['cve']))
    open_rows = [c for c in rows if not c['accepted']]
    per_host = device_risk(rows, kinds)
    month = now - 30 * 86400
    resolved = con.execute('SELECT host,cve,package,first_seen,resolved_at FROM findings WHERE resolved_at>=? ORDER BY resolved_at DESC LIMIT 200', (month,)).fetchall()
    durations = [r[4] - r[3] for r in resolved if r[4] and r[3]]
    o = open_rows
    summary = dict(cves=len(o), findings=sum(sum(not h['accepted'] for h in c['hosts']) for c in o), critical=sum(c['level'] == 'critical' for c in o), high=sum(c['level'] == 'high' for c in o),
                   medium=sum(c['level'] == 'medium' for c in o), low=sum(c['level'] in ('low', 'none') for c in o), kev=sum(bool(c['kev']) for c in o),
                   no_fix=sum(c['no_fix'] for c in o), fixable=sum(not c['no_fix'] for c in o),
                   fixable_critical=sum(c['level'] == 'critical' and not c['no_fix'] for c in o), fixable_high=sum(c['level'] == 'high' and not c['no_fix'] for c in o),
                   overdue=sum(c['overdue'] for c in o), overdue_findings=sum(h['overdue'] for c in o for h in c['hosts']),
                   accepted=sum(h['accepted'] is not None for c in rows for h in c['hosts']),
                   hosts_affected=len(per_host), hosts_high_risk=sum(p['risk'] in ('critical', 'high') for p in per_host.values()), resolved_30d=len(resolved),
                   mttr_days=round(sum(durations) / len(durations) / 86400, 1) if durations else None)
    data = dict(schema=1, version=VERSION, sampled=now, enabled=True, settings=dict(feeds=cfg['feeds'], notify=cfg['notify'], msrc_months=cfg['msrc_months'], sla=sla),
                exceptions=sorted(accepted.values(), key=lambda e: e['until']), exceptions_expired=expired,
                feeds=status, summary=summary, cves=rows[:3000], truncated=len(rows) > 3000, hosts=per_host, coverage=coverage,
                resolved=[dict(host=r[0], cve=r[1], package=r[2], first_seen=r[3], resolved_at=r[4]) for r in resolved[:50]], attribution=ATTRIBUTION,
                containers=images_view(images, results) if images is not None else None, nas=nas_view(nas, results) if nas is not None else None,
                offline=bool(cfg.get('offline')), bundle=bundle)
    atomic(OPS / 'vulnerabilities.json', json.dumps(data, allow_nan=False))
    return data


IMAGE_NOTES = {}  # (docker host, image id) -> why the image was not checked this run (its feed failed)


def images_view(images, results):
    """One row per image on each Docker host for the page: what was checked, and why not when it was not."""
    count = {}
    for host, fs in results.items():
        for f in fs:
            if f.get('image'): count[(host, f['image']['id'])] = count.get((host, f['image']['id']), set()) | {f['cve']}
    rows = []
    for host, iid, cs, rec, why in images:
        eco = ecosystem(rec)[0] if rec else None
        rows.append(dict(host=host, image=C.label(cs, iid), id=iid[:19], containers=[c['name'] for c in cs][:20], running=sum(c['state'] == 'running' for c in cs),
                         os=eco or (rec and os_label(dict(rec, kind='linux'))) or '', checked=bool(eco) and not why and (host, iid) not in IMAGE_NOTES,
                         reason=why or IMAGE_NOTES.get((host, iid)) or ('' if eco else (os_label(dict(rec, kind='linux')) + ' is not covered by OSV.dev' if rec else '')),
                         cves=len(count.get((host, iid), ()))))
    return rows[:500]


def nas_view(nas, results):
    return [dict(name=n, model=i.get('model', ''), firmware=i.get('firmware', ''), cves=len({f['cve'] for f in results.get(n, []) if f.get('scheme') == 'synology'})) for n, i in sorted(nas.items())]


# ---------------------------------------------------------------------------------------------- entry points
def inventory(now=None):
    now = now or time.time()
    agents, hosts = read_inventories(); rows = write_inventory(agents, hosts, now)
    log('Inventory: %d of %d enrolled devices reported software (%d packages)' % (len(hosts), len(agents), sum(len(h['packages']) for h in hosts)))
    return agents, hosts, rows


def run(now=None, force_images=False):
    global OFFLINE
    now = now or time.time(); cfg = settings(); OFFLINE = cfg['offline']
    STATE.mkdir(parents=True, exist_ok=True)
    with open(STATE / 'run.lock', 'w') as lock:
        try: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError: log('Another run is in progress'); return
        agents, hosts, _ = inventory(now)
        if not cfg['enabled']:
            atomic(OPS / 'vulnerabilities.json', json.dumps(dict(schema=1, version=VERSION, sampled=now, enabled=False, attribution=ATTRIBUTION)))
            log('Vulnerability Intelligence is off (Integrations > Vulnerability feeds)'); return
        images = None
        if cfg['feeds']['docker'] and docker_hosts():
            try: images = image_records(containers_scan(agents, now, force=force_images))
            except Exception as e: log('Container image scan failed:', type(e).__name__, str(e)[:200])
        nas = synology_systems() if cfg['feeds']['synology'] else {}
        scopes = set()
        results, coverage, status, kev, epss = run_match(cfg, hosts, now, scopes, images, nas)
        try: previous = json.loads((FEEDS / 'status.json').read_text())
        except (OSError, ValueError): previous = {}
        stale = feed_health(status, previous, now)
        con = vuln_db(); record(con, results, scopes, now)
        import hxbundle
        data = snapshot(con, results, coverage, status, kev, epss, hosts, cfg, now, images=images, nas=nas or None,
                        bundle=hxbundle.imported(FEEDS) if cfg['offline'] else None)
        outcome = notify(con, data['cves'], cfg, now)
        webhooks(con, data['cves'], now)
        try: reminder = overdue_reminder(data, cfg, now)
        except Exception as e: reminder = 'failed: ' + str(e)[:200]
        if reminder: outcome = (outcome + '; ' if outcome else '') + 'overdue reminder: ' + str(reminder)
        if stale: outcome = (outcome + '; ' if outcome else '') + 'stale feeds: ' + str(stale)
        con.close()
        atomic(FEEDS / 'status.json', json.dumps(dict(checked=now, feeds=status, notified=outcome, offline=cfg['offline'])), 0o600)
        s = data['summary']
        log('Vulnerabilities: %d CVEs on %d devices (%d critical, %d high, %d known exploited)%s' % (s['cves'], s['hosts_affected'], s['critical'], s['high'], s['kev'],
            '; notification: ' + outcome if outcome else ''))


# ---------------------------------------------------------------------------------------------- offline bundles
def bundle_request(now=None):
    """What an air-gapped server needs in a bundle: the feeds that are on and the OSV releases in use (devices and
    container images). Holds no device names, package lists or findings."""
    now = now or time.time(); cfg = settings()
    agents, hosts = read_inventories()
    ecos = {ecosystem(h)[0] for h in hosts if h['kind'] == 'linux'}
    for r in image_records(containers_state()):
        if r[3]: ecos.add(ecosystem(r[3])[0])
    return dict(format='hyperx-rmm-vuln-request', schema=1, created=now, osv=sorted(e for e in ecos if e) if cfg['feeds']['osv'] else [],
                msrc_months=cfg['msrc_months'] if cfg['feeds']['msrc'] else 0, kev=cfg['feeds']['kev'], epss=cfg['feeds']['epss'],
                proxmox=cfg['feeds']['proxmox'], synology=cfg['feeds']['synology'])


OSV_ECOSYSTEM = re.compile(r'(?:Debian:\d{1,2}|Ubuntu:\d\d\.\d\d(?::LTS)?|Rocky Linux:\d{1,2}|AlmaLinux:\d{1,2}|Alpine:v\d+\.\d+|'
                           r'Red Hat:enterprise_linux:\d{1,2}|openSUSE:Leap \d{1,2}\.\d{1,2}|openSUSE:Tumbleweed|SUSE:Linux Enterprise \d{1,2}(?: SP\d{1,2})?)')


def clean_request(d):
    if not (isinstance(d, dict) and d.get('format') == 'hyperx-rmm-vuln-request'): raise ValueError('Not a HyperX RMM bundle request (hyperx-rmm-vuln bundle request)')
    osv = d.get('osv') or []
    if not (isinstance(osv, list) and len(osv) <= 40 and all(isinstance(e, str) and OSV_ECOSYSTEM.fullmatch(e) for e in osv)): raise ValueError('Invalid OSV release list in the request')
    m = d.get('msrc_months', 6)
    if not (type(m) is int and 0 <= m <= 24): raise ValueError('Invalid Microsoft history in the request')
    return dict(osv=sorted(set(osv)), msrc_months=m, **{k: d.get(k) is not False for k in ('kev', 'epss', 'proxmox', 'synology')})


def bundle_create(req, out, key, now=None):
    """On a computer with internet access: download what the request lists into a staging folder and write a signed
    bundle. Nothing is read from or about any device."""
    global FEEDS, OFFLINE, SYNOLOGY_PAGES_PER_RUN
    import hxbundle, shutil
    now = now or time.time(); req = clean_request(req)
    stage = pathlib.Path(tempfile.mkdtemp(prefix='hxvuln-bundle-')); old = FEEDS; FEEDS = stage; OFFLINE = False
    try:
        for src, prefixes in sorted({x for e in req['osv'] for x in osv_sources(e)}, key=lambda x: x[0]):
            log('OSV.dev', src); download(OSV_BUCKET + urllib.parse.quote(src), stage / 'osv' / src.replace('/', '_').replace(':', '_'))
        if req['msrc_months']: log('Microsoft security updates,', req['msrc_months'], 'months'); msrc_load(dict(msrc_months=req['msrc_months']))
        if req['kev']: log('CISA KEV'); kev_load()
        if req['epss']: log('FIRST EPSS'); download(EPSS_URL, stage / 'epss.csv.gz', limit=256 * 1024 * 1024)
        if req['proxmox']: log('Proxmox advisories'); proxmox_load()
        if req['synology']:
            log('Synology advisories'); SYNOLOGY_PAGES_PER_RUN = 400; synology_load()
        for junk in ('meta.json', 'status.json'): (stage / junk).unlink(missing_ok=True)
        for f in list(stage.rglob('*.html')) + list(stage.rglob('pages.json')): f.unlink()
        info = hxbundle.create(stage, pathlib.Path(out), pathlib.Path(key), dict(request=req, attribution=ATTRIBUTION, tool=VERSION), now)
        log('Bundle written: %s (%d files, %.1f MB), signed by key %s' % (out, info['files'], info['bytes'] / 1e6, info['fingerprint']))
        return info
    finally:
        FEEDS = old; shutil.rmtree(stage, ignore_errors=True)


BUNDLE_HELP = """Offline feed bundles (sites without internet access):

  On the offline HyperX RMM server:
    hyperx-rmm-vuln bundle request > request.json        what the bundle must hold (releases in use, feeds on)
  On a computer with internet access (python3 and openssl):
    python3 hxvuln.py bundle create --request request.json --out feeds.hxvuln [--key signing.key]
        the first run creates the signing key and prints its public key (signing.pub)
  Back on the offline server (once):
    hyperx-rmm-vuln bundle trust signing.pub             trust that public key
  Every time:
    hyperx-rmm-vuln bundle import feeds.hxvuln           check the signature and every file, then use the feeds
    hyperx-rmm-vuln bundle status                        the imported bundle and its age
"""


def bundle_main(args):
    import argparse, hxbundle
    if not args or args[0] in ('help', '-h', '--help'): print(BUNDLE_HELP); return 0
    cmd, rest = args[0], args[1:]
    if cmd == 'request':
        print(json.dumps(bundle_request(), indent=1)); return 0
    if cmd == 'create':
        ap = argparse.ArgumentParser(prog='hxvuln.py bundle create')
        ap.add_argument('--request'); ap.add_argument('--ecosystem', action='append', default=[]); ap.add_argument('--out', required=True)
        ap.add_argument('--key', default=str(hxbundle.default_key()))
        a = ap.parse_args(rest)
        req = json.loads(pathlib.Path(a.request).read_text()) if a.request else dict(format='hyperx-rmm-vuln-request', osv=[], msrc_months=6)
        req['osv'] = sorted(set(req.get('osv') or []) | set(a.ecosystem))
        bundle_create(req, a.out, a.key); return 0
    if cmd == 'trust':
        if len(rest) != 1: raise SystemExit('Usage: hyperx-rmm-vuln bundle trust signing.pub')
        print('Trusted bundle signing key ' + hxbundle.trust(pathlib.Path(rest[0]), INTEGRATIONS)); return 0
    if cmd == 'import':
        if not rest: raise SystemExit('Usage: hyperx-rmm-vuln bundle import FILE [--allow-older]')
        info = hxbundle.install(pathlib.Path(rest[0]), INTEGRATIONS, FEEDS, allow_older='--allow-older' in rest)
        print('Imported the bundle created %s (%d files). Start a check with: hyperx-rmm-vuln run' % (time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(info['created'])), info['files']))
        if not settings()['offline']: print('Note: the server still downloads feeds itself. Turn on offline mode under Integrations > Vulnerability feeds to use only bundles.')
        return 0
    if cmd == 'status':
        print(json.dumps(dict(trusted=hxbundle.trusted_fingerprint(INTEGRATIONS), imported=hxbundle.imported(FEEDS), offline=settings()['offline']), indent=1)); return 0
    raise SystemExit(BUNDLE_HELP)


def main(argv):
    cmd = argv[1] if len(argv) > 1 else 'run'
    if cmd == 'run': run()
    elif cmd == 'images': run(force_images=True)
    elif cmd == 'inventory': inventory()
    elif cmd == 'bundle': raise SystemExit(bundle_main(argv[2:]))
    elif cmd == 'status':
        try: print(json.dumps(json.loads((FEEDS / 'status.json').read_text()), indent=1))
        except (OSError, ValueError): print('No run yet')
    else: raise SystemExit(__doc__)


if __name__ == '__main__': main(sys.argv)
