#!/usr/bin/env python3
"""HyperX RMM software library and app policies (HX SOFTWARE 1.0): the rules, without storage or network.

The Software page (src/command/software.py, served by hxcommand) keeps three things on top of the software inventory
that agents already send (ops/vuln/hxvuln.py writes /var/lib/hyperx-rmm/ops/inventory.db):

  Package library   applications an administrator may deploy, each with a Windows source (winget or Chocolatey) and/or
                    a Linux source (APT), an optional pinned version, and a detection pattern matched against the
                    inventory ("is it installed?").
  Deployments       an install or a removal of one library package on chosen devices. Each device gets one signed
                    Command ticket that names the operation, the source and the package (WIRE below); the agent
                    refuses anything else and runs exactly that operation.
  App policies      for every device, every client or some device groups: applications that are not allowed
                    (glob patterns on the inventory names) and library packages that are required. A policy reports
                    violations; with automatic enforcement on (Administrators only) it also queues the removal or
                    install, at most once a day per device and application.

Everything here is pure: it validates what the page sends and computes violations and inventory changes. Both agents
apply the same wire and protection rules on their side.
"""
import fnmatch, json, re, sqlite3

VERSION = '1.0'

SOURCES = {'windows': ('winget', 'choco'), 'linux': ('apt',)}
SOURCE_LABELS = {'winget': 'winget', 'choco': 'Chocolatey', 'apt': 'APT'}
KIND_OF = {s: k for k, v in SOURCES.items() for s in v}
PACKAGE = {
    'winget': re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z'),   # Mozilla.Firefox, 7zip.7zip
    'choco': re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,99}\Z'),      # googlechrome, notepadplusplus.install
    'apt': re.compile(r'[a-z0-9][a-z0-9+.-]{1,62}\Z'),              # htop, p7zip-full
}
PIN = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+~:-]{0,63}\Z')            # a pinned version (APT epochs use ':')
WIRE = re.compile(r'sw_(install|remove):([0-9a-f]{32}):(winget|choco|apt):([A-Za-z0-9][A-Za-z0-9._+-]{0,127})'
                  r'(?:=([A-Za-z0-9][A-Za-z0-9._+~:-]{0,63}))?\Z')
STATUS = re.compile(r'sw_status:([0-9a-f]{32})\Z')
PACKAGE_ID = re.compile(r'p[0-9a-f]{8}\Z')
POLICY_ID = re.compile(r'y[0-9a-f]{8}\Z')
RUN = re.compile(r'[0-9a-f]{32}\Z')
# Never removed by a deployment or a policy, on either platform: the agent, remote access, the package managers and the
# operating system's own parts. Both agents refuse the same names.
PROTECTED = re.compile(r'(?i)(?:hyperx|hxagent|openssh|^ssh|sudo|systemd|^apt|dpkg|^python3?(?:\.[0-9]+)?(?:-minimal)?$|^libc6|'
                       r'^linux-(?:image|headers|modules|base)|^grub|^shim|^init|^bash$|coreutils|util-linux|proxmox|^pve|ceph|'
                       r'corosync|zfs|^docker|containerd|netplan|ifupdown|network-manager|^openssl$|ca-certificates|^chocolatey$|'
                       r'^Microsoft\.(?:Windows|VCLibs|UI\.Xaml|DesktopAppInstaller|WinGet|PowerShell|DotNet|AppInstaller)|defender)')
OPS = ('install', 'remove')
PLATFORMS = ('any', 'windows', 'linux')
ENFORCE = ('report', 'auto')
MAX_PACKAGES, MAX_POLICIES, MAX_BLOCKED, MAX_REQUIRED = 300, 50, 100, 50
MAX_TARGETS = 500
FINAL = ('succeeded', 'failed', 'not_applicable', 'canceled', 'expired', 'timed_out', 'refused')


class Invalid(ValueError):
    """A request that cannot be saved; the message is safe to show."""


def need(ok, msg):
    if not ok:
        raise Invalid(msg)


def text(v, n, what, empty=False):
    if v is None and empty:
        return ''
    need(isinstance(v, str), what + ' must be text')
    v = ' '.join(v.split())
    need(empty or v, what + ' is required')
    need(len(v) <= n and v.isprintable(), '%s may have at most %d characters' % (what, n))
    return v


def glob(v, what='Pattern'):
    v = text(v, 120, what)
    need(v.strip('*?') != '', what + ' must name something besides wildcards')
    return v


def matches(name, pattern):
    """Case-insensitive glob (* and ?); without a wildcard the whole name must match."""
    return isinstance(name, str) and fnmatch.fnmatchcase(name.lower(), pattern.lower().replace('[', '[[]'))


def protected(package):
    return bool(PROTECTED.search(package or ''))


# ---- package library -----------------------------------------------------------------------------------------------

def clean_platform(kind, d):
    """One platform of a library package: {'source', 'package', 'version', 'detect'}, or None when not set."""
    if d in (None, {}, '') or isinstance(d, dict) and not (d.get('package') or '').strip():
        return None
    need(isinstance(d, dict), 'Invalid %s source' % kind)
    src = d.get('source')
    need(src in SOURCES[kind], 'Choose ' + ' or '.join(SOURCE_LABELS[s] for s in SOURCES[kind]) + ' for ' + kind.capitalize())
    pkg = (d.get('package') or '').strip()
    need(PACKAGE[src].fullmatch(pkg), 'The %s package ID is not valid (%s)' % (SOURCE_LABELS[src], pkg[:60]))
    ver = (d.get('version') or '').strip()
    need(ver == '' or PIN.fullmatch(ver), 'The pinned version is not valid: letters, digits and . _ + ~ : - only')
    detect = d.get('detect')
    detect = glob(detect, 'Detection pattern') if isinstance(detect, str) and detect.strip() else ''
    return {'source': src, 'package': pkg, 'version': ver, 'detect': detect}


def clean_package(d, existing=(), pid=None):
    """A library package from the page. existing: the other packages (for unique names)."""
    need(isinstance(d, dict), 'Invalid package')
    name = text(d.get('name'), 80, 'Name')
    need(not any(p['name'].lower() == name.lower() and p['id'] != pid for p in existing), 'A package with that name exists')
    out = {'name': name, 'description': text(d.get('description'), 200, 'Description', True),
           'category': text(d.get('category'), 40, 'Category', True),
           'windows': clean_platform('windows', d.get('windows')), 'linux': clean_platform('linux', d.get('linux'))}
    need(out['windows'] or out['linux'], 'Give a Windows or a Linux package, or both')
    return out


def detect_pattern(pkg, kind):
    """What the inventory must show for this package to count as installed on a device of this kind."""
    p = pkg.get(kind)
    if not p:
        return None
    if p['detect']:
        return p['detect']
    return p['package'] if kind == 'linux' else pkg['name'] + '*'


def wire(op, run, platform):
    """The Command ticket for one device: sw_install:<run>:<source>:<package>[=<version>] or sw_remove:..."""
    need(op in OPS and RUN.fullmatch(run or ''), 'Invalid deployment')
    w = 'sw_%s:%s:%s:%s' % (op, run, platform['source'], platform['package'])
    if op == 'install' and platform.get('version'):
        w += '=' + platform['version']
    need(wire_ok(w), 'This package cannot be ' + ('removed: it is protected' if op == 'remove' else 'installed'))
    return w


def wire_ok(action):
    """Command's mutation hook (and the agents' own check): a valid ticket, and never a protected removal."""
    if not isinstance(action, str):
        return False
    if STATUS.fullmatch(action):
        return True
    m = WIRE.fullmatch(action)
    if not m or not PACKAGE[m[3]].fullmatch(m[4]):
        return False
    if m[1] == 'remove' and (m[5] or protected(m[4])):
        return False
    return True


def wire_kind(action):
    m = WIRE.fullmatch(action or '')
    return KIND_OF[m[3]] if m else None


# ---- app policies --------------------------------------------------------------------------------------------------

def clean_scope(s, group_ids=None, client_ids=None):
    if s in (None, 'all') or isinstance(s, dict) and s.get('all') is True:
        return {'all': True}
    need(isinstance(s, dict), 'Invalid scope')
    for key, known, what in (('clients', client_ids, 'client'), ('groups', group_ids, 'device group')):
        v = s.get(key)
        if v is not None:
            need(isinstance(v, list) and 1 <= len(v) <= 50 and all(type(x) is int for x in v), 'Choose 1 to 50 %ss' % what)
            need(known is None or all(x in known for x in v), 'Unknown ' + what)
            return {key: sorted(set(v))}
    raise Invalid('Choose every device, some clients or some device groups')


def clean_policy(d, packages, existing=(), yid=None, group_ids=None, client_ids=None):
    """An app policy from the page. packages: {id: package}."""
    need(isinstance(d, dict), 'Invalid policy')
    name = text(d.get('name'), 60, 'Name')
    need(not any(p['name'].lower() == name.lower() and p['id'] != yid for p in existing), 'A policy with that name exists')
    blocked = d.get('blocked') or []
    need(isinstance(blocked, list) and len(blocked) <= MAX_BLOCKED, 'At most %d applications that are not allowed' % MAX_BLOCKED)
    rows = []
    for b in blocked:
        need(isinstance(b, dict), 'Invalid blocked application')
        plat = b.get('platform') or 'any'
        need(plat in PLATFORMS, 'Invalid platform')
        pid = b.get('package') or ''
        need(pid == '' or pid in packages, 'Unknown library package')
        if pid:
            p = packages[pid]
            need(any(p.get(k) and not protected(p[k]['package']) for k in ('windows', 'linux')),
                 p['name'] + ' is protected and cannot be removed')
        rows.append({'pattern': glob(b.get('pattern'), 'Application pattern'), 'platform': plat, 'package': pid})
    required = d.get('required') or []
    need(isinstance(required, list) and len(required) <= MAX_REQUIRED and all(r in packages for r in required), 'Unknown required package')
    required = list(dict.fromkeys(required))
    need(rows or required, 'List an application that is not allowed or a required package')
    enforce = d.get('enforce') or 'report'
    need(enforce in ENFORCE, 'Invalid enforcement')
    return {'name': name, 'description': text(d.get('description'), 200, 'Description', True), 'enabled': d.get('enabled') is not False,
            'scope': clean_scope(d.get('scope'), group_ids, client_ids), 'blocked': rows, 'required': required, 'enforce': enforce}


def scope_hosts(scope, hosts, resolve_group=None, client_hosts=None):
    """The device names (upper case) a policy covers, out of hosts."""
    hosts = {h.upper() for h in hosts}
    if scope.get('all'):
        return hosts
    out = set()
    if 'groups' in scope:
        for g in scope['groups']:
            try:
                out.update(h.upper() for h in resolve_group(g))
            except Exception:   # a deleted group covers nothing
                pass
    if 'clients' in scope:
        try:
            out.update(h.upper() for h in client_hosts(scope['clients']))
        except Exception:
            pass
    return out & hosts


def violations(policies, packages, inventory, covered):
    """Every place a device breaks an enabled policy.

    inventory: {HOST: {'kind': 'windows'|'linux', 'apps': [(name, version), ...]}}
    covered: {policy id: set of HOST names}
    Returns rows {policy, policy_name, host, kind, type ('blocked'|'missing'), app, version, package, fix ('remove'|
    'install'|''), enforce}."""
    out = []
    for pol in policies:
        if not pol.get('enabled'):
            continue
        for host in sorted(covered.get(pol['id'], ())):
            inv = inventory.get(host)
            if not inv:
                continue
            kind = inv['kind']
            for b in pol['blocked']:
                if b['platform'] not in ('any', kind):
                    continue
                pkg = packages.get(b['package']) if b['package'] else None
                plat = pkg.get(kind) if pkg else None
                fix = 'remove' if plat and not protected(plat['package']) else ''
                for name, ver in inv['apps']:
                    if matches(name, b['pattern']):
                        out.append(dict(policy=pol['id'], policy_name=pol['name'], host=host, kind=kind, type='blocked', app=name, version=ver,
                                        package=b['package'] if fix else '', fix=fix, enforce=pol['enforce']))
            for pid in pol['required']:
                pkg = packages.get(pid)
                pat = detect_pattern(pkg, kind) if pkg else None
                if not pat:
                    continue
                if not any(matches(name, pat) for name, _ in inv['apps']):
                    out.append(dict(policy=pol['id'], policy_name=pol['name'], host=host, kind=kind, type='missing', app=pkg['name'], version='',
                                    package=pid, fix='install', enforce=pol['enforce']))
    # One row per device, application and policy (Windows lists 32-bit and 64-bit entries separately).
    seen = set(); rows = []
    for r in out:
        k = (r['policy'], r['host'], r['type'], r['app'].lower(), r['version'])
        if k not in seen:
            seen.add(k); rows.append(r)
    return rows


# ---- inventory -----------------------------------------------------------------------------------------------------

def read_inventory(path):
    """{HOST: {'kind', 'received', 'apps': [(name, version)]}} from hxvuln's inventory.db (read-only)."""
    con = sqlite3.connect('file:%s?mode=ro' % path, uri=True, timeout=5)
    try:
        out = {r[0].upper(): {'kind': r[1], 'received': r[2], 'apps': []} for r in con.execute('SELECT host, kind, received FROM hosts')}
        for host, name, ver in con.execute('SELECT host, name, version FROM packages'):
            h = out.get(host.upper())
            if h is not None and isinstance(name, str):
                h['apps'].append((name, ver or ''))
        return out
    finally:
        con.close()


def applications(inventory, visible=None, query='', platform='any', limit=500):
    """Fleet-wide list: one row per application name and platform with its versions and devices."""
    q = (query or '').strip().lower()
    agg = {}
    for host, inv in inventory.items():
        if visible is not None and host not in visible or platform not in ('any', inv['kind']):
            continue
        for name, ver in inv['apps']:
            if q and q not in name.lower():
                continue
            a = agg.setdefault((name.lower(), inv['kind']), {'name': name, 'kind': inv['kind'], 'versions': {}, 'devices': set()})
            a['versions'].setdefault(ver, set()).add(host); a['devices'].add(host)
    rows = sorted(agg.values(), key=lambda a: (-len(a['devices']), a['name'].lower()))
    total = len(rows)
    return total, [{'name': a['name'], 'kind': a['kind'], 'count': len(a['devices']), 'devices': sorted(a['devices']),
                    'versions': [{'version': v, 'count': len(hs)} for v, hs in sorted(a['versions'].items(), key=lambda x: -len(x[1]))][:12]}
                   for a in rows[:limit]]


def diff(old, new, limit=400):
    """Changes between two inventories of one device: [(change, name, old versions, new versions)], change being
    'installed', 'removed' or 'updated'."""
    def group(apps):
        g = {}
        for name, ver in apps:
            g.setdefault(name, set()).add(ver or '')
        return g
    a, b = group(old), group(new)
    out = []
    for name in sorted(set(a) | set(b), key=str.lower):
        if name not in a:
            out.append(('installed', name, '', ', '.join(sorted(b[name]))))
        elif name not in b:
            out.append(('removed', name, ', '.join(sorted(a[name])), ''))
        elif a[name] != b[name]:
            out.append(('updated', name, ', '.join(sorted(a[name])), ', '.join(sorted(b[name]))))
    return out[:limit]


def public_package(pid, p):
    return dict(p, id=pid, wire_ok={k: bool(p.get(k)) for k in ('windows', 'linux')},
                removable={k: bool(p.get(k)) and not protected(p[k]['package']) for k in ('windows', 'linux')})


def dumps(v):
    return json.dumps(v, separators=(',', ':'), sort_keys=True)
