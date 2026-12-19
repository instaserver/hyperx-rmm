#!/usr/bin/env python3
"""HX RMM release versions: one cumulative release, with a version per component.

Every HX RMM release carries every component. A component keeps its own version (shown under "Components" in
Update Center); the product version moves with it. Versions read  MAJOR.MINOR.PATCH-BuildNNN : the build number
counts every release, pre-releases included, and a component's build number is the release it last changed in.

Rules (checked here, in CI and before a release is published)
  * VERSION, RELEASE.json and the newest CHANGELOG.md heading name the same release.
  * Each component's files are recorded by a fingerprint. A component whose files changed gets a new version in the
    same release (strict check, run by the release workflow).
  * The product bump is at least the largest component bump: an agent minor bump means at least an RMM minor bump.
  * The agent's update number (VERSION in linux-agent.py, version in windows-agent.ps1) only ever grows (1.0.0 in HX RMM 1.0). Installed
    agents accept a payload only when that number is higher than their own, and feature gates compare it. It is
    internal: screens show the agent's label (for example 1.0.0-Build001) through RELEASE.json's agent_labels.

Usage
  python3 tools/release.py check [--strict]     validate RELEASE.json, VERSION and CHANGELOG.md
  python3 tools/release.py changed              list components whose files changed since their version was set
  python3 tools/release.py bump [--level patch|minor|major] [--component NAME=LEVEL ...]
                                                start the next release: bump changed components and the product,
                                                record fingerprints, add a CHANGELOG.md entry to fill in, and put
                                                the new version in the install command of README.md and INSTALL.md
"""
import argparse, hashlib, json, pathlib, re, subprocess, sys, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
LABEL = re.compile(r'(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})-Build(\d{3,5})\Z')
NUMBER = re.compile(r'(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\Z')
LEVELS = ('patch', 'minor', 'major')
PLACEHOLDER = '(describe the changes)'
REPO = 'instaserver/hyperx-rmm'
RELEASE_FILES = 'https://releases.hxrmm.app/v1/files/'   # the feed's host; tools/release_feed.py signs entries for these
# The install command shown in these files (between the markers) always names the current release.
INSTALL_DOCS = ('README.md', 'docs/INSTALL.md')
CURRENT_BANNER = re.compile(r'(\*\*Current release: )([^*]+?)(\.\*\*)')
INSTALL_BLOCK = re.compile(r'(<!-- install-command -->\n[ ]*```\n[ ]*)(.*?)(\n[ ]*```\n[ ]*<!-- /install-command -->)', re.S)
# The same install in steps, checking the download against the release's SHA256SUMS first (multi-line, indented).
VERIFY_BLOCK = re.compile(r'(<!-- verify-command -->\n([ ]*)```\n)(.*?)(\n[ ]*```\n[ ]*<!-- /verify-command -->)', re.S)
# Files that belong to the release as a whole, not to a component.
PRODUCT_FILES = ('VERSION', 'README.md', 'LICENSE', 'RELEASE.json', 'CHANGELOG.md')
RELEASED = ('installer', 'src', 'packaging')
AGENT_SOURCES = (('src/agent-release/linux-agent.py', r"\bVERSION='([0-9.]+)'"),
                 ('src/agent-release/windows-agent.ps1', r"\bversion='([0-9.]+)'"))


class Bad(Exception):
    pass


def parse(label):
    m = LABEL.fullmatch(label or '') if isinstance(label, str) else None
    if not m:
        raise Bad(f'{label!r} is not a version like 1.0.0-Build001')
    return tuple(int(x) for x in m.groups())


def key(label):
    """Sort key: (major, minor, patch, build)."""
    return parse(label)


def label(semver, build):
    return '%d.%d.%d-Build%03d' % (*semver, build)


def number(s):
    if not isinstance(s, str) or not NUMBER.fullmatch(s):
        raise Bad(f'{s!r} is not an agent update number like 1.10.0')
    return tuple(map(int, s.split('.')))


def level_of(old, new):
    """Bump level between two labels' MAJOR.MINOR.PATCH: None, 'patch', 'minor' or 'major'."""
    a, b = parse(old)[:3], parse(new)[:3]
    if b[0] != a[0]:
        return 'major'
    if b[1] != a[1]:
        return 'minor'
    if b[2] != a[2]:
        return 'patch'
    return None


def bumped(semver, level):
    x, y, z = semver
    return {'major': (x + 1, 0, 0), 'minor': (x, y + 1, 0), 'patch': (x, y, z + 1)}[level]


def tracked(root=ROOT):
    out = subprocess.run(['git', 'ls-files', '--', *RELEASED], cwd=root, capture_output=True, text=True, check=True).stdout
    return sorted(f for f in out.splitlines() if f)


def owner(rel, components):
    best = None
    for name, c in components.items():
        for p in c['paths']:
            if rel == p or rel.startswith(p.rstrip('/') + '/'):
                if best is None or len(p) > best[1]:
                    best = (name, len(p))
    return best[0] if best else None


def fingerprints(manifest, root=ROOT):
    """SHA-256 over each component's tracked files (path and content)."""
    comps = manifest['components']
    h = {n: hashlib.sha256() for n in comps}
    loose = []
    for rel in tracked(root):
        n = owner(rel, comps)
        if n is None:
            loose.append(rel)
            continue
        h[n].update(rel.encode() + b'\0' + hashlib.sha256((root / rel).read_bytes()).digest())
    if loose:
        raise Bad('Files that belong to no component in RELEASE.json: ' + ', '.join(loose[:10]))
    return {n: x.hexdigest() for n, x in h.items()}


def load(root=ROOT):
    return json.loads((root / 'RELEASE.json').read_text())


def save(m, root=ROOT):
    (root / 'RELEASE.json').write_text(json.dumps(m, indent=2) + '\n')


def changelog(root=ROOT):
    """CHANGELOG.md as [(version, date or '', notes markdown)], newest first."""
    out = []
    cur = None
    for line in (root / 'CHANGELOG.md').read_text().splitlines():
        m = re.match(r'## (\S+)(?:\s+[-—]\s+(\d{4}-\d{2}-\d{2}))?\s*$', line)
        if m:
            cur = [m.group(1), m.group(2) or '', []]
            out.append(cur)
        elif cur is not None:
            cur[2].append(line)
    return [(v, d, '\n'.join(n).strip()) for v, d, n in out]


def install_command(version):
    # HyperX RMM 1.x archives carry the old name; HX RMM 2.0 and later are hxrmm-<version>.
    # 1.x came from GitHub releases; from 2.0 the release server (RELEASE_FILES) carries them.
    if parse(version)[0] < 2:
        a = f'hyperx-rmm-{version}'
        url = f'https://github.com/{REPO}/releases/download/v{version}/{a}.tar.gz'
    else:
        a = f'hxrmm-{version}'
        url = f'{RELEASE_FILES}{a}.tar.gz'
    return f'curl -fsSLO {url} && tar xzf {a}.tar.gz && ./{a}/installer/install.sh'


def verify_commands(version):
    """Download the release and its SHA256SUMS, check the archive, then install: one command per line."""
    if parse(version)[0] < 2:
        base, a, sums = f'https://github.com/{REPO}/releases/download/v{version}/', f'hyperx-rmm-{version}', 'SHA256SUMS'
    else:
        base, a, sums = RELEASE_FILES, f'hxrmm-{version}', f'hxrmm-{version}-SHA256SUMS'
    return [f'curl -fsSLO {base}{a}.tar.gz',
            f'curl -fsSLO {base}{sums}',
            f'sha256sum -c --ignore-missing {sums}',
            f'tar xzf {a}.tar.gz && ./{a}/installer/install.sh']


def _verify_sub(version):
    return lambda m: m.group(1) + ('\n' + m.group(2)).join(m.group(2) + c if i == 0 else c
                                                          for i, c in enumerate(verify_commands(version))) + m.group(4)


def set_install_command(version, root=ROOT):
    for rel in INSTALL_DOCS:
        p = root / rel
        if p.exists():
            text = p.read_text()
            new, n = INSTALL_BLOCK.subn(lambda m: m.group(1) + install_command(version) + m.group(3), text)
            new, b = CURRENT_BANNER.subn(lambda m: m.group(1) + version + m.group(3), new)
            new, c = VERIFY_BLOCK.subn(_verify_sub(version), new)
            if n or b or c:
                p.write_text(new)


def agent_number(root=ROOT):
    found = set()
    for rel, pat in AGENT_SOURCES:
        m = re.findall(pat, (root / rel).read_text())
        if len(m) != 1:
            raise Bad(f'{rel} must hold exactly one agent update number')
        found.add(m[0])
    if len(found) != 1:
        raise Bad('The Windows and Linux agents must have the same update number')
    return found.pop()


def check(strict=False, root=ROOT):
    m = load(root)
    problems = []

    def need(ok, msg):
        if not ok:
            problems.append(msg)
    need(m.get('schema') == 1, 'RELEASE.json schema must be 1')
    v = m.get('version')
    try:
        pv = parse(v)
    except Bad as e:
        raise Bad('RELEASE.json version: ' + str(e))
    need((root / 'VERSION').read_text().strip() == v, f'VERSION must read {v}')
    comps = m.get('components') or {}
    need(isinstance(comps, dict) and comps, 'RELEASE.json has no components')
    for n, c in comps.items():
        need(re.fullmatch(r'[a-z][a-z0-9-]{1,30}', n), f'Component name {n!r} is invalid')
        need(isinstance(c.get('title'), str) and c['title'], f'{n}: title missing')
        need(isinstance(c.get('paths'), list) and c['paths'], f'{n}: paths missing')
        try:
            cv = parse(c.get('version'))
            need(cv[3] <= pv[3], f'{n}: build {cv[3]} is newer than the release build {pv[3]}')
        except Bad as e:
            problems.append(f'{n}: {e}')
    if 'agent' in comps:
        try:
            num = agent_number(root)
            need(comps['agent'].get('update_number') == num, f'agent: update_number in RELEASE.json must be {num} (the agent sources)')
            need((m.get('agent_labels') or {}).get(num) == comps['agent'].get('version'),
                 f'agent_labels must map {num} to {comps["agent"].get("version")}')
        except Bad as e:
            problems.append(str(e))
    for rel in INSTALL_DOCS:
        if (root / rel).exists():
            blocks = INSTALL_BLOCK.findall((root / rel).read_text())
            need(blocks and all(b[1] == install_command(v) for b in blocks), f'{rel}: the install command must name {v} (run: python3 tools/release.py bump, or copy it from {INSTALL_DOCS[0]})')
            need(all(b[1] == v for b in CURRENT_BANNER.findall((root / rel).read_text())), f'{rel}: "Current release" must name {v}')
            need(all([c.strip() for c in b[2].splitlines()] == verify_commands(v) for b in VERIFY_BLOCK.findall((root / rel).read_text())),
                 f'{rel}: the download-and-verify commands must name {v} (run: python3 tools/release.py bump)')
    log = changelog(root)
    need(log and log[0][0] == v, f'CHANGELOG.md must start with "## {v}"')
    if log and log[0][0] == v:
        need(log[0][2] and PLACEHOLDER not in log[0][2], f'CHANGELOG.md: describe what {v} changes')
    for ver, _, _ in log:
        try:
            parse(ver)
        except Bad as e:
            problems.append('CHANGELOG.md: ' + str(e))
    prev = m.get('previous')
    if prev:
        try:
            ov = parse(prev['version'])
            need(pv[3] > ov[3], 'The build number must grow with every release')
            need(pv[:3] >= ov[:3], 'The product version must not go down')
            product = level_of(prev['version'], v)
            for n, c in comps.items():
                old = (prev.get('components') or {}).get(n)
                if old is None or old == c['version']:
                    continue
                lv = level_of(old, c['version'])
                need(parse(c['version'])[3] == pv[3], f'{n}: a changed component carries this release\'s build ({label(parse(c["version"])[:3], pv[3])})')
                need(parse(c['version'])[:3] >= parse(old)[:3], f'{n}: version must not go down')
                if lv:
                    need(product and LEVELS.index(product) >= LEVELS.index(lv),
                         f'{n} has a {lv} bump, so the RMM version needs at least a {lv} bump')
                if n == 'agent':
                    need(number(c.get('update_number')) > number(prev.get('agent_update_number', '0.0.0')),
                         'agent changed: raise its update number in linux-agent.py and windows-agent.ps1 (and READY_VERSION in command.py)')
        except (Bad, KeyError, TypeError) as e:
            problems.append('previous: ' + str(e))
    if strict and not problems:
        now = fingerprints(m, root)
        stale = [n for n in comps if comps[n].get('fingerprint') != now[n]]
        need(not stale, 'Changed since their version was set: ' + ', '.join(stale) + '. Run: python3 tools/release.py bump')
    if problems:
        raise Bad('\n'.join(problems))
    return m


def changed(root=ROOT):
    m = load(root)
    now = fingerprints(m, root)
    return [n for n, c in m['components'].items() if c.get('fingerprint') != now[n]]


def bump(level='patch', overrides=None, root=ROOT, today=None):
    m = load(root)
    overrides = overrides or {}
    comps = m['components']
    for n, lv in overrides.items():
        if n not in comps or lv not in LEVELS:
            raise Bad(f'Unknown component or level: {n}={lv}')
    now = fingerprints(m, root)
    moved = [n for n in comps if comps[n].get('fingerprint') != now[n]] + [n for n in overrides if comps[n].get('fingerprint') == now[n]]
    if not moved:
        raise Bad('No component changed since the last release')
    pv = parse(m['version'])
    build = pv[3] + 1
    prev = {'version': m['version'], 'components': {n: c['version'] for n, c in comps.items()}}
    if 'agent' in comps:
        prev['agent_update_number'] = comps['agent']['update_number']
    top = level
    for n in moved:
        lv = overrides.get(n, 'patch')
        if LEVELS.index(lv) > LEVELS.index(top):
            top = lv
        comps[n]['version'] = label(bumped(parse(comps[n]['version'])[:3], lv), build)
    if 'agent' in moved:
        num = agent_number(root)
        if number(num) <= number(prev['agent_update_number']):
            raise Bad('agent changed: first raise its update number in linux-agent.py, windows-agent.ps1 and READY_VERSION in command.py')
        comps['agent']['update_number'] = num
        m.setdefault('agent_labels', {})[num] = comps['agent']['version']
    m['version'] = label(bumped(pv[:3], top), build)
    m['previous'] = prev
    for n in comps:
        comps[n]['fingerprint'] = now[n]
    save(m, root)
    (root / 'VERSION').write_text(m['version'] + '\n')
    set_install_command(m['version'], root)
    log = (root / 'CHANGELOG.md').read_text()
    head, sep, rest = log.partition('\n## ')
    date = today or time.strftime('%Y-%m-%d')
    entry = f'## {m["version"]} — {date}\n\n- {PLACEHOLDER}\n\n'
    (root / 'CHANGELOG.md').write_text(head.rstrip('\n') + '\n\n' + entry + ('## ' + rest if sep else ''))
    return m, moved


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = ap.add_subparsers(dest='cmd', required=True)
    c = sub.add_parser('check')
    c.add_argument('--strict', action='store_true')
    sub.add_parser('changed')
    b = sub.add_parser('bump')
    b.add_argument('--level', choices=LEVELS, default='patch', help='least product bump (default patch)')
    b.add_argument('--component', action='append', default=[], metavar='NAME=LEVEL')
    a = ap.parse_args(argv)
    try:
        if a.cmd == 'check':
            m = check(a.strict)
            print(f'HX RMM {m["version"]}: release versions are consistent' + (' (fingerprints match)' if a.strict else ''))
        elif a.cmd == 'changed':
            print('\n'.join(changed()) or 'No component changed since the last release')
        else:
            ov = dict(x.split('=', 1) for x in a.component)
            m, moved = bump(a.level, ov)
            print(f'HX RMM {m["version"]}: ' + ', '.join(f'{n} {m["components"][n]["version"]}' for n in moved))
            print('Now describe the release in CHANGELOG.md.')
    except Bad as e:
        print(e, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
