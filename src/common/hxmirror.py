"""HyperX RMM package mirror integration 1.0.0 (port of HyperX Ops' offline mirror card, generalised).

Optional. Added on Administration -> Integrations (wizard) or with `hxmirror add` on the RMM server. HyperX RMM reads
one JSON status document from the mirror host, for example the status service HyperX Ops reads from its Proxmox
Offline Mirror, and shows it on Package mirror and Storage & backup. Nothing is installed or changed on the mirror.

Settings: /etc/hyperx-rmm/integrations/mirror.json (root only, 0600)
    {"name": "MIRROR01", "url": "http://mirror01.example.com:61209/api/v1/status", "pin": null, "added": ..., "added_by": ...,
     "info": {...last check...}}

Status document (every field optional except one of health/state; extra fields are ignored):
    {"health": "Healthy", "sync": "Idle", "repository_summary": "12 / 12", "last_success": "2026-01-01 03:10",
     "next_sync": "2026-01-02 03:00", "generated_epoch": 1767236400,
     "repository_count": 12, "current_count": 12, "attention_count": 0, "repositories": [{"id": "debian-main", "status": "CURRENT"}, ...],
     "network": {"rx_label": "1.2 MB/s"},
     "progress": {"elapsed": "4 min", "published": "3 / 12", "repository": "debian-security", "activity": "Downloading"},
     "storage": {"used_bytes": 123, "total_bytes": 456, "usage_percent": 27.0, "state": "OK"}}
Nested "pom", "summary", "mirror", "sync", "schedule" or "progress" objects may carry the same keys.
"""
import json, math, os, pathlib, re, time
import hxhttp
from hxhttp import Problem, need

VERSION = '1.0.0'
DIR = pathlib.Path(os.environ.get('HX_INTEGRATIONS_DIR', '/etc/hyperx-rmm/integrations'))
FILE = DIR / 'mirror.json'
NAME = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
FPR = re.compile(r'[0-9a-f]{64}\Z')
EXAMPLE = 'http://mirror01.example.com:61209/api/v1/status'
KEYS = ('state', 'sync', 'current', 'next', 'last', 'rx', 'elapsed', 'published', 'repository', 'activity')


def settings():
    try:
        st = FILE.stat()
        if st.st_uid not in (0, os.getuid()): return None
        d = json.loads(FILE.read_text())
        return d if isinstance(d, dict) and d.get('url') else None
    except (OSError, ValueError): return None


def _write(d):
    DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = FILE.with_name('.' + FILE.name + '.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(d, f, indent=1)
    os.chmod(tmp, 0o600); os.replace(tmp, FILE)


def configured(): return settings() is not None


def fetch(url, pin=None):
    base = hxhttp.clean_url(url, EXAMPLE, ('http', 'https'), path=True)
    u = base.split('://', 1)[1]; host, _, path = u.partition('/')
    client = hxhttp.Client(base.split('://')[0] + '://' + host, pin, 'The mirror', 10)
    d = client.json('/' + path)
    need(isinstance(d, dict), 'The mirror status is not a JSON object')
    return d


def scalar(v): return v if type(v) in (str, int, float) and not (type(v) is float and not math.isfinite(v)) else None


def text(v): return str(v)[:240] if scalar(v) is not None else 'Unknown'


def parse(raw, now=None):
    """Status fields (HyperX Ops' mapping, both the generic and the Proxmox Offline Mirror status schema)."""
    now = time.time() if now is None else now
    layers = [raw] + [raw[k] for k in ('pom', 'summary', 'mirror', 'sync', 'schedule', 'progress') if isinstance(raw.get(k), dict)]
    out = {}
    for k in KEYS: out[k] = next((scalar(d.get(k)) for d in layers if scalar(d.get(k)) is not None), 'Unknown')
    if out['sync'] == 'Unknown' and isinstance(raw.get('sync'), dict): out['sync'] = scalar(raw['sync'].get('state', raw['sync'].get('status'))) or 'Unknown'
    if out['state'] == 'Unknown' and isinstance(raw.get('summary'), dict): out['state'] = scalar(raw['summary'].get('status')) or 'Unknown'
    if out['state'] == 'Unknown' and scalar(raw.get('health')) is not None: out['state'] = scalar(raw['health'])
    for k, src in (('current', 'repository_summary'), ('next', 'next_sync'), ('last', 'last_success')):
        if out[k] == 'Unknown' and scalar(raw.get(src)) is not None: out[k] = scalar(raw[src])
    if out['rx'] == 'Unknown' and isinstance(raw.get('network'), dict) and scalar(raw['network'].get('rx_label')) is not None: out['rx'] = scalar(raw['network']['rx_label'])
    if 'repository_count' in raw:  # HyperX Ops' Proxmox Offline Mirror status: counts must agree and the document be fresh
        total = raw.get('repository_count'); current = raw.get('current_count'); attention = raw.get('attention_count'); repos = raw.get('repositories')
        valid = (type(total) is int and type(current) is int and type(attention) is int and total > 0 and 0 <= current <= total
                 and 0 <= attention <= total and current + attention == total and isinstance(repos, list) and len(repos) == total
                 and len({r.get('id') for r in repos if isinstance(r, dict) and r.get('id')}) == total
                 and sum(isinstance(r, dict) and r.get('status') == 'CURRENT' for r in repos) == current)
        out['state'] = scalar(raw.get('health')) or 'Unknown'; out['current'] = scalar(raw.get('repository_summary')) or 'Unknown'
        if not valid or out['current'] != f'{current} / {total}': out['state'] = 'Unknown'; out['current'] = 'Unknown'
        stamp = raw.get('generated_epoch')
        if type(stamp) not in (int, float) or not math.isfinite(stamp) or not -5 <= now - stamp <= 300: out['state'] = 'Unknown'
        out['next'] = scalar(raw.get('next_sync')) or 'Unknown'; out['last'] = scalar(raw.get('last_success')) or 'Unknown'
        net = raw.get('network'); out['rx'] = (scalar(net.get('rx_label')) or 'Unknown') if isinstance(net, dict) else 'Unknown'
    out = {k: text(v) for k, v in out.items()}
    st = raw.get('storage') if isinstance(raw.get('storage'), dict) else None
    storage = None
    if st: storage = dict(used=st.get('used_bytes'), total=st.get('total_bytes'), percent=st.get('usage_percent'), state=text(st.get('state')) if st.get('state') is not None else 'OK')
    return out, storage


def clean_name(v):
    need(isinstance(v, str) and NAME.fullmatch(v.strip().upper()), 'Give the mirror a short name: letters, digits and dashes, for example MIRROR01')
    return v.strip().upper()


def check(d):
    url = hxhttp.clean_url(d.get('url'), EXAMPLE, ('http', 'https'), path=True)
    old = settings() or {}
    pin = d.get('pin') or (old.get('pin') if old.get('url') == url else None) or None
    need(pin is None or isinstance(pin, str) and FPR.fullmatch(pin), 'Invalid certificate fingerprint')
    raw = fetch(url, pin); status, storage = parse(raw)
    need(any(status[k] != 'Unknown' for k in ('state', 'sync', 'current')) or storage,
         'The address answers JSON, but none of the mirror status fields (health, sync, repository_summary, storage) are in it.')
    return dict(url=url, pin=pin, info=dict(checked=time.time(), status=status, storage=storage))


def save(d, actor):
    name = clean_name(d.get('name') or 'MIRROR01'); old = settings() or {}
    r = check(d)
    s = dict(name=name, url=r['url'], pin=r['pin'], added=old.get('added') or time.time(), added_by=old.get('added_by') or actor, info=r['info'])
    _write(s); return public()


def remove(): FILE.unlink(missing_ok=True)


def public():
    s = settings()
    if not s: return dict(configured=False)
    return dict(configured=True, name=s.get('name'), url=s.get('url'), pinned=hxhttp.pretty(s['pin']) if s.get('pin') else None,
                added=s.get('added'), added_by=s.get('added_by'), info=s.get('info') or {})


def collect(cap):
    """(status dict for the Package mirror page, storage rows). Status is {} when no mirror is configured."""
    s = settings()
    if not s: return {}, []
    name = s.get('name') or 'Mirror'
    try:
        status, storage = parse(fetch(s['url'], s.get('pin')))
    except Exception as e:
        msg = str(e) if isinstance(e, Problem) else type(e).__name__
        return dict({k: 'Unknown' for k in KEYS}, state='Unavailable', name=name), [cap('Mirror', name, status='Unknown', detail='Mirror status not read: ' + msg[:160])]
    rows = []
    if storage:
        rows.append(cap('Mirror', name + ' / repository', storage['used'], storage['total'], storage['state'], storage['percent'],
                        detail='Usage excludes filesystem reserved space where applicable'))
    return dict(status, name=name), rows


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(prog='hxmirror', description='HyperX RMM package mirror integration (same as Administration -> Integrations -> Package mirror).')
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('show', help='show the mirror and read its status now')
    sub.add_parser('add', help='add or change the mirror (asks for the status address)')
    sub.add_parser('remove', help='remove the mirror')
    i = sub.add_parser('install-status', help='install or update the HyperX mirror status service on a Proxmox Offline Mirror host over SSH')
    i.add_argument('target', help='user@host of the mirror host, for example root@mirror01.example.com')
    i.add_argument('--allow', help='address the mirror sees this RMM server as (default: this server\'s address from the settings)')
    i.add_argument('extra', nargs=argparse.REMAINDER, help='more install.sh options after --, for example -- --require-mount')
    o = ap.parse_args(argv)
    if o.cmd == 'install-status': return install_status(o.target, o.allow, [x for x in o.extra if x != '--'])
    if o.cmd != 'show' and os.geteuid() != 0: raise SystemExit('Run as root (sudo).')
    if o.cmd == 'show':
        s = settings()
        if not s: print('No package mirror. Add one with: hxmirror add'); return
        print(f"{s.get('name')}: {s['url']}")
        try: status, storage = parse(fetch(s['url'], s.get('pin')))
        except Problem as e: raise SystemExit('Not read: ' + str(e))
        for k in KEYS: print(f'  {k:<11} {status[k]}')
        if storage: print(f"  storage     {storage['used']} of {storage['total']} bytes ({storage['percent']}%), {storage['state']}")
        return
    if o.cmd == 'remove': remove(); print('Package mirror removed.'); return
    old = settings() or {}
    d = dict(name=input(f"Name [{old.get('name', 'MIRROR01')}]: ").strip() or old.get('name', 'MIRROR01'),
             url=input(f"Status address [{old.get('url') or EXAMPLE}]: ").strip() or old.get('url') or '', pin=old.get('pin'))
    while True:
        try: save(d, 'root (hxmirror)'); break
        except Problem as e:
            cert = e.detail.get('certificate')
            if not cert: raise SystemExit('Not saved: ' + str(e))
            print(f"\nThe mirror's certificate is not publicly trusted.\n  Subject: {cert.get('subject', '?')}\n  Issuer:  {cert.get('issuer', '?')}\n  SHA-256: {hxhttp.pretty(cert['sha256'])}")
            if input('Trust this certificate? Type yes: ').strip().lower() != 'yes': raise SystemExit('Not saved.')
            d['pin'] = cert['sha256']
    print('Saved. Package mirror and Storage & backup show it within five minutes.')


STATUS_SRC = pathlib.Path(__file__).resolve().parent.parent / 'mirror-status'


def install_status(target, allow=None, extra=()):
    """Copy the mirror status service to a mirror host over SSH and run its installer there (asks for the SSH password
    if no key is set up). Prints the status address to use in the wizard."""
    import ipaddress, shlex, subprocess, tarfile, io
    need(re.fullmatch(r'[A-Za-z0-9._-]{1,32}@[A-Za-z0-9.:-]{1,253}', target or ''), 'Give the mirror host as user@host, for example root@mirror01.example.com')
    if not allow:
        try:
            import hxsettings; allow = hxsettings.SERVER_IP
        except Exception: allow = ''
    if not allow: allow = input('Address the mirror host sees this RMM server as: ').strip()
    ipaddress.ip_address(allow)
    for x in extra: need(re.fullmatch(r'--?[A-Za-z0-9-]+|[A-Za-z0-9_./@:-]+', x), 'Invalid installer option: ' + x)
    need((STATUS_SRC / 'install.sh').is_file(), f'{STATUS_SRC} is missing; reinstall HyperX RMM')
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as t:
        for f in sorted(STATUS_SRC.iterdir()):
            if f.is_file(): t.add(f, arcname=f.name)
    sudo = '' if target.split('@')[0] == 'root' else 'sudo '
    args = ' '.join(shlex.quote(x) for x in ['--allow', allow, *extra])
    remote = f'd=$(mktemp -d) && tar xzf - -C "$d" && {sudo}sh "$d/install.sh" {args}; rc=$?; rm -rf "$d"; exit $rc'
    print(f'Installing the HyperX mirror status service on {target} (allowed: {allow}) ...')
    r = subprocess.run(['ssh', '-o', 'StrictHostKeyChecking=accept-new', target, remote], input=buf.getvalue())
    if r.returncode: raise SystemExit(f'Install failed on {target} (exit {r.returncode}).')
    print('Done. Now run: sudo hxmirror add   (or use the wizard) with the status address above.')


if __name__ == '__main__':
    try: main()
    except Problem as e: raise SystemExit(str(e))
