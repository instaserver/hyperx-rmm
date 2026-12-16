#!/usr/bin/env python3
"""HyperX mirror status service 1.0.0: a read-only JSON status for a Proxmox Offline Mirror host.

Runs on the mirror host (not on the HyperX RMM server). Install it from the RMM server with
`sudo hxmirror install-status root@MIRROR-HOST`, which copies this folder over SSH and runs install.sh.
HyperX RMM's package mirror integration then reads http://MIRROR-HOST:61209/api/v1/status.

  hxmirror_status.py collect   write /var/lib/hyperx-mirror-status/status.json (timer, every 15 seconds)
  hxmirror_status.py serve     answer GET /api/v1/status to the allowed addresses only

Settings: /etc/hyperx-mirror-status/config.json (written by install.sh; no secrets)
  allowed           addresses that may read the status (the RMM server); 127.0.0.1 is always allowed
  port, bind        where the service listens (61209, 0.0.0.0)
  pom_config        Proxmox Offline Mirror configuration (/etc/proxmox-offline-mirror.cfg)
  mirror_root       folder that holds the mirrors (default: the base-dir of the first mirror in pom_config)
  require_mount     true when mirror_root is a separate mount that must be present (for example a NAS share)
  sync_unit         systemd service that syncs the mirrors ('' when syncs are started some other way)
  sync_timer        systemd timer that starts sync_unit ('' = none; then health does not need a timer)
  maintenance_unit  optional systemd service for mirror maintenance ('' = none)
  stale_hours       a repository whose newest snapshot is older than this is STALE (36)

Ported from the status service HyperX Ops reads; the JSON format is unchanged.
"""
import json, os, re, shutil, subprocess, sys, time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer

VERSION = '1.0.0'
CONFIG = Path(os.environ.get('HX_MIRROR_STATUS_CONFIG', '/etc/hyperx-mirror-status/config.json'))
STATE = Path(os.environ.get('HX_MIRROR_STATUS_STATE', '/var/lib/hyperx-mirror-status/status.json'))
DEFAULTS = {'allowed': [], 'port': 61209, 'bind': '0.0.0.0', 'pom_config': '/etc/proxmox-offline-mirror.cfg', 'mirror_root': '',
            'require_mount': False, 'sync_unit': '', 'sync_timer': '', 'maintenance_unit': '', 'stale_hours': 36}


def load_config():
    try: raw = json.loads(CONFIG.read_text())
    except FileNotFoundError: raw = {}
    d = dict(DEFAULTS); d.update({k: v for k, v in raw.items() if k in DEFAULTS})
    d['allowed'] = {'127.0.0.1', '::1', *[str(x) for x in d['allowed']]}
    return d


CFG = load_config()
ROOT = Path(CFG['mirror_root'] or '/srv/proxmox-mirror')


def utc(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec='seconds')

def local(ts):
    return datetime.fromtimestamp(ts).astimezone().strftime('%m/%d %H:%M %Z')

def run(*args):
    p = subprocess.run(args, capture_output=True, text=True, timeout=8,
                       env={**os.environ, 'LC_ALL': 'C', 'SYSTEMD_COLORS': '0'})
    if p.returncode:
        raise RuntimeError(f'{args[0]} returned {p.returncode}')
    return p.stdout

def props(unit):
    try:
        return dict(line.split('=', 1) for line in run('systemctl', 'show', unit).splitlines() if '=' in line)
    except (RuntimeError, subprocess.TimeoutExpired):
        return {}

def timestamp(value):
    try:
        return int(run('date', '-d', value, '+%s').strip())
    except (RuntimeError, ValueError, subprocess.TimeoutExpired):
        return None

def last_success(unit, p, previous):
    candidates = []
    # systemd success for a finished oneshot, not proof of fresh upstream packages.
    if p.get('ActiveState') in ('inactive', 'failed') and p.get('Result') == 'success' and p.get('ExecMainStatus') == '0':
        t = timestamp(p.get('ExecMainExitTimestamp', '')) if p.get('ExecMainExitTimestamp') else None
        if t: candidates.append(t)
    try:
        out = run('journalctl', '-u', unit, '_PID=1', '--grep=^Finished ', '-n', '1', '-o', 'json', '--no-pager')
        if out.strip(): candidates.append(int(json.loads(out.splitlines()[-1])['__REALTIME_TIMESTAMP']) / 1e6)
    except (RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired):
        pass
    if isinstance(previous, (int, float)): candidates.append(previous)
    return max(candidates) if candidates else None

def manual_sync_running():
    for entry in Path('/proc').glob('[0-9]*/cmdline'):
        try:
            args = entry.read_bytes().decode(errors='replace').strip('\0').split('\0')
            if not args or Path(args[0]).name != 'proxmox-offline-mirror': continue
            if 'mirror' in args and 'snapshot' in args and any(x in args for x in ('create', 'create-all')):
                return True
        except (OSError, ValueError):
            continue
    return False

def mirror_config(text):
    mirrors = {}
    current = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith('#'): continue
        if not line[0].isspace():
            m = re.fullmatch(r'mirror:\s*([A-Za-z0-9_.-]+)\s*', line)
            current = m.group(1) if m else None
            if current: mirrors[current] = {}
        elif current:
            parts = line.strip().split(None, 1)
            if len(parts) == 2: mirrors[current][parts[0]] = parts[1]
    if not mirrors: raise RuntimeError('No mirror sections parsed from POM config')
    return mirrors

def repository(name, config, now, mounted):
    row = {'id': name, 'status': 'UNKNOWN', 'snapshot': None, 'age_hours': None,
           'published_at': None, 'valid_until': None, 'label': 'UNKNOWN'}
    def finish(status, age=None):
        row['status'] = status
        row['label'] = status if age is None else f'{status} | {age:.1f}h'
        return row
    base = Path(config.get('base-dir', str(ROOT)))
    if base == ROOT and not mounted: return finish('MOUNT MISSING')
    if config.get('latest-symlink', 'true').lower() in ('false', '0', 'no', 'off'): return finish('NO LAST LINK')
    latest = base / name / config.get('latest-symlink-name', 'last')
    try:
        if not latest.is_symlink(): return finish('NO SNAPSHOT')
        target = latest.resolve(strict=True)
        if not target.is_dir(): return finish('BROKEN SNAPSHOT')
        row['snapshot'] = target.name
        try:
            dt = datetime.fromisoformat(target.name.replace('Z', '+00:00'))
            if dt.tzinfo is None: raise ValueError('no timezone')
            published = dt.timestamp()
            row['age_source'] = 'snapshot name'
        except ValueError:
            published = latest.lstat().st_mtime
            row['age_source'] = 'latest link mtime'
        age = max(0, (now - published) / 3600)
        row.update(age_hours=round(age, 1), published_at=utc(published))
        # Inspect only release metadata, not the package pool. No signature verification here.
        releases = list((target / 'dists').glob('*/InRelease'))
        releases += [p for p in (target / 'dists').glob('*/Release') if not (p.parent / 'InRelease').is_file()]
        if not releases: return finish('NO RELEASE', age)
        expiry = []
        for p in releases:
            if not p.is_file(): continue
            with p.open(encoding='utf-8', errors='replace') as f:
                for line in f:
                    if line.startswith('Valid-Until:'):
                        d = parsedate_to_datetime(line.split(':', 1)[1].strip())
                        if d.tzinfo is None: d = d.replace(tzinfo=timezone.utc)
                        expiry.append(d.timestamp())
                    if line.startswith(('MD5Sum:', 'SHA1:', 'SHA256:', 'SHA512:')): break
        if expiry:
            row['valid_until'] = utc(min(expiry))
            if min(expiry) <= now: return finish('EXPIRED', age)
        if published > now + 300: return finish('CLOCK CHECK', age)
        return finish('STALE' if age > CFG['stale_hours'] else 'CURRENT', age)
    except (OSError, RuntimeError, ValueError, TypeError):
        return finish('UNAVAILABLE')

def net_sample(previous, now):
    try:
        routes = [x.split() for x in Path('/proc/net/route').read_text().splitlines()[1:]]
        routes = [x for x in routes if len(x) > 6 and x[1] == '00000000' and int(x[3],16)&1]
        iface = min(routes, key=lambda x: int(x[6]))[0]
        counter = int((Path('/sys/class/net') / iface / 'statistics/rx_bytes').read_text())
        old = previous.get('network', {})
        dt = now - previous.get('generated_epoch', now)
        rate = None
        if old.get('interface') == iface and 0 < dt < 120 and counter >= old.get('rx_bytes', counter+1):
            rate = round((counter-old['rx_bytes'])*8/dt/1e6, 2)
        return {'interface': iface, 'rx_bytes': counter, 'rx_mbps': rate,
                'rx_label': f'{rate:.2f} Mb/s' if rate is not None else 'Sampling'}
    except (OSError, ValueError, IndexError, TypeError):
        return {'interface': None, 'rx_label': 'Unknown'}


def sync_progress(p, sync, repos, now):
    result = {'elapsed':'N/A', 'published':'N/A', 'repository':'N/A', 'activity':'Idle' if sync=='Idle' else sync}
    if sync not in ('Running','Starting','Manual sync'): return result
    start = timestamp(p.get('ExecMainStartTimestamp','')) if sync != 'Manual sync' else None
    candidates=[]
    known={r['id'] for r in repos}
    for entry in Path('/proc').glob('[0-9]*/cmdline'):
        try:
            args=entry.read_bytes().decode(errors='replace').strip('\0').split('\0')
            if not args or Path(args[0]).name!='proxmox-offline-mirror' or not {'mirror','snapshot'}.issubset(args): continue
            if not any(x in args for x in ('create','create-all')): continue
            age=int(run('ps','-p',entry.parent.name,'-o','etimes=').strip())
            repo=next((x for x in args[1:] if x in known),None)
            candidates.append((now-age,repo))
        except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired): continue
    if candidates:
        if not start or start>now: start=min(x[0] for x in candidates)
        explicit={x[1] for x in candidates if x[1]}
        if explicit: result['repository']=', '.join(sorted(explicit))
    if start and 0<=now-start:
        seconds=int(now-start); result['elapsed']=f'{seconds//3600:02d}:{seconds%3600//60:02d}:{seconds%60:02d}'
        count=0
        for r in repos:
            try:
                if datetime.fromisoformat(r['published_at']).timestamp()>=start: count+=1
            except (ValueError,TypeError,KeyError): pass
        result['published']=f'{count} / {len(repos)} observed'
    invocation=p.get('InvocationID','')
    if sync!='Manual sync' and re.fullmatch(r'[0-9a-fA-F]{32}',invocation) and invocation!='0'*32:
        try:
            lines=run('journalctl','_SYSTEMD_INVOCATION_ID='+invocation,'-n','120','-o','cat','--no-pager').splitlines()
            if lines:
                # Do not expose raw journal lines: they can include private URLs or credentials.
                result['activity']='Log active' if any(re.search(r'\b(GET|Progress|Downloading|Fetching)\b',x,re.I) for x in lines[-20:]) else 'Job running'
                if result['repository']=='N/A':
                    for line in reversed(lines):
                        hits=[r for r in known if re.search(r'(?<![\w.-])'+re.escape(r)+r'(?![\w.-])',line)]
                        if len(hits)==1:
                            result['repository']=hits[0]+' (log)'; break
        except (RuntimeError,subprocess.TimeoutExpired): pass
    if result['repository']=='N/A': result['repository']='Not identified'
    return result

def collect():
    global ROOT
    now = time.time()
    try: previous = json.loads(STATE.read_text())
    except (OSError, ValueError): previous = {}
    mirrors = mirror_config(Path(CFG['pom_config']).read_text())
    if not CFG['mirror_root']:
        first = next((c.get('base-dir') for c in mirrors.values() if c.get('base-dir')), None)
        if first: ROOT = Path(first)
    mounted = os.path.ismount(ROOT) if CFG['require_mount'] else ROOT.is_dir()
    repos = [repository(name, conf, now, mounted) for name, conf in sorted(mirrors.items())]
    current = sum(r['status'] == 'CURRENT' for r in repos)
    unit = CFG['sync_unit']; p = props(unit) if unit else {}
    timer = props(CFG['sync_timer']) if CFG['sync_timer'] else {}
    maint = props(CFG['maintenance_unit']) if CFG['maintenance_unit'] else {}
    if unit: success = last_success(unit, p, previous.get('last_success_epoch'))
    else:  # no sync service: the newest published snapshot is the last success
        stamps = []
        for r in repos:
            try: stamps.append(datetime.fromisoformat(r['published_at']).timestamp())
            except (TypeError, ValueError): pass
        success = max(stamps) if stamps else None
    active = unit and p.get('ActiveState') in ('active', 'activating', 'reloading') and p.get('SubState') != 'exited'
    if active: sync = 'Running' if p.get('SubState') != 'start-pre' else 'Starting'
    elif manual_sync_running(): sync = 'Manual sync'
    elif not unit: sync = 'Idle'
    elif not p or p.get('LoadState') != 'loaded': sync = 'Unknown'
    elif p.get('ActiveState') == 'failed' or p.get('Result') not in ('success', None, ''): sync = 'Failed'
    else: sync = 'Idle'
    next_run = timer.get('NextElapseUSecRealtime', '')
    next_epoch = timestamp(next_run) if timer.get('ActiveState') == 'active' and next_run not in ('', 'n/a') else None
    storage = {'state': 'MOUNT MISSING', 'used_label': 'N/A', 'free_label': 'N/A', 'usage_label': 'N/A'}
    if mounted:
        try:
            total, used, free = shutil.disk_usage(ROOT)
            avail = os.statvfs(ROOT); free = avail.f_bavail * avail.f_frsize
            usage = 100 * used / (used + free) if used + free else 0
            storage = {'state': 'LOW SPACE' if usage >= 90 else 'OK', 'total_bytes': total,
                       'used_bytes': used, 'free_bytes': free, 'usage_percent': round(usage, 1),
                       'used_label': f'{used/2**30:.1f} GiB', 'free_label': f'{free/2**30:.1f} GiB',
                       'usage_label': f'{usage:.1f}%'}
        except OSError: storage['state'] = 'UNAVAILABLE'
    if not CFG['maintenance_unit']: maint_label = 'Not used'
    else:
        maint_state = maint.get('ActiveState', 'unknown')
        if maint_state in ('active', 'activating') and maint.get('SubState') != 'exited': maint_label = 'Running'
        elif maint_state == 'failed' or maint.get('Result') not in ('success', None, ''): maint_label = 'Failed'
        elif maint.get('LoadState') != 'loaded': maint_label = 'Unknown'
        else: maint_label = 'Idle'
    timer_state = timer.get('ActiveState', 'unknown') if CFG['sync_timer'] else 'not used'
    data = {'generated_epoch': now, 'updated': local(now), 'generated_at': utc(now), 'service_version': VERSION,
            'repository_count': len(repos), 'current_count': current, 'attention_count': len(repos) - current,
            'repository_summary': f'{current} / {len(repos)}', 'repositories': repos,
            'sync': sync, 'last_job_result': p.get('Result', 'unknown') if unit else 'n/a', 'last_success_epoch': success,
            'last_success': local(success) if success else 'Unknown',
            'next_sync': local(next_epoch) if next_epoch else ('Unknown' if CFG['sync_timer'] else 'Not scheduled here'),
            'maintenance': maint_label, 'timer_state': timer_state, 'storage': storage, 'network': net_sample(previous, now)}
    bad = (current != len(repos) or storage['state'] != 'OK' or sync in ('Failed', 'Unknown') or maint_label in ('Failed', 'Unknown')
           or (CFG['sync_timer'] and timer_state != 'active'))
    data['health'] = 'ATTENTION' if bad else 'OK'
    data['progress'] = sync_progress(p, sync, repos, now)
    STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_suffix('.tmp')
    tmp.write_text(json.dumps(data, indent=2) + '\n'); tmp.chmod(0o644); tmp.replace(STATE)
    print(f"{data['health']}: {data['repository_summary']} current; sync {sync}")


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def do_GET(self):
        if self.client_address[0] not in CFG['allowed']:
            self.send_error(403); return
        if self.path != '/api/v1/status':
            self.send_error(404); return
        try:
            raw = STATE.read_bytes(); data = json.loads(raw)
            if not 0 <= time.time() - data['generated_epoch'] <= 75: raise ValueError('stale collection')
        except (OSError, ValueError, KeyError, TypeError):
            self.send_error(503, 'Telemetry unavailable or stale'); return
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers(); self.wfile.write(raw)

    def log_message(self, fmt, *args):
        if args and len(args) > 1 and str(args[1]) == '200': return
        super().log_message(fmt, *args)


if __name__ == '__main__':
    if sys.argv[1:] == ['collect']: collect()
    elif sys.argv[1:] == ['serve']: HTTPServer((CFG['bind'], int(CFG['port'])), Handler).serve_forever()
    else: raise SystemExit('Usage: hxmirror_status.py collect|serve')
