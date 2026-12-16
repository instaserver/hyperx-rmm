"""Protection & compliance data, written to /var/lib/hyperx-rmm/ops/compliance.json by the root collector.

- Certificates: every certificate in this server's Nginx Proxy Manager (the HyperX RMM URL's own included), plus any
  extra TLS endpoints added on the compliance page (saved in /etc/hyperx-rmm/compliance/endpoints.json).
- Windows Update and Linux patches: the agents' own patch scans (Sentinel patch reports).
- Backups: once the Proxmox integration is set up, the newest recovery point of every VM and container on each Proxmox
  Backup Server datastore that a Proxmox VE 'pbs' storage points at (read through the Proxmox connector with the
  read-only PBS token), plus non-OK backup tasks of the last 7 days. Until then the section says so.

HyperX Ops built this file with a lab script and a fixed list of the lab's domains; HyperX RMM reads everything from the
installed server and its settings.
"""
import concurrent.futures, datetime, json, os, pathlib, re, socket, ssl, subprocess, tempfile, time, urllib.parse

REFRESH = 300            # seconds between certificate checks; patch rows are refreshed on every run
# Certificate and backup thresholds: Settings -> Warnings & thresholds (src/common/hxalerts.py).
BACKUP_REFRESH = 300     # seconds between backup scans


def cert_row(name, expires, now, source, policy=None):
    """One certificate row: level by days left (Settings -> Warnings & thresholds; 30-day warning, 7-day critical)."""
    import hxalerts as A
    policy = policy or A.load()
    if expires is None:
        return dict(name=name, level='unknown', status='Expiry unknown', days=None, expires=None, source=source)
    days = int((expires - now) // 86400)
    if expires <= now:
        level, status = A.level('cert.expired', policy), 'Expired'
    elif A.on('cert.expiring_soon', policy) and days <= A.value('cert.expiring_soon', policy):
        level, status = A.level('cert.expiring_soon', policy), f'Expires in {days} days'
    elif A.on('cert.expiring', policy) and days <= A.value('cert.expiring', policy):
        level, status = A.level('cert.expiring', policy), f'Expires in {days} days'
    else:
        level, status = 'healthy', 'Valid'
    return dict(name=name, level=level, status=status, days=days, expires=expires, source=source)


def npm_expiry(value):
    """Nginx Proxy Manager reports expires_on as 'YYYY-MM-DD HH:MM:SS' (UTC)."""
    try:
        return datetime.datetime.strptime(str(value)[:19], '%Y-%m-%d %H:%M:%S').replace(tzinfo=datetime.timezone.utc).timestamp()
    except ValueError:
        return None


def npm_rows(certs, now):
    rows = []
    for c in certs[:500]:
        if not isinstance(c, dict):
            continue
        names = [d for d in c.get('domain_names') or [] if isinstance(d, str)]
        name = ', '.join(names[:3]) + (f' (+{len(names) - 3})' if len(names) > 3 else '') or str(c.get('nice_name') or 'Certificate')[:120]
        kind = "Let's Encrypt" if c.get('provider') == 'letsencrypt' else 'Custom'
        rows.append(cert_row(name[:200], npm_expiry(c.get('expires_on')), now, 'Nginx Proxy Manager · ' + kind))
    return rows


def not_after(der):
    """Expiry of a DER certificate (openssl is part of every HyperX RMM install)."""
    r = subprocess.run(['/usr/bin/openssl', 'x509', '-inform', 'DER', '-noout', '-enddate'], input=der,
                       capture_output=True, timeout=10, check=True)
    text = r.stdout.decode().strip().split('=', 1)[1]
    return datetime.datetime.strptime(text, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=datetime.timezone.utc).timestamp()


def probe(endpoint, now):
    """Read the certificate an endpoint serves. Not validated on purpose: an expired or private certificate is what
    this check reports on."""
    host, port = endpoint.rsplit(':', 1)
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, int(port)), timeout=8) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            der = t.getpeercert(binary_form=True)
        return cert_row(endpoint, not_after(der), now, 'TLS endpoint')
    except Exception as e:  # unreachable endpoints are shown, never dropped
        row = cert_row(endpoint, None, now, 'TLS endpoint')
        why = ('name not found' if isinstance(e, socket.gaierror) else 'timed out' if isinstance(e, (TimeoutError, socket.timeout))
               else 'connection refused' if isinstance(e, ConnectionRefusedError) else 'TLS handshake failed' if isinstance(e, ssl.SSLError)
               else type(e).__name__)
        row.update(level='critical', status='Unreachable (' + why + ')')
        return row


def endpoints():
    import hxcompliance
    try:
        return hxcompliance.load()
    except (OSError, ValueError):
        return None


def certificates(npm_hosts, opener_module, now):
    rows, notes = [], []
    try:
        _, certs = npm_hosts(opener_module)
        rows += npm_rows(certs, now)
    except Exception:
        notes.append('Nginx Proxy Manager certificates unavailable')
    extra = endpoints()
    if extra is None:
        notes.append('The list of extra endpoints could not be read')
    elif extra:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            rows += list(ex.map(lambda e: probe(e, now), extra))
    order = {'critical': 0, 'warning': 1, 'unknown': 2, 'healthy': 3}
    rows.sort(key=lambda r: (order.get(r['level'], 2), r['days'] if r['days'] is not None else 10 ** 6, r['name']))
    return dict(rows=rows, notes=notes, sampled=now)


# ---------------------------------------------------------------------------------------------- backups (Phase 4)
# Port of HyperX Ops' direct PBS inventory. Ops mapped its one PBS storage to a fixed host and datastore; HyperX RMM
# maps every Proxmox VE storage of type pbs whose server is the connected Proxmox Backup Server, with the datastore and
# namespace from that storage's own configuration. Nothing is written anywhere; the tokens stay in the connector.
def _num(v):
    try:
        if isinstance(v, bool):
            return None
        x = float(v)
        return x if x == x and x >= 0 else None
    except (TypeError, ValueError):
        return None


def _addresses(host):
    try:
        return {r[4][0] for r in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
    except OSError:
        return set()


def pbs_snapshots(read, storage, store, ns, now):
    path = '/admin/datastore/' + urllib.parse.quote(store, safe='') + '/snapshots'
    if ns:
        path += '?' + urllib.parse.urlencode({'ns': ns})
    rows = read('pbs', path)
    if not isinstance(rows, list):
        raise ValueError('Unexpected PBS snapshot response')
    snaps, skipped = [], 0
    for x in rows:
        if not isinstance(x, dict):
            raise ValueError('Invalid PBS snapshot entry')
        typ, ident = x.get('backup-type'), str(x.get('backup-id', ''))
        if typ not in ('vm', 'ct'):
            continue
        ts, size = _num(x.get('backup-time')), _num(x.get('size'))
        if not re.fullmatch(r'[0-9]+', ident) or not ts or ts > now + 300 or size is None or size <= 1:
            skipped += 1
            continue
        ver = x.get('verification')
        snaps.append(dict(volid=f'{storage}:backup/{typ}/{ident}/{int(ts)}', ctime=ts, size=size, storage=storage,
                          verification={'state': ver.get('state') if isinstance(ver, dict) else None}))
    return snaps, skipped


def backup_rows(exclude, guests, snaps, tasks, complete, now, policy=None):
    import hxalerts as A
    policy = policy or A.load()
    out, latest = [], {}
    for x in snaps:
        m = re.search(r':backup/(vm|ct)/(\d+)/', str(x.get('volid', '')))
        ts = _num(x.get('ctime'))
        if not m or not ts or ts > now + 300 or (_num(x.get('size')) or 0) <= 1:
            continue
        key = (m[1], int(m[2])); prev = latest.get(key)
        if not prev or ts > prev[0]:
            ver = x.get('verification')
            latest[key] = (ts, x.get('storage', ''), ver.get('state') if isinstance(ver, dict) else None)
    for g in guests:
        if not isinstance(g, dict) or g.get('type') not in ('qemu', 'lxc') or g.get('template') in (1, '1', True):
            continue
        try:
            vmid = int(g['vmid'])
        except (KeyError, TypeError, ValueError):
            continue
        v = latest.get(('vm' if g['type'] == 'qemu' else 'ct', vmid))
        age = round(max(0, now - v[0]) / 3600, 2) if v else None
        # Only failures attributed to this guest; a newer recovery point supersedes an older failure.
        failed = [t for t in tasks if str(t.get('id')) == str(vmid) and _num(t.get('endtime')) and t.get('status') and t.get('status') != 'OK' and (not v or float(t['endtime']) >= v[0])]
        ver = v[2] if v else None
        verification = 'Verified' if ver == 'ok' else 'Verification failed' if ver in ('failed', 'error') else 'Not reported' if v else '—'
        if vmid in exclude: lev, label = 'disabled', 'Excluded by policy'
        elif failed and A.on('backup.failed', policy): lev, label = A.level('backup.failed', policy), 'Recent backup task failed / non-OK'
        elif ver in ('failed', 'error') and A.on('backup.verify_failed', policy): lev, label = A.level('backup.verify_failed', policy), 'Latest snapshot verification failed'
        elif v: lev, label = ((A.level('backup.overdue', policy), 'Backup overdue') if A.on('backup.overdue', policy) and age >= A.value('backup.overdue', policy)
                              else (A.level('backup.aging', policy), 'Backup aging') if A.on('backup.aging', policy) and age >= A.value('backup.aging', policy) else ('healthy', 'Current'))
        else: lev, label = (A.level('backup.missing', policy), 'No completed PBS backup') if complete else ('unknown', 'Backup visibility incomplete')
        out.append(dict(name=str(g.get('name') or vmid)[:120], vmid=vmid, node=str(g.get('node') or 'Unknown')[:63], last=v[0] if v else None, age_hours=age,
                        storage=v[1] if v else None, level=lev, status=label, verification=verification))
    return sorted(out, key=lambda x: x['vmid'])


def backups(read, px_status, now=None):
    """read(target, path) -> data, through the Proxmox connector. px_status: the connector's status answer."""
    now = time.time() if now is None else now
    notes, tasks, snaps, guests, scanned = [], [], [], [], []
    complete, task_ok, skipped = True, True, 0
    pbs = (px_status or {}).get('pbs') or {}
    exclude = set((px_status or {}).get('backup_exclude') or [])
    try:
        guests = read('pve', '/cluster/resources?type=vm'); nodes = read('pve', '/cluster/status'); stores = read('pve', '/storage')
        online = [r['name'] for r in nodes if r.get('type') == 'node' and r.get('online') in (1, '1', True)]
        pbs_stores = [s for s in stores if isinstance(s, dict) and s.get('type') == 'pbs' and s.get('disable') not in (1, '1', True)]
        if not pbs_stores:
            complete = False; notes.append('No enabled Proxmox Backup Server storage in Proxmox VE')
        elif not pbs.get('configured'):
            complete = False; notes.append('Connect Proxmox Backup Server (Integrations › Proxmox) to check backups')
        else:
            host = str(pbs.get('endpoint') or '').rsplit(':', 1)[0].lower()
            mine = _addresses(host) | {host}
            for s in pbs_stores:
                name, server = str(s.get('storage')), str(s.get('server', '')).lower()
                if server != host and not (_addresses(server) & mine):
                    notes.append(name + ': points at another backup server (' + server[:80] + '), not checked'); complete = False; continue
                try:
                    rows, ignored = pbs_snapshots(read, name, str(s.get('datastore', '')), str(s.get('namespace') or ''), now); skipped += ignored
                    if rows:
                        snaps.extend(rows); scanned.append(name)
                    else:
                        complete = False; notes.append('No completed VM/CT backups on ' + name)
                except Exception:
                    complete = False; notes.append(name + ': Proxmox Backup Server inventory unavailable (connection, token rights or response)')
        if skipped:
            notes.append(f'{skipped} incomplete or invalid VM/CT backup entries ignored')
        for n in [r['name'] for r in nodes if r.get('type') == 'node']:
            if n not in online:
                task_ok = False; notes.append('Task history unavailable: ' + n); continue
            try:
                for start in range(0, 2000, 100):
                    rows = read('pve', '/nodes/' + urllib.parse.quote(n, safe='') + '/tasks?' + urllib.parse.urlencode(
                        {'typefilter': 'vzdump', 'source': 'archive', 'since': int(now - 7 * 86400), 'limit': 100, 'start': start}))
                    tasks.extend(x for x in rows if isinstance(x, dict))
                    if len(rows) < 100:
                        break
                else:
                    task_ok = False; notes.append('Task history truncated: ' + n)
            except Exception:
                task_ok = False; notes.append('Task history unavailable: ' + n)
    except Exception:
        complete = False; task_ok = False; notes.append('Proxmox VE inventory or storage unavailable')
    failed = [dict(node=str(t.get('node') or 'Unknown')[:63], guest=str(t.get('id') or 'Batch / unspecified')[:63], time=float(t['endtime']), status=str(t.get('status'))[:200])
              for t in tasks if _num(t.get('endtime')) and t.get('status') and t['status'] != 'OK']
    return dict(available=True, rows=backup_rows(exclude, guests, snaps, tasks, complete, now), failed=sorted(failed, key=lambda x: x['time'], reverse=True)[:200],
                failed_count=len(failed), complete=complete, task_complete=task_ok, stores=scanned, notes=notes, sampled=now, snapshot_count=len(snaps))


def build(old, now, npm_hosts, opener_module, patch_rows, proxmox, backup_scan=None):
    old = old if isinstance(old, dict) and not old.get('stale') else {}
    certs = old.get('certificates')
    if not isinstance(certs, dict) or not 0 <= now - (certs.get('sampled') or 0) < REFRESH:
        certs = certificates(npm_hosts, opener_module, now)
    backups_ = old.get('backups') if proxmox and isinstance(old.get('backups'), dict) and old['backups'].get('available') else None
    if proxmox and backup_scan and (backups_ is None or not 0 <= now - (backups_.get('sampled') or 0) < BACKUP_REFRESH):
        try:
            backups_ = backup_scan(now)
        except Exception:
            backups_ = None
    if backups_ is None:
        backups_ = dict(available=bool(proxmox), rows=[], failed=[], failed_count=0, complete=False, task_complete=False,
                        notes=['Backup checks appear once the Proxmox integration is set up.' if not proxmox else
                               'Backup data is not collected yet.'])
    return dict(schema=1, sampled=now, certificates=certs, backups=backups_,
                updates=patch_rows(old.get('updates') or [], now))


def write(path, data):
    path = pathlib.Path(path)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.compliance.')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(data, f, allow_nan=False)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def collect(root, opener_module, proxmox, now=None):
    """Called by ops4.collect(); never raises into it."""
    from native import npm_hosts
    from sentinel import protocol
    now = time.time() if now is None else now
    try:
        old = json.loads((pathlib.Path(root) / 'compliance.json').read_text())
    except (OSError, ValueError):
        old = {}
    scan = None
    if proxmox and hasattr(opener_module, 'proxmox_read'):
        scan = lambda t: backups(opener_module.proxmox_read, opener_module.proxmox_state().get('status'), t)
    data = build(old, now, npm_hosts, opener_module, protocol.compliance_rows, proxmox, scan)
    write(pathlib.Path(root) / 'compliance.json', data)
    return data
