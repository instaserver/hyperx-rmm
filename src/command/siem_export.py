"""HyperX RMM SIEM export 1.0.0: audit and security events to a SIEM over syslog, as CEF or JSON (Wazuh, Splunk,
Graylog, Elastic, QRadar, Sentinel through a syslog collector).

Optional, off until an administrator saves the wizard on the Integrations page. Read only: it reads HyperX RMM's own
records and sends copies; nothing on a device changes.

What is sent
    audit            every record of the audit log (Administration > Audit log): sign-ins, failed and refused
                     sign-ins, account changes, commands, patching, remote sessions, settings. Read from the
                     append-only audit database; each message carries the record number and its chain hash.
    incidents        Sentinel incident changes (opened, resolved), with their severity.
    vulnerabilities  a vulnerability found on a device (first seen) and the same finding fixed (resolved).

Settings (/etc/hyperx-rmm/integrations/siem.json, root only, 0600; nothing secret in it)
    {"enabled": true, "host": "siem.example.com", "port": 6514, "transport": "tls"|"tcp"|"udp",
     "format": "cef"|"json", "facility": 16, "pin": "<sha256 of a self-signed certificate>"|null,
     "sources": {"audit": true, "incidents": true, "vulnerabilities": true}, "min_severity": 0,
     "changed": ..., "changed_by": ...}

Delivery state (/var/lib/hyperx-rmm/command/siem-state.json): the last audit record and incident event sent, the
vulnerability findings already reported, counters and the last error. A record is only marked sent once the SIEM
accepted the connection and the bytes were written, so nothing is skipped while the SIEM is down: the backlog is sent
when it comes back (UDP cannot confirm delivery; prefer TCP or TLS).

Message: an RFC 5424 syslog line, newline-terminated, with the CEF or JSON event as its message:
    <PRI>1 2026-12-16T18:00:00.000Z RMM01 hyperx-rmm - audit - CEF:0|HyperX|HyperX RMM|1.0.0|identity.signin|...
"""
import hashlib, json, os, pathlib, re, socket, ssl, threading, time

VERSION = '1.0.0'
DIR = pathlib.Path(os.environ.get('HX_INTEGRATIONS_DIR', '/etc/hyperx-rmm/integrations'))
FILE = DIR / 'siem.json'
STATE = pathlib.Path(os.environ.get('HX_SIEM_STATE', '/var/lib/hyperx-rmm/command/siem-state.json'))
SENTINEL = pathlib.Path(os.environ.get('HX_SENTINEL_JSON', '/var/lib/hyperx-rmm/ops/sentinel.json'))
VULN = pathlib.Path(os.environ.get('HX_VULN_SNAPSHOT', '/var/lib/hyperx-rmm/ops/vulnerabilities.json'))
TRANSPORTS = ('tls', 'tcp', 'udp')
FORMATS = ('cef', 'json')
SOURCES = ('audit', 'incidents', 'vulnerabilities')
DEFAULT_PORT = {'tls': 6514, 'tcp': 514, 'udp': 514}
HOSTNAME = re.compile(r'[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*\.?\Z')
FPR = re.compile(r'[0-9a-f]{64}\Z')
POLL = 10              # seconds between rounds
BATCH = 500            # messages per round at most
UDP_MAX = 8000         # bytes: a larger UDP message is cut
MAX_SEEN = 50000       # vulnerability findings remembered
TIMEOUT = 10
LOCK = threading.RLock()
CTX = {}


class Problem(ValueError):
    def __init__(self, msg, **detail): super().__init__(msg); self.detail = detail


def need(ok, msg, **detail):
    if not ok: raise Problem(msg, **detail)


# ---------------------------------------------------------------------------------------------- files
def _read(path):
    try:
        st = path.stat()
        if st.st_uid not in (0, os.getuid()): return None
        d = json.loads(path.read_text())
        return d if isinstance(d, dict) else None
    except (OSError, ValueError): return None


def _write(path, d):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name('.' + path.name + '.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(d, f, indent=1)
    os.chmod(tmp, 0o600); os.replace(tmp, path)


def settings(): return _read(FILE)


def state():
    d = _read(STATE) or {}
    d.setdefault('audit_seq', None); d.setdefault('incident_id', None); d.setdefault('vulns', None)
    d.setdefault('sent', 0); d.setdefault('last_sent', None); d.setdefault('last_error', None); d.setdefault('error_since', None)
    return d


# ---------------------------------------------------------------------------------------------- validation
def clean(body, old=None):
    need(isinstance(body, dict), 'Invalid request')
    host = body.get('host'); need(isinstance(host, str) and HOSTNAME.fullmatch(host.strip()) and len(host.strip()) <= 253, 'Enter the SIEM\'s host name or IP address, for example siem.example.com')
    transport = body.get('transport'); need(transport in TRANSPORTS, 'Choose TLS, TCP or UDP')
    port = body.get('port', DEFAULT_PORT[transport]); need(type(port) is int and 1 <= port <= 65535, 'Port: 1 to 65535')
    fmt = body.get('format'); need(fmt in FORMATS, 'Choose CEF or JSON')
    fac = body.get('facility', 16); need(type(fac) is int and 0 <= fac <= 23, 'Facility: 0 to 23 (16 is local0)')
    src = body.get('sources'); need(isinstance(src, dict), 'Choose what to send')
    sources = {k: src.get(k) is True for k in SOURCES}; need(any(sources.values()), 'Choose at least one kind of event to send')
    sev = body.get('min_severity', 0); need(type(sev) is int and 0 <= sev <= 10, 'Minimum severity: 0 to 10')
    pin = body.get('pin') or None
    need(pin is None or isinstance(pin, str) and FPR.fullmatch(pin), 'Invalid certificate fingerprint')
    if transport != 'tls': pin = None
    return dict(enabled=True, host=host.strip().rstrip('.').lower(), port=port, transport=transport, format=fmt, facility=fac,
                sources=sources, min_severity=sev, pin=pin)


# ---------------------------------------------------------------------------------------------- formatting
def _cef_head(v): return str(v).replace('\\', '\\\\').replace('|', '\\|').replace('\r', ' ').replace('\n', ' ')


def _cef_ext(v): return str(v).replace('\\', '\\\\').replace('=', '\\=').replace('\r', '\\r').replace('\n', '\\n')


def syslog_severity(sev):
    """CEF severity 0..10 to a syslog severity (2 critical .. 6 informational)."""
    return 2 if sev >= 9 else 3 if sev >= 7 else 4 if sev >= 5 else 5 if sev >= 3 else 6


def iso(ts):
    ts = float(ts)
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(ts)) + '.%03dZ' % int((ts % 1) * 1000)


def server_name():
    try:
        import hxsettings
        n = hxsettings.SERVER_ADDRESS or hxsettings.OPS_HOST
    except Exception: n = ''
    n = re.sub(r'[^A-Za-z0-9.-]', '', str(n or socket.gethostname()))[:255]
    return n or '-'


def cef(ev):
    """One event dict (kind, signature, name, severity, ts, ext) as a CEF line."""
    ext = ' '.join(f'{k}={_cef_ext(v)}' for k, v in ev['ext'].items() if v not in (None, ''))
    return 'CEF:0|HyperX|HyperX RMM|%s|%s|%s|%d|%s' % (_cef_head(VERSION), _cef_head(ev['signature'])[:100], _cef_head(ev['name'])[:512], ev['severity'], ext)


def as_json(ev):
    d = dict(source='hyperx-rmm', kind=ev['kind'], event=ev['signature'], name=ev['name'], severity=ev['severity'], time=iso(ev['ts']))
    d.update({k: v for k, v in ev.get('fields', {}).items() if v not in (None, '')})
    return json.dumps(d, separators=(',', ':'), ensure_ascii=False, sort_keys=True)


_CLIENTS = {'at': 0, 'map': {}, 'names': {}}


def client_name(device):
    """HX CLIENTS 1.0: the client a device belongs to, so a SIEM can route events per customer. None on a server with
    one client, for events without a device, or when the clients store cannot be read."""
    if not device:
        return None
    now = time.time()
    if now - _CLIENTS['at'] > 60:
        try:
            import hxclients
            names = hxclients.names()
            _CLIENTS.update(at=now, map=hxclients.mapping() if len(names) > 1 else {}, names=names if len(names) > 1 else {})
        except Exception:
            _CLIENTS.update(at=now, map={}, names={})
    if not _CLIENTS['names']:
        return None
    cid = _CLIENTS['map'].get(str(device).upper(), (1, None))[0]
    return _CLIENTS['names'].get(cid)


def tag_client(ev):
    """The event with its device's client added (cs6 in CEF, client in JSON)."""
    name = client_name((ev.get('fields') or {}).get('device') or (ev.get('ext') or {}).get('dhost'))
    if not name:
        return ev
    return dict(ev, ext=dict(ev.get('ext') or {}, cs6Label='client', cs6=name), fields=dict(ev.get('fields') or {}, client=name))


def line(ev, cfg, host=None):
    """The full syslog line (bytes, newline-terminated)."""
    ev = tag_client(ev)
    pri = int(cfg.get('facility', 16)) * 8 + syslog_severity(ev['severity'])
    body = cef(ev) if cfg.get('format') == 'cef' else as_json(ev)
    body = body.replace('\r', ' ').replace('\n', ' ')
    msgid = ev['kind'][:32]
    raw = f'<{pri}>1 {iso(ev["ts"])} {host or server_name()} hyperx-rmm - {msgid} - {body}'.encode('utf-8', 'replace')
    if cfg.get('transport') == 'udp' and len(raw) > UDP_MAX: raw = raw[:UDP_MAX]
    return raw + b'\n'


# ---------------------------------------------------------------------------------------------- events
AUDIT_SEV = {'ok': 3, 'failed': 5, 'error': 6, 'refused': 7}
SIGNIN = re.compile(r'(^|\.)(signin|sign-in|login|logon|mfa|totp|two-factor|password)', re.I)


def audit_event(r):
    """An audit record (dict with the hxaudit fields plus hash) as an event."""
    result = r.get('result') or 'ok'; sev = AUDIT_SEV.get(result, 3)
    if result != 'ok' and r.get('service') == 'identity' and SIGNIN.search(r.get('action') or ''): sev = 8
    sig = '%s.%s' % (r.get('service'), r.get('action'))
    name = '%s %s%s' % (r.get('service'), r.get('action'), '' if result == 'ok' else ' (' + result + ')')
    ext = dict(rt=int(r['ts']) if r.get('ts') else None, suser=r.get('actor'), src=r.get('client') if _ip(r.get('client')) else None,
               shost=None if _ip(r.get('client')) else r.get('client'), act=r.get('action'), outcome=result,
               cs1Label='service', cs1=r.get('service'), cs2Label='target', cs2=r.get('target'), cs3Label='recordedBy', cs3=r.get('origin'),
               cs4Label='chainHash', cs4=r.get('hash'), cn1Label='auditSeq', cn1=r.get('seq'), msg=r.get('detail') if r.get('detail') not in ('{}', None) else None,
               deviceExternalId='audit:%s' % r.get('seq'))
    ts = (r.get('ts') or 0) / 1000 if (r.get('ts') or 0) > 1e11 else (r.get('ts') or time.time())
    if ext['rt'] and ext['rt'] < 1e11: ext['rt'] = int(ext['rt'] * 1000)
    fields = dict(seq=r.get('seq'), service=r.get('service'), action=r.get('action'), actor=r.get('actor'), client=r.get('client'),
                  target=r.get('target'), result=result, recorded_by=r.get('origin'), hash=r.get('hash'), detail=_maybe_json(r.get('detail')))
    return dict(kind='audit', signature=sig, name=name, severity=sev, ts=ts, ext=ext, fields=fields)


def _ip(v):
    import ipaddress
    try: ipaddress.ip_address(str(v)); return True
    except ValueError: return False


def _maybe_json(v):
    try: return json.loads(v) if isinstance(v, str) and v.startswith('{') else v
    except ValueError: return v


INCIDENT_SEV = {'critical': 9, 'warning': 6, 'unknown': 4, 'healthy': 2, 'clear': 2, 'ok': 2}


def incident_event(e):
    level = str(e.get('level') or 'unknown').lower(); sev = INCIDENT_SEV.get(level, 4)
    subject = str(e.get('subject') or '')[:200]; message = str(e.get('message') or '')[:500]
    ext = dict(rt=int(float(e.get('ts') or time.time()) * 1000), cs1Label='subject', cs1=subject, cs2Label='level', cs2=level,
               cs3Label='incidentKey', cs3=str(e.get('key') or '')[:200], msg=message, dhost=_host_of(e.get('key')), deviceExternalId='incident:%s' % e.get('id'))
    return dict(kind='incident', signature='sentinel.incident.' + level, name=f'Incident {level}: {subject}', severity=sev, ts=float(e.get('ts') or time.time()),
                ext=ext, fields=dict(id=e.get('id'), key=e.get('key'), subject=subject, level=level, message=message, device=_host_of(e.get('key'))))


def _host_of(key):
    m = re.match(r'(?:host|agent|resource|patch|posture|cert|vm)[:.]([A-Za-z0-9][A-Za-z0-9_.-]{0,62})', str(key or ''))
    return m.group(1) if m else None


VULN_SEV = {'critical': 9, 'high': 7, 'medium': 5, 'low': 3, 'none': 1}


def vuln_event(c, h, resolved=False, now=None):
    level = 'resolved' if resolved else c.get('level', 'medium'); sev = 1 if resolved else VULN_SEV.get(c.get('level'), 5)
    if not resolved and c.get('kev'): sev = max(sev, 8)
    cve = c.get('cve'); host = h.get('host')
    ext = dict(rt=int((now or time.time()) * 1000), dhost=host, cs1Label='cve', cs1=cve, cs2Label='package', cs2=h.get('package') or c.get('package'),
               cs3Label='installed', cs3=h.get('installed'), cs4Label='fixedIn', cs4=h.get('fixed'), cs5Label='knownExploited', cs5='yes' if c.get('kev') else None,
               cfp1Label='cvss', cfp1=c.get('cvss'), msg=(c.get('summary') or '')[:400] or None, deviceExternalId=f'vuln:{cve}:{host}')
    name = f'Vulnerability {"fixed" if resolved else "found"}: {cve} on {host}'
    return dict(kind='vulnerability', signature='vulnerability.' + ('resolved' if resolved else 'found'), name=name, severity=sev, ts=now or time.time(), ext=ext,
                fields=dict(cve=cve, device=host, level=level, cvss=c.get('cvss'), package=h.get('package') or c.get('package'), installed=h.get('installed'),
                            fixed_in=h.get('fixed'), known_exploited=bool(c.get('kev')), summary=(c.get('summary') or '')[:400]))


# ---------------------------------------------------------------------------------------------- collecting
def audit_rows(after, limit, db=None):
    """Audit records after a record number (read-only connection). Returns [] when the log cannot be read."""
    try:
        import hxaudit
        c = hxaudit.connect(db, write=False)
        try:
            return [dict(r) for r in c.execute('SELECT seq,ts,service,origin,actor,client,action,target,result,detail,hash FROM events WHERE seq>? ORDER BY seq LIMIT ?', (after, limit))]
        finally: c.close()
    except Exception: return []


def audit_head(db=None, since=None):
    """The newest record number (or the last one before `since`, epoch seconds)."""
    try:
        import hxaudit
        c = hxaudit.connect(db, write=False)
        try:
            if since is None: r = c.execute('SELECT max(seq) FROM events').fetchone()
            else:
                ts = c.execute('SELECT ts FROM events ORDER BY seq DESC LIMIT 1').fetchone()
                scale = 1000 if ts and ts[0] > 1e11 else 1
                r = c.execute('SELECT max(seq) FROM events WHERE ts<?', (since * scale,)).fetchone()
            return int(r[0] or 0)
        finally: c.close()
    except Exception: return 0


def _load_json(path):
    try:
        d = json.loads(path.read_text()); return d if isinstance(d, dict) else {}
    except (OSError, ValueError): return {}


def vuln_keys(snapshot):
    """{"CVE|HOST": (cve row, host row)} for every open, not accepted finding in the vulnerability snapshot."""
    out = {}
    if not snapshot.get('enabled', True): return out
    for c in snapshot.get('cves') or []:
        if not isinstance(c, dict) or not c.get('cve'): continue
        for h in c.get('hosts') or []:
            if isinstance(h, dict) and h.get('host') and not h.get('accepted'): out[f'{c["cve"]}|{h["host"]}'] = (c, h)
    return out


def pending(cfg, st, now=None, audit_db=None):
    """The events not sent yet, oldest first, and the state to keep once they were sent. Cursors start at 'now' the
    first time a source is turned on (see start_cursors), so turning the export on never floods the SIEM."""
    now = now or time.time(); out = []; new = dict(st); src = cfg.get('sources') or {}
    if src.get('audit') and st.get('audit_seq') is not None:
        rows = audit_rows(st['audit_seq'], BATCH, audit_db)
        for r in rows: out.append(audit_event(r))
        if rows: new['audit_seq'] = rows[-1]['seq']
    if src.get('incidents') and st.get('incident_id') is not None:
        evs = sorted((e for e in (_load_json(SENTINEL).get('events') or []) if isinstance(e, dict) and type(e.get('id')) is int and e['id'] > st['incident_id']), key=lambda e: e['id'])
        for e in evs[:BATCH]: out.append(incident_event(e))
        if evs: new['incident_id'] = evs[:BATCH][-1]['id']
    if src.get('vulnerabilities') and st.get('vulns') is not None:
        snap = _load_json(VULN)
        if snap.get('cves') is not None:
            cur = vuln_keys(snap); seen = st['vulns']
            if isinstance(seen, dict):
                for k, (c, h) in cur.items():
                    if k not in seen: out.append(vuln_event(c, h, False, now))
                for k, v in seen.items():
                    if k not in cur: out.append(vuln_event(dict(cve=k.split('|')[0], level=v), dict(host=k.split('|', 1)[1]), True, now))
            new['vulns'] = dict(list({k: c.get('level', 'medium') for k, (c, h) in cur.items()}.items())[:MAX_SEEN])
    sev = int(cfg.get('min_severity') or 0)
    return [e for e in out if e['severity'] >= sev], new


def start_cursors(cfg, st, backfill_days=0, now=None, audit_db=None):
    """Set the starting point of each source that has none: now, or `backfill_days` ago for the audit log."""
    now = now or time.time(); src = cfg.get('sources') or {}; st = dict(st)
    if src.get('audit') and st.get('audit_seq') is None:
        st['audit_seq'] = audit_head(audit_db, now - backfill_days * 86400 if backfill_days else None)
    if src.get('incidents') and st.get('incident_id') is None:
        ids = [e.get('id') for e in (_load_json(SENTINEL).get('events') or []) if isinstance(e, dict) and type(e.get('id')) is int]
        st['incident_id'] = max(ids) if ids and not backfill_days else (min(ids) - 1 if ids else 0)
    if src.get('vulnerabilities') and st.get('vulns') is None:
        st['vulns'] = {} if backfill_days else {k: c.get('level', 'medium') for k, (c, h) in vuln_keys(_load_json(VULN)).items()}
    for k, name in (('audit', 'audit_seq'), ('incidents', 'incident_id'), ('vulnerabilities', 'vulns')):
        if not src.get(k): st[name] = None  # a source turned off starts again from "now" when turned back on
    return st


# ---------------------------------------------------------------------------------------------- sending
def peer_cert(host, port):
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as raw, ctx.wrap_socket(raw, server_hostname=host) as s:
            import integrations
            return integrations.describe_cert(s.getpeercert(binary_form=True))
    except (OSError, ssl.SSLError, ImportError): return None


def friendly(e):
    s = str(e)
    if isinstance(e, ssl.SSLCertVerificationError): return 'certificate not trusted'
    if isinstance(e, ssl.SSLError): return 'TLS error: ' + (getattr(e, 'reason', None) or s)[:80]
    if isinstance(e, socket.gaierror): return 'name not found'
    if isinstance(e, ConnectionRefusedError): return 'connection refused'
    if isinstance(e, (TimeoutError, socket.timeout)) or 'timed out' in s: return 'timed out'
    if isinstance(e, OSError) and e.errno == 113: return 'no route to host'
    return type(e).__name__


def send(cfg, lines, connect=None):
    """Write the lines to the SIEM. Raises Problem (with the certificate to trust when TLS verification fails)."""
    if not lines: return 0
    host, port, transport = cfg['host'], int(cfg['port']), cfg['transport']
    if connect: return connect(cfg, lines)
    if transport == 'udp':
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
            fam, _, _, _, addr = infos[0]
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                s.settimeout(TIMEOUT)
                for ln in lines: s.sendto(ln, addr)
        except OSError as e: raise Problem(f'Cannot send to {host}:{port}/udp ({friendly(e)})')
        return len(lines)
    try: raw = socket.create_connection((host, port), timeout=TIMEOUT)
    except OSError as e: raise Problem(f'Cannot reach {host}:{port}/tcp ({friendly(e)})')
    try:
        s = raw
        if transport == 'tls':
            ctx = ssl.create_default_context()
            if cfg.get('pin'): ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            try: s = ctx.wrap_socket(raw, server_hostname=host)
            except ssl.SSLCertVerificationError:
                raise Problem(f'{host}\'s certificate is not publicly trusted (self-signed or from an internal CA)', certificate=peer_cert(host, port))
            except (ssl.SSLError, OSError) as e: raise Problem(f'TLS with {host}:{port} failed ({friendly(e)})')
            if cfg.get('pin'):
                got = hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest()
                if got != cfg['pin']: raise Problem(f'{host} presented a different certificate than the one you trusted. If it was renewed, run the SIEM wizard again.', certificate=peer_cert(host, port))
        try: s.sendall(b''.join(lines))
        except OSError as e: raise Problem(f'Sending to {host}:{port} failed ({friendly(e)})')
        return len(lines)
    finally:
        try: s.close()
        except Exception: pass
        try: raw.close()
        except Exception: pass


def test_event(now=None):
    now = now or time.time()
    return dict(kind='test', signature='hyperx.test', name='HyperX RMM test event', severity=3, ts=now,
                ext=dict(rt=int(now * 1000), msg='Test message from the HyperX RMM SIEM wizard. You can ignore it.', deviceExternalId='test:%d' % now),
                fields=dict(message='Test message from the HyperX RMM SIEM wizard. You can ignore it.'))


def sample(cfg, now=None, audit_db=None):
    """What the newest audit record looks like in the chosen format (the wizard shows it)."""
    rows = audit_rows(max(audit_head(audit_db) - 1, 0), 1, audit_db)
    ev = audit_event(rows[0]) if rows else audit_event(dict(seq=1, ts=int((now or time.time()) * 1000), service='identity', action='signin', actor='admin',
                                                            client='192.0.2.10', target='admin', result='ok', detail='{}', origin='hxops-identity', hash='0' * 64))
    return line(ev, cfg).decode('utf-8', 'replace').rstrip('\n')


# ---------------------------------------------------------------------------------------------- loop
def run_once(now=None, connect=None, audit_db=None):
    """One round: send what is pending. Returns the number sent (0 when off). Never raises."""
    cfg = settings()
    if not cfg or not cfg.get('enabled'): return 0
    with LOCK:
        st = state()
        st = start_cursors(cfg, st, now=now, audit_db=audit_db)
        evs, new = pending(cfg, st, now, audit_db)
        host = server_name()
        try:
            n = send(cfg, [line(e, cfg, host) for e in evs], connect)
        except Problem as e:
            first = not st.get('last_error')
            st.update(last_error=str(e)[:300], error_since=st.get('error_since') or (now or time.time())); _write(STATE, st)
            if first: _log('SIEM export: cannot deliver (%s). Events are kept and sent when the SIEM answers again.' % str(e)[:200])
            return 0
        if st.get('last_error'): _log('SIEM export: delivering again.')
        new.update(sent=st.get('sent', 0) + n, last_sent=(now or time.time()) if n else st.get('last_sent'), last_error=None, error_since=None)
        _write(STATE, new)
        return n


def _log(text):
    try: CTX['log']('SIEM export', text)
    except Exception: pass


def loop():
    while True:
        try:
            while run_once() >= BATCH: pass  # drain a backlog quickly
        except Exception as e: _log('SIEM export error: ' + type(e).__name__)
        time.sleep(POLL)


def start(log):
    CTX['log'] = log
    threading.Thread(target=loop, daemon=True, name='siem-export').start()


# ---------------------------------------------------------------------------------------------- web
def public():
    cfg = settings(); st = state()
    out = dict(configured=bool(cfg), version=VERSION)
    if cfg:
        out.update({k: cfg.get(k) for k in ('enabled', 'host', 'port', 'transport', 'format', 'facility', 'sources', 'min_severity', 'changed', 'changed_by')})
        out['pinned'] = ':'.join(cfg['pin'][i:i + 2] for i in range(0, 64, 2)).upper() if cfg.get('pin') else None
    out['delivery'] = {k: st.get(k) for k in ('sent', 'last_sent', 'last_error', 'error_since')}
    out['backlog'] = (audit_head() - st['audit_seq']) if cfg and st.get('audit_seq') is not None else None
    return out


def handle(r, d, who, log, connect=None):
    if r == 'test':
        cfg = clean(d)
        send(cfg, [line(test_event(), cfg)], connect)
        return dict(ok=True, sample=sample(cfg), note='A test message was sent. Search the SIEM for "HyperX RMM test event".' + (' UDP cannot confirm delivery.' if cfg['transport'] == 'udp' else ''))
    if r == 'save':
        old = settings() or {}; cfg = clean(d, old)
        if cfg['transport'] == 'tls' and not cfg['pin'] and d.get('pin') is None and old.get('pin') and old.get('host') == cfg['host']: cfg['pin'] = old['pin']
        backfill = d.get('backfill_days', 0); need(type(backfill) is int and 0 <= backfill <= 30, 'Send history: 0 to 30 days')
        cfg.update(changed=time.time(), changed_by=who)
        with LOCK:
            st = state()
            if backfill: st.update(audit_seq=None, incident_id=None, vulns=None)
            _write(FILE, cfg); _write(STATE, start_cursors(cfg, st, backfill))
        log(who, 'SIEM export turned on: %s:%d/%s, %s, %s' % (cfg['host'], cfg['port'], cfg['transport'], cfg['format'].upper(), ', '.join(k for k in SOURCES if cfg['sources'][k])))
        return public()
    if r == 'off':
        cfg = settings(); need(cfg, 'The SIEM export is not set up')
        cfg.update(enabled=False, changed=time.time(), changed_by=who); _write(FILE, cfg)
        with LOCK: _write(STATE, dict(state(), audit_seq=None, incident_id=None, vulns=None))
        log(who, 'SIEM export turned off'); return public()
    if r == 'remove':
        FILE.unlink(missing_ok=True); STATE.unlink(missing_ok=True); log(who, 'SIEM export removed'); return public()
    raise ValueError('Unknown route')


def web(h, r, d, who, log):
    try: h.reply(200, handle(r, d, who, log))
    except Problem as e: h.reply(400, dict(error=str(e), **e.detail))
