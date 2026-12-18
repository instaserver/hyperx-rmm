"""HyperX RMM uptime probes: checks this server runs against websites, services and certificates.

Sentinel (root, every ~30 s) runs the probes that are due and turns their results into Sentinel incidents, so a
failure is confirmed by two checks in a row, appears on Sentinel health and is sent through the notification channels
with its severity (hxnotify). Update Center (root) saves the list from the dashboard and runs "Test" on request.
Nothing here changes anything on the probed systems: every probe only connects and reads.

One settings file, /etc/hyperx-rmm/probes.json (root-owned, world-readable, no secrets in it):

{
  "schema": 1,
  "probes": [
    {"id": "4f9c2a7e", "name": "Intranet", "kind": "http", "target": "https://intranet.example.com/health",
     "expect": "200-399", "keyword": "OK", "verify_tls": true, "slow_ms": 2000, "interval": 1, "timeout": 10,
     "severity": "critical", "enabled": true},
    {"id": "77d1e0b3", "name": "Mail server", "kind": "tcp", "target": "mail.example.com", "port": 25},
    {"id": "0a6e5c21", "name": "Core switch", "kind": "ping", "target": "192.0.2.1"},
    {"id": "c3b8f410", "name": "LDAPS certificate", "kind": "cert", "target": "dc01.example.com", "port": 636,
     "cert_warning_days": 30, "cert_critical_days": 7},
    {"id": "9d2e7a55", "name": "Intranet DNS", "kind": "dns", "target": "intranet.example.com", "answer": "192.0.2.10"}
  ]
}

kind      http (http:// or https:// URL), tcp (host and port), ping (host), cert (host and port of a TLS service),
          dns (a host name, looked up with this server's resolver)
answer    dns: addresses the name must resolve to, comma-separated (optional; every one must be in the answer)
expect    http: accepted status codes, such as "200-299,301" (default 200-399; redirects are not followed)
keyword   http: text that must appear in the first MiB of the response (optional)
verify_tls  https and cert: an untrusted or wrong-name certificate counts as a failure (default true)
slow_ms   http, tcp and ping: a slower answer is a warning (optional)
interval  minutes between checks: 1, 5, 15, 60, 360 or 1440. A failing probe is checked on every Sentinel run until
          its incident is confirmed or resolved.
severity  what a failure raises: critical or warning (a slow answer and a certificate that expires soon follow their
          own rules)
cert_warning_days, cert_critical_days  https and cert: override the certificate rules of Settings -> Warnings &
          thresholds (hxalerts cert.expiring and cert.expiring_soon; 30 and 7 days when that module is not installed)
"""
import datetime, http.client, ipaddress, json, os, pathlib, re, secrets, socket, ssl, struct, tempfile, threading, time, urllib.parse

FILE = pathlib.Path(os.environ.get('HXRMM_PROBES', '/etc/hyperx-rmm/probes.json'))
KINDS = ('http', 'tcp', 'ping', 'cert', 'dns')
MAX_ANSWERS = 8
INTERVALS = (1, 5, 15, 60, 360, 1440)
SEVERITIES = ('critical', 'warning')
MAX_PROBES = 100
MAX_BODY = 1024 * 1024
USER_AGENT = 'HyperX-RMM-Probe/1.0'
ID = re.compile(r'[0-9a-f]{8}\Z')
LABEL = re.compile(r'(?!-)[A-Za-z0-9-]{1,63}(?<!-)\Z')
EXPECT = re.compile(r'[1-5][0-9]{2}(-[1-5][0-9]{2})?(,[1-5][0-9]{2}(-[1-5][0-9]{2})?)*\Z')
DEFAULTS = {'enabled': True, 'interval': 1, 'timeout': 10, 'severity': 'critical', 'verify_tls': True, 'expect': '200-399',
            'keyword': '', 'slow_ms': None, 'port': None, 'cert_warning_days': None, 'cert_critical_days': None, 'answer': ''}
_lock = threading.Lock()


class Invalid(ValueError):
    pass


def _need(ok, msg):
    if not ok:
        raise Invalid(msg)


def _text(v, n, what, empty=False):
    _need(isinstance(v, str) and (empty or v.strip()) and len(v) <= n and all(ord(c) >= 32 and ord(c) != 127 for c in v),
          '%s must be %s text of up to %d characters' % (what, 'plain' if empty else 'non-empty', n))
    return v.strip()


def _int(v, lo, hi, what):
    _need(not isinstance(v, bool) and isinstance(v, (int, float)) and v == int(v) and lo <= v <= hi,
          '%s must be a whole number from %d to %d' % (what, lo, hi))
    return int(v)


def host(value):
    """A DNS name or an IP address, as typed (IPv6 without brackets)."""
    v = _text(value, 253, 'Host').rstrip('.').lower()
    try:
        return str(ipaddress.ip_address(v.strip('[]')))
    except ValueError:
        pass
    _need(all(LABEL.fullmatch(x) for x in v.split('.')) and not v.replace('.', '').isdigit(), 'Enter a host name or an IP address')
    return v


def url(value):
    v = _text(value, 2000, 'URL')
    u = urllib.parse.urlsplit(v)
    _need(u.scheme in ('http', 'https') and u.hostname, 'The URL must start with http:// or https://')
    _need(not u.username and not u.password, 'Do not put a user name or password in the URL')
    _need(not u.fragment, 'Remove the #part from the URL')
    try:
        u.port
    except ValueError:
        raise Invalid('The URL has an invalid port') from None
    host(u.hostname)
    return v


def ranges(expect):
    out = []
    for part in expect.split(','):
        a, _, b = part.partition('-')
        out.append((int(a), int(b or a)))
    return out


def normalize_probe(raw, keep_id=None):
    """Validate one probe and fill its defaults. Raises Invalid with a message for the person."""
    _need(isinstance(raw, dict), 'Expected a probe')
    p = dict(DEFAULTS)
    p.update({k: raw[k] for k in DEFAULTS if k in raw and raw[k] is not None and raw[k] != ''})
    p['id'] = keep_id or raw.get('id') or secrets.token_hex(4)
    _need(isinstance(p['id'], str) and ID.fullmatch(p['id']), 'Invalid probe id')
    p['name'] = _text(raw.get('name'), 80, 'Name')
    p['kind'] = raw.get('kind')
    _need(p['kind'] in KINDS, 'Type must be http, tcp, ping, cert or dns')
    _need(type(p['enabled']) is bool and type(p['verify_tls']) is bool, 'Invalid on/off value')
    _need(p['interval'] in INTERVALS and type(p['interval']) is int, 'Check every 1, 5, 15, 60, 360 or 1440 minutes')
    p['timeout'] = _int(p['timeout'], 1, 15, 'Timeout (seconds)')
    _need(p['severity'] in SEVERITIES, 'A failure raises critical or warning')
    if p['kind'] == 'http':
        p['target'] = url(raw.get('target'))
        p['expect'] = _text(str(p['expect']).replace(' ', ''), 100, 'Accepted status codes')
        _need(EXPECT.fullmatch(p['expect']) and all(a <= b for a, b in ranges(p['expect'])), 'Accepted status codes look like 200-299,301')
        p['keyword'] = _text(p['keyword'], 200, 'Keyword', empty=True)
        p['port'] = None
    else:
        p['target'] = host(raw.get('target'))
        p['expect'] = DEFAULTS['expect']; p['keyword'] = ''
        if p['kind'] in ('ping', 'dns'):
            p['port'] = None
        else:
            _need(p['port'] is not None or p['kind'] == 'cert', 'Enter the TCP port')
            p['port'] = _int(p['port'] if p['port'] is not None else 443, 1, 65535, 'Port')
    p['answer'] = ''
    if p['kind'] == 'dns':
        _need(not _is_ip(p['target']), 'A DNS probe looks up a host name, not an IP address')
        want = [x.strip() for x in str(raw.get('answer') or '').replace(' ', ',').split(',') if x.strip()]
        _need(len(want) <= MAX_ANSWERS, 'Up to %d expected addresses' % MAX_ANSWERS)
        try:
            p['answer'] = ','.join(str(ipaddress.ip_address(x)) for x in want)
        except ValueError:
            raise Invalid('Expected addresses are IP addresses, such as 192.0.2.10')
    if p['slow_ms'] is not None:
        _need(p['kind'] != 'cert', 'A certificate probe has no response time limit')
        p['slow_ms'] = _int(p['slow_ms'], 1, 60000, 'Slow answer (ms)')
    for k in ('cert_warning_days', 'cert_critical_days'):
        if p[k] is not None:
            _need(p['kind'] == 'cert' or p['kind'] == 'http' and p['target'].lower().startswith('https:'), 'Certificate days apply to https and certificate probes')
            p[k] = _int(p[k], 0, 365, 'Certificate days')
    if p['cert_warning_days'] is not None and p['cert_critical_days'] is not None:
        _need(p['cert_critical_days'] <= p['cert_warning_days'], 'The critical certificate days must not be more than the warning days')
    return {k: p[k] for k in ('id', 'name', 'kind', 'target', 'port', 'enabled', 'interval', 'timeout', 'severity', 'expect',
                              'keyword', 'verify_tls', 'slow_ms', 'cert_warning_days', 'cert_critical_days', 'answer')}


def normalize(raw):
    if raw in (None, {}):
        return {'schema': 1, 'probes': []}
    _need(isinstance(raw, dict) and raw.get('schema', 1) == 1, 'Unknown probe settings format')
    probes = raw.get('probes') or []
    _need(isinstance(probes, list) and len(probes) <= MAX_PROBES, 'Up to %d probes' % MAX_PROBES)
    out = [normalize_probe(p) for p in probes]
    _need(len({p['id'] for p in out}) == len(out), 'Duplicate probe id')
    return {'schema': 1, 'probes': out}


def load(path=None):
    """The probe list. Never raises: a missing or damaged file means no probes (Sentinel says so on its page)."""
    try:
        return normalize(json.loads(pathlib.Path(path or FILE).read_text()))
    except FileNotFoundError:
        return {'schema': 1, 'probes': []}
    except (OSError, ValueError):
        return {'schema': 1, 'probes': [], 'error': 'The probe list could not be read'}


def save(cfg, path=None):
    path = pathlib.Path(path or FILE)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.probes-')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(cfg, f, indent=2); f.write('\n'); f.flush(); os.fchmod(f.fileno(), 0o644); os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def apply(change, path=None):
    """Update Center: {"action": "save", "probe": {...}} or {"action": "delete", "id": "..."}. Returns the new list."""
    _need(isinstance(change, dict), 'Expected an object')
    with _lock:
        cfg = load(path)
        _need('error' not in cfg, 'The probe list on the server is damaged; fix or remove ' + str(path or FILE))
        probes = cfg['probes']
        if change.get('action') == 'save':
            raw = change.get('probe'); pid = raw.get('id') if isinstance(raw, dict) else None
            if pid:
                _need(any(p['id'] == pid for p in probes), 'That probe no longer exists')
                new = normalize_probe(raw, keep_id=pid)
                probes = [new if p['id'] == pid else p for p in probes]
            else:
                _need(len(probes) < MAX_PROBES, 'Up to %d probes' % MAX_PROBES)
                new = normalize_probe(dict(raw, id=None))
                while any(p['id'] == new['id'] for p in probes):
                    new['id'] = secrets.token_hex(4)
                probes = probes + [new]
        elif change.get('action') == 'delete':
            _need(any(p['id'] == change.get('id') for p in probes), 'That probe no longer exists')
            probes = [p for p in probes if p['id'] != change.get('id')]
        else:
            raise Invalid('Unknown action')
        cfg = {'schema': 1, 'probes': probes}
        save(cfg, path)
        return cfg


# ---- certificate rules ----------------------------------------------------------------------------------------------

def cert_rules(probe):
    """(warning days or None, critical days or None) for a probe: its own values, else Settings -> Warnings &
    thresholds (hxalerts) when installed, else 30 and 7 days. A rule set to off there gives None."""
    warn, crit = 30, 7
    try:
        import hxalerts
        rules = hxalerts.load()['rules']
        warn = rules['cert.expiring']['value'] if rules['cert.expiring']['severity'] != 'off' else None
        crit = rules['cert.expiring_soon']['value'] if rules['cert.expiring_soon']['severity'] != 'off' else None
    except Exception:
        pass
    if probe.get('cert_warning_days') is not None:
        warn = probe['cert_warning_days']
    if probe.get('cert_critical_days') is not None:
        crit = probe['cert_critical_days']
    return warn, crit


def _der_items(b, i, end):
    while i < end:
        tag = b[i]; n = b[i + 1]; i += 2
        if n & 0x80:
            k = n & 0x7f; n = int.from_bytes(b[i:i + k], 'big'); i += k
        yield tag, i, i + n
        i += n


def not_after(der):
    """Expiry (epoch seconds) of a DER certificate: Certificate > tbsCertificate > validity > notAfter."""
    _, s, e = next(_der_items(der, 0, len(der)))           # Certificate
    _, s, e = next(_der_items(der, s, e))                  # tbsCertificate
    items = list(_der_items(der, s, e))
    if items[0][0] == 0xa0:                                # [0] version
        items = items[1:]
    tag, s, e = items[3]                                   # serial, signature, issuer, validity
    _need(tag == 0x30, 'Unexpected certificate layout')
    times = list(_der_items(der, s, e))
    tag, s, e = times[1]
    text = der[s:e].decode('ascii')
    fmt = '%y%m%d%H%M%SZ' if tag == 0x17 else '%Y%m%d%H%M%SZ'
    return datetime.datetime.strptime(text, fmt).replace(tzinfo=datetime.timezone.utc).timestamp()


def _cert_level(probe, expires, now):
    warn, crit = cert_rules(probe)
    days = int((expires - now) // 86400)
    if expires <= now:
        return 'critical', 'Certificate expired', days
    if crit is not None and days <= crit:
        return 'critical', 'Certificate expires in %d days' % days, days
    if warn is not None and days <= warn:
        return 'warning', 'Certificate expires in %d days' % days, days
    return 'healthy', 'Certificate valid for %d days' % days, days


def _why(e):
    if isinstance(e, socket.gaierror):
        return 'Name not found'
    if isinstance(e, (TimeoutError, socket.timeout)):
        return 'Timed out'
    if isinstance(e, ConnectionRefusedError):
        return 'Connection refused'
    if isinstance(e, ssl.SSLCertVerificationError):
        return 'Certificate not trusted (%s)' % (e.verify_message or 'verification failed')
    if isinstance(e, ssl.SSLError):
        return 'TLS handshake failed'
    if isinstance(e, OSError) and e.strerror:
        return e.strerror
    return type(e).__name__


def _tls(probe, h, port, timeout, verify):
    """Connect with TLS. Returns (socket, DER certificate, trust problem or None)."""
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((h, port), timeout=timeout)
    try:
        sni = None if _is_ip(h) else h
        try:
            t = ctx.wrap_socket(raw, server_hostname=sni or h)
            return t, t.getpeercert(binary_form=True), None
        except ssl.SSLCertVerificationError as e:
            raw.close()
            # Read the certificate anyway, to report its expiry next to the trust problem.
            loose = ssl.create_default_context(); loose.check_hostname = False; loose.verify_mode = ssl.CERT_NONE
            raw = socket.create_connection((h, port), timeout=timeout)
            t = loose.wrap_socket(raw, server_hostname=sni or h)
            return t, t.getpeercert(binary_form=True), _why(e)
    except Exception:
        raw.close(); raise


def _is_ip(h):
    try:
        ipaddress.ip_address(h); return True
    except ValueError:
        return False


# ---- runners --------------------------------------------------------------------------------------------------------

def _result(probe, level, status, ms=None, up=True, **extra):
    """up: the service answered as expected (a slow answer or a certificate that expires soon is still up). Uptime
    percentages count it."""
    return dict(id=probe['id'], name=probe['name'], kind=probe['kind'], level=level, status=status,
                ms=None if ms is None else round(ms, 1), up=up, **extra)


def _slow(probe, level, status, ms):
    if level == 'healthy' and probe.get('slow_ms') and ms is not None and ms > probe['slow_ms']:
        return 'warning', status + ' · slow (%d ms, limit %d ms)' % (ms, probe['slow_ms'])
    return level, status


def _apply_cert(probe, level, status, der, trust, now, extra):
    """Fold the certificate's expiry and trust into an https or cert result. An expired certificate, and an untrusted
    one when verify_tls is on, mark the probe down (extra['up'] = False)."""
    try:
        expires = not_after(der)
    except Exception:
        expires = None
    if expires is not None:
        clev, cstat, days = _cert_level(probe, expires, now)
        extra.update(cert_days=days, cert_expires=expires)
        if clev != 'healthy' and _rank(clev) > _rank(level):
            level, status = clev, cstat + ('' if probe['kind'] == 'cert' else ' · ' + status)
        elif probe['kind'] == 'cert':
            status = cstat
    elif probe['kind'] == 'cert':
        level, status = 'unknown', 'Certificate expiry unreadable'; extra['up'] = None
    if extra.get('cert_expires') is not None and extra['cert_expires'] <= now:
        extra['up'] = False
    if trust and probe['verify_tls']:
        level, status = probe['severity'], trust; extra['up'] = False
    return level, status


def _rank(level):
    return {'healthy': 0, 'unknown': 0, 'warning': 1, 'critical': 2}.get(level, 0)


def run_http(probe, now):
    u = urllib.parse.urlsplit(probe['target']); h = u.hostname; secure = u.scheme == 'https'
    port = u.port or (443 if secure else 80); path = (u.path or '/') + ('?' + u.query if u.query else '')
    timeout = probe['timeout']; begin = time.monotonic(); deadline = begin + timeout; extra = {}
    sock = der = trust = None
    try:
        if secure:
            sock, der, trust = _tls(probe, h, port, timeout, probe['verify_tls'])
            conn = http.client.HTTPSConnection(h, port, timeout=timeout)
        else:
            sock = socket.create_connection((h, port), timeout=timeout)
            conn = http.client.HTTPConnection(h, port, timeout=timeout)
        conn.sock = sock
        if trust and probe['verify_tls']:
            conn.close()
            level, status = _apply_cert(probe, probe['severity'], trust, der, trust, now, extra)
            return _result(probe, level, status, (time.monotonic() - begin) * 1000, **extra)
        conn.putrequest('GET', path, skip_accept_encoding=True)
        conn.putheader('User-Agent', USER_AGENT); conn.putheader('Accept', '*/*'); conn.putheader('Connection', 'close')
        conn.endheaders()
        r = conn.getresponse(); code = r.status; extra['code'] = code
        ms = (time.monotonic() - begin) * 1000
        found = None
        if probe['keyword']:
            want = probe['keyword'].encode(); body = b''; found = False
            while len(body) < MAX_BODY and time.monotonic() < deadline:
                chunk = r.read(min(65536, MAX_BODY - len(body)))
                if not chunk:
                    break
                body += chunk
                if want in body:
                    found = True; break
        conn.close()
    except Exception as e:
        return _result(probe, probe['severity'], _why(e), None, up=False, **extra)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    ok = any(a <= code <= b for a, b in ranges(probe['expect']))
    extra['up'] = ok and found is not False
    if not ok:
        level, status = probe['severity'], 'HTTP %d (expected %s)' % (code, probe['expect'])
    elif found is False:
        level, status = probe['severity'], 'HTTP %d, keyword not found' % code
    else:
        level, status = _slow(probe, 'healthy', 'HTTP %d' % code, ms)
    if secure and der:
        level, status = _apply_cert(probe, level, status, der, trust, now, extra)
    return _result(probe, level, status, ms, **extra)


def run_tcp(probe, now):
    begin = time.monotonic()
    try:
        with socket.create_connection((probe['target'], probe['port']), timeout=probe['timeout']):
            ms = (time.monotonic() - begin) * 1000
    except Exception as e:
        return _result(probe, probe['severity'], _why(e) + ' (port %d)' % probe['port'], up=False)
    level, status = _slow(probe, 'healthy', 'Port %d open' % probe['port'], ms)
    return _result(probe, level, status, ms)


def run_cert(probe, now):
    begin = time.monotonic(); extra = {}
    try:
        sock, der, trust = _tls(probe, probe['target'], probe['port'], probe['timeout'], probe['verify_tls'])
        sock.close()
    except Exception as e:
        return _result(probe, probe['severity'], _why(e) + ' (port %d)' % probe['port'], up=False)
    level, status = _apply_cert(probe, 'healthy', 'Certificate valid', der, trust, now, extra)
    return _result(probe, level, status, (time.monotonic() - begin) * 1000, **extra)


def _checksum(b):
    if len(b) % 2:
        b += b'\0'
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff); s += s >> 16
    return ~s & 0xffff


def _icmp_socket(family):
    proto = socket.IPPROTO_ICMP if family == socket.AF_INET else socket.IPPROTO_ICMPV6
    try:
        return socket.socket(family, socket.SOCK_DGRAM, proto), False
    except PermissionError:
        return socket.socket(family, socket.SOCK_RAW, proto), True   # root without ping_group_range


def run_ping(probe, now, count=3):
    """Three ICMP echo requests, without the ping program: the kernel's ping socket, or a raw socket as root."""
    try:
        info = socket.getaddrinfo(probe['target'], None, 0, socket.SOCK_DGRAM)[0]
    except Exception as e:
        return _result(probe, probe['severity'], _why(e), up=False)
    family, addr = info[0], info[4][0]
    v4 = family == socket.AF_INET; request, reply = (8, 0) if v4 else (128, 129)
    try:
        s, raw = _icmp_socket(family)
    except OSError as e:
        return _result(probe, 'unknown', 'Ping not possible on this server (%s)' % _why(e), up=None)
    ident = secrets.randbelow(65536); times = []; wait = max(1.0, probe['timeout'] / count)
    with s:
        for seq in range(1, count + 1):
            payload = b'HyperX-RMM-probe' + struct.pack('!d', time.time())
            head = struct.pack('!BBHHH', request, 0, 0, ident, seq)
            pkt = struct.pack('!BBHHH', request, 0, _checksum(head + payload) if v4 else 0, ident, seq) + payload
            begin = time.monotonic()
            try:
                s.sendto(pkt, (addr, 0))
                while True:
                    left = wait - (time.monotonic() - begin)
                    if left <= 0:
                        break
                    s.settimeout(left)
                    data, _ = s.recvfrom(2048)
                    if raw and v4:
                        data = data[(data[0] & 0x0f) * 4:]
                    if len(data) >= 8:
                        t, _, _, rid, rseq = struct.unpack('!BBHHH', data[:8])
                        # A ping socket rewrites the identifier; the sequence number and payload still match.
                        if t == reply and rseq == seq and data[8:8 + len(payload)] == payload and (rid == ident or not raw):
                            times.append((time.monotonic() - begin) * 1000); break
            except (socket.timeout, TimeoutError):
                pass
            except OSError as e:
                return _result(probe, probe['severity'], _why(e), up=False)
    lost = count - len(times)
    if not times:
        return _result(probe, probe['severity'], 'No reply (%d of %d lost)' % (lost, count), up=False, loss=100)
    avg = sum(times) / len(times); loss = round(100 * lost / count)
    level, status = _slow(probe, 'healthy', 'Reply from %s' % addr, avg)
    if lost:
        level, status = 'warning', '%d of %d replies lost' % (lost, count)
    return _result(probe, level, status, avg, loss=loss)


def run_dns(probe, now, resolve=None):
    """HX PROBES 1.1: look the name up with this server's resolver (A and AAAA). getaddrinfo has no timeout of its own,
    so it runs in a thread that is left behind when it takes too long."""
    resolve = resolve or (lambda name: socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP))
    box = {}

    def look():
        try:
            box['a'] = sorted({ai[4][0] for ai in resolve(probe['target'])}, key=lambda x: (':' in x, x))
        except Exception as e:
            box['e'] = e
    begin = time.monotonic()
    t = threading.Thread(target=look, daemon=True)
    t.start(); t.join(probe['timeout'])
    ms = (time.monotonic() - begin) * 1000
    if t.is_alive():
        return _result(probe, probe['severity'], 'No answer from the DNS server within %d s' % probe['timeout'], up=False)
    if 'e' in box:
        e = box['e']
        why = 'The name does not exist' if isinstance(e, socket.gaierror) and e.errno in (socket.EAI_NONAME, getattr(socket, 'EAI_NODATA', -5)) else _why(e)
        return _result(probe, probe['severity'], why, up=False)
    got = box['a']
    shown = ', '.join(got[:4]) + (' and %d more' % (len(got) - 4) if len(got) > 4 else '')
    want = [x for x in (probe.get('answer') or '').split(',') if x]
    missing = [x for x in want if x not in got]
    if missing:
        return _result(probe, probe['severity'], 'Resolves to %s, not %s' % (shown, ', '.join(missing)), ms, up=False)
    level, status = _slow(probe, 'healthy', 'Resolves to ' + shown, ms)
    return _result(probe, level, status, ms)


RUNNERS = {'http': run_http, 'tcp': run_tcp, 'ping': run_ping, 'cert': run_cert, 'dns': run_dns}


def run(probe, now=None):
    """Run one probe. Never raises; a probe that cannot run is 'unknown'."""
    now = time.time() if now is None else now
    try:
        r = RUNNERS[probe['kind']](probe, now)
    except Exception as e:
        r = _result(probe, 'unknown', 'Probe could not run (%s)' % type(e).__name__, up=None)
    r['checked'] = now
    return r


def due(probe, last, now, confirming=False):
    """True when the probe should run now: its interval passed, or its state still needs a second check."""
    if not probe['enabled']:
        return False
    if not last or confirming or last.get('level') != 'healthy':
        return True
    return not 0 <= now - last.get('checked', 0) < probe['interval'] * 60 - 5
