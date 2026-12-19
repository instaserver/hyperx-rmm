#!/usr/bin/env python3
"""HX SNMP TRAPS 1.0: an optional receiver for SNMP v1 and v2c traps and informs from network devices.

Turned on under Devices > Network devices > SNMP traps (hxnetdev "traps" settings). It then listens on UDP bind:port
(162 by default, so the service has CAP_NET_BIND_SERVICE) and, for each message:

  1. drops it unless it comes from a monitored network device (its address, or what its name resolves to), or
     "any_source" is on;
  2. drops it unless its community is one of the trap communities (compared in constant time);
  3. answers an inform with a Response, as RFC 3416 asks;
  4. keeps it in the recent list (/var/lib/hyperx-rmm/ops/snmp-traps.json, the last 500, without communities), which
     the Network devices page shows;
  5. sends a notification through the notification channels when the trap's severity reaches the "notify" setting,
     at most once per device, trap and interface every 10 minutes, and at most 30 an hour in all.

Well-known traps get a name and a severity: coldStart, warmStart, linkUp, authenticationFailure and the UPS-MIB traps
are info or warning; linkDown and upsTrapOnBattery are warning. Anything else is info and shows its trap OID.
SNMP v3 traps are not accepted (they need a user per device and an engine ID); the devices' v3 settings are for
polling only. SNMP v1 traps are converted to v2c form (RFC 3584) so both look the same.

  hxsnmptrap.py serve      run the receiver (hyperx-rmm-snmptrap.service); it idles while traps are off
  hxsnmptrap.py recent     print the recent traps
"""
import collections, hmac, ipaddress, json, os, pathlib, socket, sys, tempfile, time
import hxsnmp
from hxsnmp import INTEGER, OCTETS, OID, SEQ, IPADDR, TIMETICKS, items, parts, value, dec_oid, tlv

STATE = pathlib.Path(os.environ.get('HX_SNMPTRAP_STATE', '/var/lib/hyperx-rmm/ops/snmp-traps.json'))
KEEP = 500
QUIET = 600            # seconds between notifications for the same device, trap and interface
HOURLY = 30            # notifications per hour in all
RELOAD = 60            # seconds between reading the settings again
TRAP_V1, INFORM, TRAP_V2, RESPONSE = 0xA4, 0xA6, 0xA7, 0xA2
UPTIME, TRAP_OID = '1.3.6.1.2.1.1.3.0', '1.3.6.1.6.3.1.1.4.1.0'
SEVERITY = ('info', 'warning', 'critical')
KNOWN = {
    '1.3.6.1.6.3.1.1.5.1': ('Cold start (the device restarted)', 'info'),
    '1.3.6.1.6.3.1.1.5.2': ('Warm start (the SNMP agent restarted)', 'info'),
    '1.3.6.1.6.3.1.1.5.3': ('Link down', 'warning'),
    '1.3.6.1.6.3.1.1.5.4': ('Link up', 'info'),
    '1.3.6.1.6.3.1.1.5.5': ('Authentication failure (someone used a wrong community)', 'warning'),
    '1.3.6.1.2.1.33.2.1': ('UPS on battery', 'warning'),
    '1.3.6.1.2.1.33.2.2': ('UPS self-test completed', 'info'),
    '1.3.6.1.2.1.33.2.3': ('UPS alarm raised', 'warning'),
    '1.3.6.1.2.1.33.2.4': ('UPS alarm cleared', 'info'),
}
IF_INDEX, IF_DESCR, IF_NAME = '1.3.6.1.2.1.2.2.1.1.', '1.3.6.1.2.1.2.2.1.2.', '1.3.6.1.2.1.31.1.1.1.1.'


class Ignored(Exception):
    """A message that is dropped, with the reason for the counters."""


def _raw_value(b, t, s, e):
    try:
        return value(t, b[s:e])
    except (hxsnmp.Error, ValueError):
        return None


def _varbinds(b, s, e):
    out = []
    for _, vs, ve in items(b, s, e):
        (ot, os_, oe), (vt, xs, xe) = parts(b, vs, ve, 2)
        if ot != OID:
            raise hxsnmp.Error('Invalid variable binding')
        out.append((dec_oid(b[os_:oe]), _raw_value(b, vt, xs, xe)))
    return out


def parse(data):
    """A trap or inform as {'version', 'community' (bytes), 'kind', 'request_id', 'uptime', 'trap', 'varbinds', 'agent',
    'raw_varbinds' (start, end) for an inform's answer}. Raises hxsnmp.Error for anything else."""
    tag, s, e = next(items(data, 0, len(data)))
    if tag != SEQ or e != len(data):
        raise hxsnmp.Error('Not an SNMP message')
    f = parts(data, s, e, 3)
    (vt, vs, ve), (ct, cs, ce), (pt, ps, pe) = f
    if vt != INTEGER or ct != OCTETS:
        raise hxsnmp.Error('Not an SNMP message')
    version = value(INTEGER, data[vs:ve])
    community = bytes(data[cs:ce])
    if version == 0 and pt == TRAP_V1:
        g = parts(data, ps, pe, 6)
        if g[0][0] != OID or g[2][0] != INTEGER or g[3][0] != INTEGER:
            raise hxsnmp.Error('Invalid SNMPv1 trap')
        enterprise = dec_oid(data[g[0][1]:g[0][2]])
        agent = _raw_value(data, *g[1]) if g[1][0] == IPADDR else None
        generic, specific = value(INTEGER, data[g[2][1]:g[2][2]]), value(INTEGER, data[g[3][1]:g[3][2]])
        uptime = _raw_value(data, *g[4]) if g[4][0] == TIMETICKS else None
        trap = '1.3.6.1.6.3.1.1.5.%d' % (generic + 1) if 0 <= generic <= 5 else '%s.0.%d' % (enterprise, specific)
        return {'version': '1', 'community': community, 'kind': 'trap', 'request_id': None, 'uptime': uptime, 'trap': trap,
                'varbinds': _varbinds(data, g[5][1], g[5][2]), 'agent': str(agent) if agent else None}
    if version == 1 and pt in (TRAP_V2, INFORM):
        g = parts(data, ps, pe, 4)
        rid = value(INTEGER, data[g[0][1]:g[0][2]])
        vbs = _varbinds(data, g[3][1], g[3][2])
        if len(vbs) < 2 or vbs[0][0] != UPTIME or vbs[1][0] != TRAP_OID or not isinstance(vbs[1][1], str):
            raise hxsnmp.Error('A v2c trap must start with sysUpTime.0 and snmpTrapOID.0')
        return {'version': '2c', 'community': community, 'kind': 'inform' if pt == INFORM else 'trap', 'request_id': rid,
                'uptime': vbs[0][1], 'trap': vbs[1][1], 'varbinds': vbs[2:], 'agent': None, 'raw_varbinds': (g[3][0], g[3][1], g[3][2])}
    if version == 3:
        raise hxsnmp.Error('SNMP v3 traps are not accepted; send v2c traps')
    raise hxsnmp.Error('Not a trap')


def inform_response(data, t):
    """The Response to an inform: same request ID, no error, the same variable bindings (RFC 3416 4.2.7)."""
    _, s, e = t['raw_varbinds']
    vbs = tlv(SEQ, data[s:e])
    body = hxsnmp.enc_int(t['request_id']) + hxsnmp.enc_int(0) + hxsnmp.enc_int(0) + vbs
    return hxsnmp.seq(hxsnmp.enc_int(1), tlv(OCTETS, t['community']), tlv(RESPONSE, body))


def _text(v, n=120):
    if isinstance(v, bytes):
        v = v.decode('utf-8', 'replace')
    v = '' if v is None else str(v)
    return ''.join(c if c.isprintable() else ' ' for c in v)[:n]


def describe(t):
    """(title, severity, detail) for a parsed trap."""
    name, sev = KNOWN.get(t['trap'], ('Trap ' + t['trap'], 'info'))
    vb = dict(t['varbinds'])
    port = ''
    for k, v in t['varbinds']:
        if k.startswith(IF_NAME) and v:
            port = _text(v, 64); break
    if not port:
        for k, v in t['varbinds']:
            if k.startswith(IF_DESCR) and v:
                port = _text(v, 64); break
    if not port:
        idx = next((v for k, v in t['varbinds'] if k.startswith(IF_INDEX)), None)
        port = 'interface %s' % idx if idx is not None else ''
    detail = '; '.join('%s = %s' % (k, _text(v, 80)) for k, v in list(vb.items())[:8])
    return (name + (' on ' + port if port else '')), sev, detail


class Receiver:
    """The receiver's state: settings, sources, recent traps and notification limits. handle() is the whole logic."""

    def __init__(self, cfg=None, send=None, resolve=None, state=None):
        self.send = send or _notify
        self.resolve = resolve or _resolve
        self.state = pathlib.Path(state or STATE)
        self.recent = collections.deque(self._old(), maxlen=KEEP)
        self.counts = collections.Counter()
        self.last = {}
        self.sent = collections.deque()
        self.configure(cfg if cfg is not None else _settings())

    def _old(self):
        try:
            d = json.loads(self.state.read_text())
            return [x for x in d.get('traps', []) if isinstance(x, dict)][-KEEP:]
        except (OSError, ValueError, AttributeError):
            return []

    def configure(self, cfg):
        self.cfg = cfg
        t = cfg.get('traps') or {}
        self.traps = t
        self.communities = [c.encode() for c in t.get('communities') or []]
        self.sources = {}
        for d in cfg.get('devices') or []:
            for a in self.resolve(d['address']):
                self.sources.setdefault(a, d)

    def allowed(self, t, community):
        return any(hmac.compare_digest(community, c) for c in self.communities)

    def handle(self, data, addr, now=None):
        """One datagram from addr (ip, port). Returns the bytes to answer with, or None."""
        now = time.time() if now is None else now
        ip = str(addr[0]).split('%')[0]
        if ip.startswith('::ffff:'):
            ip = ip[7:]
        dev = self.sources.get(ip)
        try:
            if dev is None and not self.traps.get('any_source'):
                raise Ignored('unknown source')
            try:
                t = parse(bytes(data))
            except (hxsnmp.Error, IndexError, ValueError, StopIteration) as e:
                raise Ignored('not a trap (%s)' % str(e)[:60])
            if not self.allowed(t, t['community']):
                raise Ignored('wrong community')
        except Ignored as e:
            self.counts[str(e).split(' (')[0]] += 1
            return None
        title, sev, detail = describe(t)
        who = dev['name'] if dev else ip
        row = {'time': round(now, 3), 'source': ip, 'device': dev['name'] if dev else None, 'device_id': dev['id'] if dev else None,
               'version': t['version'], 'kind': t['kind'], 'trap': t['trap'], 'title': title, 'severity': sev, 'detail': detail,
               'uptime': t['uptime'] if isinstance(t['uptime'], int) else None}
        self.recent.append(row)
        self.counts['received'] += 1
        self.notify(row, who, now)
        self.save(now)
        return inform_response(bytes(data), t) if t['kind'] == 'inform' else None

    def notify(self, row, who, now):
        level = self.traps.get('notify', 'warning')
        if level == 'never' or SEVERITY.index(row['severity']) < SEVERITY.index(level):
            return
        key = (row['source'], row['trap'], row['title'])
        if now - self.last.get(key, -QUIET) < QUIET:
            self.counts['notification held back'] += 1; return
        while self.sent and now - self.sent[0] > 3600:
            self.sent.popleft()
        if len(self.sent) >= HOURLY:
            self.counts['notification held back'] += 1; return
        self.last[key] = now; self.sent.append(now)
        self.send('SNMP trap from %s: %s' % (who, row['title']),
                  'HyperX RMM received an SNMP trap from %s (%s).\n\n%s\n\nTrap: %s\n%s\n\nDevices > Network devices > SNMP traps lists the '
                  'recent traps.' % (who, row['source'], row['title'], row['trap'], row['detail']), row['severity'])

    def save(self, now=None):
        out = {'schema': 1, 'saved': round(time.time() if now is None else now, 3), 'listening': bool(self.traps.get('enabled')),
               'counts': dict(self.counts), 'traps': list(self.recent)}
        self.state.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.state.parent, prefix='.snmp-traps.')
        try:
            with os.fdopen(fd, 'w') as f:
                os.fchmod(f.fileno(), 0o644); json.dump(out, f, separators=(',', ':')); f.flush(); os.fsync(f.fileno())
            os.replace(tmp, self.state)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)


def _settings():
    import hxnetdev
    return hxnetdev.load()


def _resolve(address):
    try:
        ipaddress.ip_address(address)
        return [address]
    except ValueError:
        pass
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(address, None, proto=socket.IPPROTO_UDP)})
    except OSError:
        return []


def _notify(subject, body, severity):
    import hxnotify
    print('SNMP trap notification:', subject, '->', hxnotify.send(subject, body, severity=severity), flush=True)


def serve():
    """Listen while traps are on; read the settings again every minute (and rebind when the address changes)."""
    r = Receiver(); sock = None; bound = None; next_load = 0
    while True:
        now = time.monotonic()
        if now >= next_load:
            try:
                r.configure(_settings())
            except Exception as e:
                print('SNMP traps: settings not read:', type(e).__name__, flush=True)
            next_load = now + RELOAD
            want = (r.traps['bind'], r.traps['port']) if r.traps.get('enabled') else None
            if want != bound:
                if sock:
                    sock.close(); sock = None
                if want:
                    try:
                        fam = socket.AF_INET6 if ':' in want[0] else socket.AF_INET
                        sock = socket.socket(fam, socket.SOCK_DGRAM); sock.bind(want); sock.settimeout(1.0)
                        print('SNMP traps: listening on UDP %s port %d' % want, flush=True)
                    except OSError as e:
                        print('SNMP traps: cannot listen on UDP %s port %d (%s)' % (want[0], want[1], e.strerror), flush=True)
                        sock = None; want = None
                else:
                    print('SNMP traps: off', flush=True)
                bound = want
                r.save()
        if not sock:
            time.sleep(5); continue
        try:
            data, addr = sock.recvfrom(hxsnmp.MAX_MESSAGE)
        except socket.timeout:
            continue
        except OSError:
            time.sleep(1); continue
        try:
            reply = r.handle(data, addr)
            if reply:
                sock.sendto(reply, addr)
        except Exception as e:   # one bad message never stops the receiver
            print('SNMP traps: message from %s not handled (%s)' % (addr[0], type(e).__name__), flush=True)


def main(argv):
    if argv == ['serve']:
        serve(); return 0
    if argv == ['recent']:
        for t in Receiver(cfg={})._old()[-50:]:
            print(time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t['time'])), t.get('device') or t['source'], t['severity'], t['title'])
        return 0
    print(__doc__.strip().splitlines()[-2].strip() + '\n' + __doc__.strip().splitlines()[-1].strip(), file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
