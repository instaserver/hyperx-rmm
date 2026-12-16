"""HyperX RMM SNMP client: read-only SNMP v2c and v3 (USM) over UDP, in the Python standard library.

Only reads: GET, GETNEXT and GETBULK. HyperX RMM never sends SET requests, so a community or user with read-only
rights is enough, and is what the documentation asks for.

SNMP v3 security: authentication HMAC-MD5-96, HMAC-SHA-96 (RFC 3414) and HMAC-SHA-2 (RFC 7860: SHA-224, SHA-256,
SHA-384, SHA-512); privacy AES-128 in CFB mode (RFC 3826). DES is not offered: it is broken and devices that only
speak DES should use a separate management network instead. Python has no AES in its standard library, so the block
cipher below is a small, plain implementation of FIPS-197 (encryption only, which is all CFB needs). It handles a few
hundred bytes per poll, so its speed does not matter.

  s = Session('192.0.2.20', version='3', user='hxmonitor', auth='sha256', auth_key='...', priv='aes', priv_key='...')
  s.get(['1.3.6.1.2.1.1.5.0'])            -> {'1.3.6.1.2.1.1.5.0': b'FS01'}
  s.walk('1.3.6.1.2.1.2.2.1.8', 512)      -> [('1.3.6.1.2.1.2.2.1.8.1', 1), ...]

Values come back as int, bytes (OCTET STRING), str (OBJECT IDENTIFIER), IPv4 address text (IpAddress, tagged with
the IpAddr class), or None for noSuchObject, noSuchInstance and endOfMibView.
"""
import hashlib, hmac, ipaddress, os, secrets, socket, struct, time

# ---- BER ----------------------------------------------------------------------------------------------------------
INTEGER, OCTETS, NULL, OID, SEQ = 0x02, 0x04, 0x05, 0x06, 0x30
IPADDR, COUNTER32, GAUGE32, TIMETICKS, OPAQUE, COUNTER64 = 0x40, 0x41, 0x42, 0x43, 0x44, 0x46
NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB = 0x80, 0x81, 0x82
GET, GETNEXT, RESPONSE, GETBULK, REPORT = 0xA0, 0xA1, 0xA2, 0xA5, 0xA8
MAX_MESSAGE = 65507


class Error(Exception):
    """Any SNMP failure, with a message for the person (timeout, wrong community, authentication, ...)."""


class IpAddr(str):
    pass


def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def tlv(tag, body):
    return bytes([tag]) + _len(len(body)) + body


def enc_int(v, tag=INTEGER):
    n = max(1, (v.bit_length() + 8) // 8) if tag == INTEGER else max(1, (v.bit_length() + 7) // 8)
    b = v.to_bytes(n, 'big', signed=tag == INTEGER)
    if tag != INTEGER and b[0] & 0x80:
        b = b'\0' + b
    return tlv(tag, b)


def enc_oid(oid):
    parts = [int(x) for x in str(oid).strip('.').split('.')]
    if len(parts) < 2 or parts[0] > 2 or parts[1] >= 40 and parts[0] < 2 or any(p < 0 for p in parts):
        raise Error('Invalid OID ' + str(oid))
    out = bytearray()
    for i, p in enumerate([parts[0] * 40 + parts[1]] + parts[2:]):
        chunk = [p & 0x7f]; p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7f)); p >>= 7
        out += bytes(reversed(chunk))
    return tlv(OID, bytes(out))


def seq(*items, tag=SEQ):
    return tlv(tag, b''.join(items))


def items(b, i=0, end=None):
    """Yield (tag, start, end) for each TLV in b[i:end]; start and end bound the value."""
    end = len(b) if end is None else end
    while i < end:
        if i + 2 > end:
            raise Error('Truncated SNMP message')
        tag = b[i]; n = b[i + 1]; i += 2
        if n & 0x80:
            k = n & 0x7f
            if not 1 <= k <= 4 or i + k > end:
                raise Error('Invalid SNMP length')
            n = int.from_bytes(b[i:i + k], 'big'); i += k
        if i + n > end:
            raise Error('Truncated SNMP message')
        yield tag, i, i + n
        i += n


def parts(b, start, end, want=None):
    out = list(items(b, start, end))
    if want is not None and len(out) != want:
        raise Error('Unexpected SNMP message layout')
    return out


def dec_oid(raw):
    if not raw:
        raise Error('Empty OID')
    vals, v = [], 0
    for c in raw:
        v = (v << 7) | (c & 0x7f)
        if not c & 0x80:
            vals.append(v); v = 0
    first = vals[0]
    head = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    return '.'.join(str(x) for x in head + vals[1:])


def value(tag, raw):
    if tag == INTEGER:
        return int.from_bytes(raw, 'big', signed=True) if raw else 0
    if tag in (COUNTER32, GAUGE32, TIMETICKS, COUNTER64):
        return int.from_bytes(raw, 'big', signed=False) if raw else 0
    if tag in (OCTETS, OPAQUE):
        return bytes(raw)
    if tag == OID:
        return dec_oid(raw)
    if tag == IPADDR:
        return IpAddr(ipaddress.IPv4Address(bytes(raw))) if len(raw) == 4 else None
    return None   # NULL, noSuchObject, noSuchInstance, endOfMibView


def enc_value(v):
    """For the test agent and requests: None is NULL, int INTEGER, bytes/str OCTET STRING, IpAddr IpAddress."""
    if v is None:
        return tlv(NULL, b'')
    if isinstance(v, tuple):          # (tag, python value) for explicit types
        tag, x = v
        if tag in (COUNTER32, GAUGE32, TIMETICKS, COUNTER64):
            return enc_int(x, tag)
        if tag == OID:
            return enc_oid(x)
        if tag in (NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB):
            return tlv(tag, b'')
        raise Error('Unsupported value type')
    if isinstance(v, IpAddr):
        return tlv(IPADDR, ipaddress.IPv4Address(v).packed)
    if isinstance(v, bool):
        raise Error('Unsupported value type')
    if isinstance(v, int):
        return enc_int(v)
    if isinstance(v, str):
        v = v.encode()
    return tlv(OCTETS, bytes(v))


def oid_key(oid):
    return tuple(int(x) for x in oid.split('.'))


def pdu(tag, reqid, bindings, a=0, b=0):
    vbs = seq(*[seq(enc_oid(o), enc_value(v)) for o, v in bindings])
    return seq(enc_int(reqid), enc_int(a), enc_int(b), vbs, tag=tag)


def parse_pdu(b, start, end):
    """(tag, request id, error status, error index, [(oid, value)]) of the PDU whose TLV value is b[start:end]."""
    f = parts(b, start, end, 4)
    rid = value(INTEGER, b[f[0][1]:f[0][2]]); es = value(INTEGER, b[f[1][1]:f[1][2]]); ei = value(INTEGER, b[f[2][1]:f[2][2]])
    out = []
    for t, s, e in items(b, f[3][1], f[3][2]):
        (ot, os_, oe), (vt, vs, ve) = parts(b, s, e, 2)
        if ot != OID:
            raise Error('Invalid variable binding')
        out.append((dec_oid(b[os_:oe]), value(vt, b[vs:ve])))
    return rid, es, ei, out


def read_pdu(b):
    """The PDU TLV at the start of b: (tag, start, end)."""
    t, s, e = next(items(b, 0, len(b)))
    return t, s, e


ERRORS = {1: 'tooBig', 2: 'noSuchName', 3: 'badValue', 4: 'readOnly', 5: 'genErr', 6: 'noAccess', 7: 'wrongType',
          8: 'wrongLength', 9: 'wrongEncoding', 10: 'wrongValue', 11: 'noCreation', 12: 'inconsistentValue',
          13: 'resourceUnavailable', 14: 'commitFailed', 15: 'undoFailed', 16: 'authorizationError', 17: 'notWritable',
          18: 'inconsistentName'}

# ---- AES-128 (FIPS-197), encryption only ----------------------------------------------------------------------------


def _sbox():
    sbox = [0] * 256; p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xff) ^ (0x1b if p & 0x80 else 0)
        q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xff
        if q & 0x80:
            q ^= 0x09
        x = q ^ ((q << 1 | q >> 7) & 0xff) ^ ((q << 2 | q >> 6) & 0xff) ^ ((q << 3 | q >> 5) & 0xff) ^ ((q << 4 | q >> 4) & 0xff)
        sbox[p] = x ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


SBOX = _sbox()


def _xt(a):
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else a << 1


def aes_expand(key):
    if len(key) != 16:
        raise Error('AES-128 needs a 16-byte key')
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]; rcon = 1
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [SBOX[x] for x in t[1:] + t[:1]]; t[0] ^= rcon; rcon = _xt(rcon)
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    return [sum(w[r * 4:r * 4 + 4], []) for r in range(11)]


def aes_block(rk, block):
    s = [a ^ b for a, b in zip(block, rk[0])]
    for r in range(1, 11):
        s = [SBOX[x] for x in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]           # ShiftRows (column-major state)
        if r != 10:
            m = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]; t = a[0] ^ a[1] ^ a[2] ^ a[3]
                m += [a[i] ^ t ^ _xt(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
            s = m
        s = [a ^ b for a, b in zip(s, rk[r])]
    return bytes(s)


def aes_cfb(key, iv, data, decrypt):
    rk = aes_expand(key); out = bytearray(); prev = iv
    for i in range(0, len(data), 16):
        ks = aes_block(rk, prev); chunk = data[i:i + 16]
        c = bytes(a ^ b for a, b in zip(chunk, ks))
        out += c
        prev = (chunk if decrypt else c).ljust(16, b'\0') if len(chunk) == 16 else prev
    return bytes(out)

# ---- USM (RFC 3414, RFC 7860, RFC 3826) -----------------------------------------------------------------------------

AUTH = {'md5': (hashlib.md5, 12), 'sha': (hashlib.sha1, 12), 'sha224': (hashlib.sha224, 16), 'sha256': (hashlib.sha256, 24),
        'sha384': (hashlib.sha384, 32), 'sha512': (hashlib.sha512, 48)}
PRIV = ('aes',)
REPORTS = {'1.3.6.1.6.3.15.1.1.1.0': 'The device refused this security level (check authentication and privacy)',
           '1.3.6.1.6.3.15.1.1.2.0': 'Not in time window', '1.3.6.1.6.3.15.1.1.3.0': 'Unknown SNMP v3 user name',
           '1.3.6.1.6.3.15.1.1.4.0': 'Unknown engine ID', '1.3.6.1.6.3.15.1.1.5.0': 'Wrong authentication password or protocol',
           '1.3.6.1.6.3.15.1.1.6.0': 'Wrong privacy password or protocol', '1.3.6.1.6.3.11.2.1.3.0': 'Unknown SNMP context'}
_keys = {}


def password_key(proto, password):
    """Ku: the hash of the password repeated to 1 MiB (RFC 3414 A.2)."""
    h = AUTH[proto][0]()
    pw = password.encode() if isinstance(password, str) else password
    if len(pw) < 8:
        raise Error('SNMP v3 passwords have at least 8 characters')
    data = (pw * (1048576 // len(pw) + 1))[:1048576]
    h.update(data)
    return h.digest()


def localize(proto, password, engine):
    k = (proto, password, engine)
    if k not in _keys:
        if len(_keys) > 256:
            _keys.clear()
        ku = password_key(proto, password)
        _keys[k] = AUTH[proto][0](ku + engine + ku).digest()
    return _keys[k]


class Session:
    def __init__(self, host, port=161, version='2c', community='public', user='', auth='none', auth_key='',
                 priv='none', priv_key='', timeout=2.0, retries=1, context=''):
        if version not in ('2c', '3'):
            raise Error('SNMP version must be 2c or 3')
        if version == '3':
            if auth != 'none' and auth not in AUTH:
                raise Error('Unknown authentication protocol')
            if priv != 'none' and (priv not in PRIV or auth == 'none'):
                raise Error('Privacy needs authentication, and AES')
            if not user:
                raise Error('Enter the SNMP v3 user name')
        self.host, self.port, self.version, self.community = host, int(port), version, community
        self.user, self.auth, self.auth_key, self.priv, self.priv_key = user, auth, auth_key, priv, priv_key
        self.timeout, self.retries, self.context = float(timeout), int(retries), context
        self.engine = None; self.boots = self.etime = 0; self.synced = 0.0

    # -- transport --
    def _exchange(self, build, check):
        """Send build(attempt) and return the first answer check() accepts (it returns non-None), within the retries."""
        info = socket.getaddrinfo(self.host, self.port, 0, socket.SOCK_DGRAM)[0]
        with socket.socket(info[0], socket.SOCK_DGRAM) as s:
            s.connect(info[4])
            for attempt in range(self.retries + 1):
                s.send(build(attempt)); deadline = time.monotonic() + self.timeout
                while True:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        break
                    s.settimeout(left)
                    try:
                        data = s.recv(MAX_MESSAGE)
                    except (socket.timeout, TimeoutError):
                        break
                    except ConnectionRefusedError:
                        raise Error('Port %d closed (no SNMP service)' % self.port) from None
                    try:
                        r = check(data)
                    except Error:
                        raise
                    except Exception:
                        r = None
                    if r is not None:
                        return r
        raise Error('No answer (timeout)')

    # -- v2c --
    def _v2c(self, tag, bindings, a=0, b=0):
        rid = secrets.randbelow(2 ** 31 - 1) + 1
        msg = seq(enc_int(1), tlv(OCTETS, self.community.encode()), pdu(tag, rid, bindings, a, b))

        def check(data):
            f = parts(data, *next(items(data))[1:], want=3)
            if value(INTEGER, data[f[0][1]:f[0][2]]) != 1:
                return None
            t, s, e = f[2]
            if t != RESPONSE:
                return None
            r = parse_pdu(data, s, e)
            return r if r[0] == rid else None
        return self._exchange(lambda _: msg, check)

    # -- v3 --
    def _discover(self):
        mid = secrets.randbelow(2 ** 31 - 1) + 1; rid = secrets.randbelow(2 ** 31 - 1) + 1
        usm = seq(tlv(OCTETS, b''), enc_int(0), enc_int(0), tlv(OCTETS, b''), tlv(OCTETS, b''), tlv(OCTETS, b''))
        msg = seq(enc_int(3), seq(enc_int(mid), enc_int(MAX_MESSAGE), tlv(OCTETS, b'\x04'), enc_int(3)), tlv(OCTETS, usm),
                  seq(tlv(OCTETS, b''), tlv(OCTETS, b''), pdu(GET, rid, [])))

        def check(data):
            m = self._parse3(data, mid, discovery=True)
            return m
        m = self._exchange(lambda _: msg, check)
        if not m['engine']:
            raise Error('The device did not report its SNMP engine ID')
        self.engine, self.boots, self.etime, self.synced = m['engine'], m['boots'], m['time'], time.monotonic()

    def _parse3(self, data, mid, discovery=False):
        """Parse and verify a v3 answer. Returns dict(engine, boots, time, pdu=(tag, rid, es, ei, vbs)) or None."""
        _, s, e = next(items(data))
        f = parts(data, s, e, 4)
        if value(INTEGER, data[f[0][1]:f[0][2]]) != 3:
            return None
        g = parts(data, f[1][1], f[1][2], 4)
        if value(INTEGER, data[g[0][1]:g[0][2]]) != mid:
            return None
        flags = data[g[2][1]:g[2][2]]; flags = flags[0] if flags else 0
        u = parts(data, f[2][1], f[2][2], 1)[0]
        us = parts(data, u[1], u[2], 6)
        engine = bytes(data[us[0][1]:us[0][2]]); boots = value(INTEGER, data[us[1][1]:us[1][2]]); etime = value(INTEGER, data[us[2][1]:us[2][2]])
        auth_s, auth_e = us[4][1], us[4][2]; salt = bytes(data[us[5][1]:us[5][2]])
        if flags & 1 and not discovery:
            if self.auth == 'none':
                return None
            h, n = AUTH[self.auth]
            if auth_e - auth_s != n:
                raise Error('Wrong authentication protocol')
            zeroed = data[:auth_s] + b'\0' * n + data[auth_e:]
            key = localize(self.auth, self.auth_key, engine)
            if not hmac.compare_digest(hmac.new(key, zeroed, h).digest()[:n], data[auth_s:auth_e]):
                raise Error('Answer failed authentication (wrong authentication password?)')
        t, ss, se = f[3]
        if t == OCTETS:
            if not flags & 2 or self.priv == 'none' or discovery:
                return None
            if len(salt) != 8:
                raise Error('Invalid privacy parameters')
            key = localize(self.auth, self.priv_key, engine)[:16]
            plain = aes_cfb(key, struct.pack('>II', boots, etime) + salt, bytes(data[ss:se]), True)
            b = plain; _, ss, se = next(items(b)); body = b
        else:
            body = data
        sp = parts(body, ss, se, 3)
        tag, ps, pe = sp[2]
        if tag not in (RESPONSE, REPORT):
            return None
        out = dict(engine=engine, boots=boots, time=etime, tag=tag, pdu=parse_pdu(body, ps, pe))
        if tag == REPORT and not discovery:
            oid = out['pdu'][3][0][0] if out['pdu'][3] else ''
            raise Error(REPORTS.get(oid, 'The device sent an SNMP report (%s)' % oid))
        return out

    def _v3(self, tag, bindings, a=0, b=0, again=True):
        if self.engine is None or time.monotonic() - self.synced > 120:
            self._discover()
        mid = secrets.randbelow(2 ** 31 - 1) + 1; rid = secrets.randbelow(2 ** 31 - 1) + 1
        level = (1 if self.auth != 'none' else 0) | (2 if self.priv != 'none' else 0)
        scoped = seq(tlv(OCTETS, self.engine), tlv(OCTETS, self.context.encode()), pdu(tag, rid, bindings, a, b))

        def build(_):
            etime = self.etime + int(time.monotonic() - self.synced)
            salt = b''; body = scoped
            if level & 2:
                salt = secrets.token_bytes(8)
                key = localize(self.auth, self.priv_key, self.engine)[:16]
                body = tlv(OCTETS, aes_cfb(key, struct.pack('>II', self.boots, etime) + salt, scoped, False))
            n = AUTH[self.auth][1] if level & 1 else 0
            usm_head = tlv(OCTETS, self.engine) + enc_int(self.boots) + enc_int(etime) + tlv(OCTETS, self.user.encode())
            usm = seq(usm_head, tlv(OCTETS, b'\0' * n), tlv(OCTETS, salt))
            head = enc_int(3) + seq(enc_int(mid), enc_int(MAX_MESSAGE), tlv(OCTETS, bytes([level | 4])), enc_int(3))
            sec = tlv(OCTETS, usm)
            msg = seq(head, sec, body)
            if n:
                # The authentication parameters sit at a known place: after the message and USM headers.
                pre = len(msg) - len(head) - len(sec) - len(body)
                off = pre + len(head) + (len(sec) - len(usm)) + (len(usm) - len(usm_head) - len(tlv(OCTETS, b'\0' * n)) - len(tlv(OCTETS, salt))) + len(usm_head) + 2
                key = localize(self.auth, self.auth_key, self.engine)
                mac = hmac.new(key, msg, AUTH[self.auth][0]).digest()[:n]
                if msg[off:off + n] != b'\0' * n:
                    raise Error('Internal error placing the SNMP authentication code')
                msg = msg[:off] + mac + msg[off + n:]
            return msg

        try:
            m = self._exchange(build, lambda data: self._parse3(data, mid))
        except Error as e:
            if again and str(e) in ('Not in time window', 'Unknown engine ID'):
                self.engine = None
                return self._v3(tag, bindings, a, b, again=False)
            raise
        if m['tag'] == RESPONSE:
            self.boots, self.etime, self.synced = m['boots'], m['time'], time.monotonic()
        return m['pdu']

    # -- requests --
    def request(self, tag, bindings, a=0, b=0):
        r = (self._v2c if self.version == '2c' else self._v3)(tag, bindings, a, b)
        _, es, ei, vbs = r
        if es:
            raise Error('The device answered with an error (%s)' % ERRORS.get(es, es))
        return vbs

    def get(self, oids):
        """{oid: value} for up to 30 OIDs; a missing object gives None."""
        out = {}
        oids = list(oids)
        for i in range(0, len(oids), 30):
            for o, v in self.request(GET, [(x, None) for x in oids[i:i + 30]]):
                out[o] = v
        return out

    def walk(self, base, limit=512, repetitions=25):
        """[(oid, value)] of every object under base, in order, at most limit rows (GETBULK)."""
        base = str(base).strip('.'); prefix = oid_key(base); cur = base; out = []
        while len(out) < limit:
            vbs = self.request(GETBULK, [(cur, None)], 0, min(repetitions, limit - len(out)))
            if not vbs:
                break
            done = False
            for o, v in vbs:
                k = oid_key(o)
                if k[:len(prefix)] != prefix or v is None and o == cur or k <= oid_key(cur):
                    done = True; break
                out.append((o, v)); cur = o
                if len(out) >= limit:
                    break
            if done:
                break
        return out


def text(v, n=200):
    """An OCTET STRING as printable text (lossy), for names and descriptions."""
    if v is None:
        return ''
    if isinstance(v, (bytes, bytearray)):
        v = bytes(v).split(b'\0', 1)[0].decode('utf-8', 'replace')
    return ''.join(c for c in str(v) if c.isprintable()).strip()[:n]
