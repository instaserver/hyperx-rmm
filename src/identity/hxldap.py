"""Minimal LDAP v3 client for Active Directory sign-in (standard library only).

Covers exactly what HyperX RMM needs: LDAPS or StartTLS, simple bind, subtree/base search and unbind. Filters are
built from tuples, never parsed from strings, so a user name can never change the meaning of a filter:

    ('and', [f, ...])  ('or', [f, ...])  ('not', f)
    ('eq', attribute, value)  ('present', attribute)  ('ext', matching_rule_oid, attribute, value)

Plain (unencrypted) LDAP is refused: passwords only travel inside TLS.
"""
import hashlib, socket, ssl, urllib.parse

STARTTLS_OID = '1.3.6.1.4.1.1466.20037'
IN_CHAIN = '1.2.840.113556.1.4.1941'      # AD: transitive (nested) group membership
BIT_AND = '1.2.840.113556.1.4.803'        # AD: bitwise AND, used for "account disabled"
MAX_MESSAGE = 4 * 1024 * 1024
RESULT_TEXT = {0: 'success', 1: 'operations error', 2: 'protocol error', 4: 'size limit exceeded',
               8: 'stronger authentication required (use LDAPS or StartTLS)', 10: 'referral',
               13: 'confidentiality required (use LDAPS or StartTLS)', 32: 'no such object (check the base DN)',
               34: 'invalid DN syntax', 49: 'invalid credentials', 50: 'insufficient access rights', 51: 'busy',
               52: 'unavailable', 53: 'unwilling to perform'}


class Error(Exception):
    """Connection, TLS or protocol problem, with a message an administrator can act on."""


class ResultError(Error):
    def __init__(self, code, diagnostic=''):
        self.code = code
        self.diagnostic = diagnostic
        super().__init__('LDAP error %d: %s%s' % (code, RESULT_TEXT.get(code, 'unknown'), (' (%s)' % diagnostic[:200]) if diagnostic else ''))


class UntrustedCertificate(Error):
    def __init__(self, der, reason):
        self.der = der
        self.sha256 = hashlib.sha256(der).hexdigest().upper() if der else ''
        super().__init__('The domain controller certificate is not trusted: %s' % reason)


# ---- BER encoding -------------------------------------------------------------------------------------------------

def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def tlv(tag, body):
    return bytes([tag]) + _len(len(body)) + body


def integer(n, tag=0x02):
    return tlv(tag, n.to_bytes(max(1, (n.bit_length() + 8) // 8), 'big', signed=True))


def octets(s, tag=0x04):
    return tlv(tag, s.encode('utf-8') if isinstance(s, str) else bytes(s))


def boolean(v, tag=0x01):
    return tlv(tag, b'\xff' if v else b'\x00')


def seq(*parts, tag=0x30):
    return tlv(tag, b''.join(parts))


def encode_filter(f):
    kind = f[0]
    if kind in ('and', 'or'):
        if not f[1]:
            raise ValueError('empty filter set')
        return seq(*[encode_filter(x) for x in f[1]], tag=0xa0 if kind == 'and' else 0xa1)
    if kind == 'not':
        return seq(encode_filter(f[1]), tag=0xa2)
    if kind == 'eq':
        return seq(octets(f[1]), octets(f[2]), tag=0xa3)
    if kind == 'present':
        return octets(f[1], tag=0x87)
    if kind == 'ext':
        return seq(octets(f[1], 0x81), octets(f[2], 0x82), octets(f[3], 0x83), tag=0xa9)
    raise ValueError('unknown filter ' + repr(kind))


# ---- BER decoding -------------------------------------------------------------------------------------------------

def parse(data, pos=0):
    """Return (tag, body, next_position) for the element at pos."""
    if pos + 2 > len(data):
        raise Error('Truncated LDAP message')
    tag, n = data[pos], data[pos + 1]
    pos += 2
    if n & 0x80:
        k = n & 0x7f
        if not 0 < k <= 4 or pos + k > len(data):
            raise Error('Invalid LDAP length')
        n = int.from_bytes(data[pos:pos + k], 'big')
        pos += k
    if pos + n > len(data):
        raise Error('Truncated LDAP message')
    return tag, data[pos:pos + n], pos + n


def children(body):
    out, pos = [], 0
    while pos < len(body):
        tag, b, pos = parse(body, pos)
        out.append((tag, b))
    return out


def to_int(b):
    return int.from_bytes(b, 'big', signed=True) if b else 0


def result(body):
    parts = children(body)
    if len(parts) < 3:
        raise Error('Invalid LDAP result')
    return to_int(parts[0][1]), parts[1][1].decode('utf-8', 'replace'), parts[2][1].decode('utf-8', 'replace')


# ---- Connection ---------------------------------------------------------------------------------------------------

def parse_url(url):
    """ldaps://host[:636] or ldap://host[:389] (StartTLS). Returns (scheme, host, port)."""
    u = urllib.parse.urlsplit(url.strip())
    if u.scheme not in ('ldaps', 'ldap') or not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in ('', '/'):
        raise ValueError('Use ldaps://dc01.example.com or ldap://dc01.example.com (StartTLS)')
    return u.scheme, u.hostname.lower(), u.port or (636 if u.scheme == 'ldaps' else 389)


def tls_context(ca_pem='', pin=''):
    """System CAs by default; only ca_pem when one is given; no CA check (fingerprint compared later) with a pin."""
    if pin:
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
    elif ca_pem:
        c = ssl.create_default_context(cadata=ca_pem)
    else:
        c = ssl.create_default_context()
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    return c


class Connection:
    def __init__(self, url, ca_pem='', pin='', timeout=10):
        self.scheme, self.host, self.port = parse_url(url)
        self.pin = pin.replace(':', '').upper()
        self.ctx = tls_context(ca_pem, self.pin)
        self.timeout = timeout
        self.msgid = 0
        self.certificate = b''
        try:
            raw = socket.create_connection((self.host, self.port), timeout=timeout)
        except OSError as e:
            raise Error('Cannot reach %s port %d: %s' % (self.host, self.port, e.strerror or e))
        self.sock = raw
        try:
            if self.scheme == 'ldap':
                code, _, diag = self._extended(STARTTLS_OID)
                if code:
                    raise ResultError(code, diag)
            self._wrap(raw)
        except BaseException:
            self.close()
            raise

    def _wrap(self, raw):
        try:
            self.sock = self.ctx.wrap_socket(raw, server_hostname=self.host)
        except ssl.SSLCertVerificationError as e:
            # Read the certificate again without checking it, so the wizard can show its fingerprint.
            der = b''
            try:
                c = tls_context(pin='x')
                with socket.create_connection((self.host, self.port), timeout=self.timeout) as s2:
                    if self.scheme == 'ldap':
                        tmp = Connection.__new__(Connection)
                        tmp.sock, tmp.msgid, tmp.timeout = s2, 0, self.timeout
                        tmp._extended(STARTTLS_OID)
                    with c.wrap_socket(s2, server_hostname=self.host) as t:
                        der = t.getpeercert(True) or b''
            except (OSError, Error):
                pass
            raise UntrustedCertificate(der, e.verify_message or str(e))
        except (ssl.SSLError, OSError) as e:
            raise Error('TLS with %s failed: %s' % (self.host, e))
        self.certificate = self.sock.getpeercert(True) or b''
        if self.pin and hashlib.sha256(self.certificate).hexdigest().upper() != self.pin:
            raise UntrustedCertificate(self.certificate, 'its fingerprint changed since it was trusted')

    def close(self):
        try:
            if self.sock:
                try:
                    self.sock.sendall(self._message(tlv(0x42, b'')))  # unbind
                except OSError:
                    pass
                self.sock.close()
        finally:
            self.sock = None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def _message(self, op):
        self.msgid += 1
        return seq(integer(self.msgid), op)

    def _read(self):
        head = self._exact(2)
        n = head[1]
        extra = b''
        if n & 0x80:
            k = n & 0x7f
            if not 0 < k <= 4:
                raise Error('Invalid LDAP length')
            extra = self._exact(k)
            n = int.from_bytes(extra, 'big')
        if n > MAX_MESSAGE:
            raise Error('LDAP reply too large')
        tag, body, _ = parse(head + extra + self._exact(n))
        if tag != 0x30:
            raise Error('Invalid LDAP message')
        parts = children(body)
        if len(parts) < 2:
            raise Error('Invalid LDAP message')
        return to_int(parts[0][1]), parts[1][0], parts[1][1]

    def _exact(self, n):
        out = b''
        while len(out) < n:
            try:
                b = self.sock.recv(min(65536, n - len(out)))
            except socket.timeout:
                raise Error('The domain controller did not answer in time')
            except OSError as e:
                raise Error('Connection to the domain controller failed: %s' % e)
            if not b:
                raise Error('The domain controller closed the connection')
            out += b
        return out

    def _request(self, op, want):
        self.sock.sendall(self._message(op))
        mine = self.msgid
        while True:
            mid, tag, body = self._read()
            if mid == 0 and tag == 0x78:  # notice of disconnection
                raise Error('The domain controller ended the session')
            if mid == mine:
                if tag != want:
                    raise Error('Unexpected LDAP reply')
                return body

    def _extended(self, oid):
        return result(self._request(seq(octets(oid, 0x80), tag=0x77), 0x78))

    def bind(self, name, password):
        """Simple bind. An empty password is refused (AD would treat it as an anonymous, successful bind)."""
        if not isinstance(password, str) or not password:
            raise ResultError(49, 'empty password')
        code, _, diag = result(self._request(seq(integer(3), octets(name), octets(password, 0x80), tag=0x60), 0x61))
        if code:
            raise ResultError(code, diag)

    def search(self, base, flt, attributes=(), scope=2, limit=0):
        """Return [(dn, {attribute_lower: [bytes, ...]})]. Referrals are skipped."""
        op = seq(octets(base), tlv(0x0a, bytes([scope])), tlv(0x0a, b'\x00'), integer(limit), integer(self.timeout),
                 boolean(False), encode_filter(flt), seq(*[octets(a) for a in attributes]), tag=0x63)
        self.sock.sendall(self._message(op))
        mine, out = self.msgid, []
        while True:
            mid, tag, body = self._read()
            if mid != mine:
                continue
            if tag == 0x64:
                parts = children(body)
                attrs = {}
                for _, a in children(parts[1][1]) if len(parts) > 1 else []:
                    ab = children(a)
                    attrs[ab[0][1].decode('utf-8', 'replace').lower()] = [v for _, v in children(ab[1][1])] if len(ab) > 1 else []
                out.append((parts[0][1].decode('utf-8', 'replace'), attrs))
            elif tag == 0x65:
                code, _, diag = result(body)
                if code not in (0, 4 if limit else 0):
                    raise ResultError(code, diag)
                return out
            elif tag != 0x73:
                raise Error('Unexpected LDAP reply')


def text(attrs, name):
    v = attrs.get(name.lower()) or [b'']
    return v[0].decode('utf-8', 'replace')


def guid(raw):
    """AD objectGUID (little-endian mixed) to its usual text form."""
    if len(raw) != 16:
        return raw.hex()
    import uuid
    return str(uuid.UUID(bytes_le=bytes(raw)))
