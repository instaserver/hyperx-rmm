"""Small HTTP(S) client for optional integrations (Synology DSM, package mirror).

No proxy, no redirects, bounded answers. HTTPS checks the certificate against the system trust store, or, when the
administrator compared and trusted a self-signed certificate in a wizard, against its SHA-256 fingerprint (pin).
"""
import hashlib, http.client, json, ssl, subprocess, urllib.parse

MAX_BODY = 8 * 1024 * 1024


class Problem(ValueError):
    """An error a wizard shows as it is. `detail` carries extra data (for example the certificate to trust)."""
    def __init__(self, msg, **detail):
        super().__init__(msg); self.detail = detail


def need(ok, msg, **detail):
    if not ok: raise Problem(msg, **detail)


def clean_url(v, example, schemes=('https',), path=False):
    """Normalise an address typed in a wizard. Returns scheme://host[:port][/path] in lower-case host form."""
    need(isinstance(v, str) and 0 < len(v.strip()) <= 300, 'Enter the address, for example ' + example)
    v = v.strip()
    if not path: v = v.rstrip('/')
    if '://' not in v: v = schemes[0] + '://' + v
    u = urllib.parse.urlsplit(v)
    need(u.scheme in schemes, 'The address must start with ' + ' or '.join(s + '://' for s in schemes) + ', for example ' + example)
    need(u.hostname and not u.username and not u.password and not u.fragment and not any(ord(c) < 33 for c in v) and '\\' not in v,
         'Enter a plain address, for example ' + example)
    need(path or (u.path in ('', '/') and not u.query), 'Enter only the address and port, for example ' + example)
    try: u.port
    except ValueError: raise Problem('Invalid port in ' + v)
    out = f'{u.scheme}://{u.netloc.lower()}'
    if path: out += (u.path or '/') + ('?' + u.query if u.query else '')
    return out


def describe_cert(der):
    """Fingerprint plus subject, issuer and expiry (from openssl, best effort)."""
    out = dict(sha256=hashlib.sha256(der).hexdigest())
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        p = subprocess.run(['/usr/bin/openssl', 'x509', '-noout', '-subject', '-issuer', '-enddate'], input=pem,
                           capture_output=True, text=True, timeout=5)
        for line in p.stdout.splitlines():
            k, _, v = line.partition('=')
            if k in ('subject', 'issuer', 'notAfter'): out[k.lower()] = v.strip()
    except (OSError, ValueError, subprocess.SubprocessError): pass
    return out


def pretty(fpr): return ':'.join(fpr[i:i + 2] for i in range(0, len(fpr), 2)).upper()


def friendly(e):
    s = str(e)
    if isinstance(e, ssl.SSLError): return 'TLS error: ' + str(getattr(e, 'reason', None) or s)[:80]
    if 'Name or service not known' in s or 'nodename nor servname' in s or 'No address associated' in s or 'Temporary failure in name resolution' in s:
        return 'name not found'
    if isinstance(e, ConnectionRefusedError): return 'connection refused'
    if isinstance(e, TimeoutError) or 'timed out' in s: return 'timed out'
    if isinstance(e, OSError) and e.errno == 113: return 'no route to host'
    return type(e).__name__


class Client:
    """One base address (scheme://host:port), an optional certificate pin, a label used in messages."""
    def __init__(self, base, pin=None, label='The server', timeout=15):
        u = urllib.parse.urlsplit(base)
        self.scheme = u.scheme; self.host = u.hostname; self.port = u.port or (443 if u.scheme == 'https' else 80)
        self.pin = pin if self.scheme == 'https' else None; self.label = label; self.timeout = timeout

    def _connect(self, timeout):
        if self.scheme == 'http':
            c = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
            try: c.connect()
            except OSError as e:
                c.close(); raise Problem(f'Cannot reach {self.host}:{self.port} ({friendly(e)})')
            return c
        if self.pin:
            ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        else: ctx = ssl.create_default_context()
        c = http.client.HTTPSConnection(self.host, self.port, timeout=timeout, context=ctx)
        try: c.connect()
        except ssl.SSLCertVerificationError:
            c.close(); raise Problem(f'{self.label}\'s certificate is not publicly trusted (self-signed or from an internal CA)', certificate=self.peer_cert())
        except (OSError, ssl.SSLError) as e:
            c.close(); raise Problem(f'Cannot reach {self.host}:{self.port} ({friendly(e)})')
        if self.pin:
            got = hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest()
            if got != self.pin:
                c.close(); raise Problem(f'{self.label} presented a different certificate than the one you trusted. If it was renewed, run the wizard again.',
                                         certificate=self.peer_cert(), changed=True)
        return c

    def socket(self, timeout=None):
        """A connected (and, for https, verified or pinned) socket, for protocols other than plain HTTP (WebSocket)."""
        c = self._connect(timeout or self.timeout)
        s = c.sock; c.sock = None; c.close()
        return s

    def peer_cert(self):
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        try:
            c = http.client.HTTPSConnection(self.host, self.port, timeout=10, context=ctx); c.connect()
            try: return describe_cert(c.sock.getpeercert(binary_form=True))
            finally: c.close()
        except (OSError, ssl.SSLError): return None

    def request(self, path, method='GET', form=None, headers=None, timeout=None):
        """Returns (status, body bytes). form: dict sent as application/x-www-form-urlencoded."""
        c = self._connect(timeout or self.timeout)
        try:
            h = {'Accept': 'application/json', 'User-Agent': 'HyperX-RMM'}
            h.update(headers or {})
            body = None
            if form is not None:
                body = urllib.parse.urlencode(form).encode(); h['Content-Type'] = 'application/x-www-form-urlencoded'
            c.request(method, path, body=body, headers=h)
            r = c.getresponse(); raw = r.read(MAX_BODY + 1)
            need(len(raw) <= MAX_BODY, f'{self.label} sent an answer that is too large')
            return r.status, raw
        except (OSError, http.client.HTTPException) as e:
            raise Problem(f'{self.label} did not answer {path.split("?")[0]} ({friendly(e)})')
        finally: c.close()

    def json(self, path, method='GET', form=None, headers=None, timeout=None):
        status, raw = self.request(path, method, form, headers, timeout)
        if status in (301, 302, 303, 307, 308): raise Problem(f'{self.label} redirects {path.split("?")[0]} (HTTP {status}). Use the final address, usually with https:// and the port.')
        if status == 404: raise Problem(f'{self.label} has no {path.split("?")[0]} (HTTP 404). Check the address and port.')
        need(200 <= status < 300, f'{self.label}: HTTP {status} for {path.split("?")[0]}')
        try: return json.loads(raw)
        except ValueError: raise Problem(f'{self.label} sent an answer that is not JSON. Check the address and port.')
