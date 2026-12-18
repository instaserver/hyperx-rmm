"""HX SSL AUTOMATION 1.0.0: a small ACME client (RFC 8555) for Let's Encrypt, ZeroSSL, Google Trust Services, SSL.com
and any other ACME CA (step-ca, Smallstep, internal ACME servers).

Standard library and /usr/bin/openssl only. Account keys are ECDSA P-256 (ES256 signatures); External Account Binding
(HS256) for CAs that need it. The Remote broker (remote/certificates.py) drives it:

    with hxacme.Client(directory, account_key_pem, kid) as c:
        kid = c.register(email, eab_kid, eab_hmac)               # once per account (finds an existing one, too)
        order_url, order = c.new_order(['www.example.com'])
        for url in order['authorizations']:
            a = c.get(url)                                       # pick a challenge, publish it (DNS TXT or a file)
            c.respond(challenge['url'])
        c.wait(order_url, ('ready', 'valid'))
        order = c.finalize(order, csr_der)
        pem = c.download(order['certificate'])

Every request is a POST signed with the account key (POST-as-GET for reads), with a fresh nonce; a badNonce answer
is retried once with the nonce the CA sent. Problems from the CA become hxacme.Error with the CA's own words.
"""
import base64, hashlib, hmac, json, pathlib, re, ssl, time, urllib.error, urllib.request
import hxcerts

MARK = 'HX SSL AUTOMATION 1.0.0'
USER_AGENT = 'HyperX-RMM-ACME/1.0'
Error = hxcerts.Error
b64u = hxcerts.b64u


def _der_ecdsa_to_raw(sig, size=32):
    """openssl writes ECDSA signatures as DER SEQUENCE{INTEGER r, INTEGER s}; JWS wants r || s, fixed width."""
    if len(sig) < 8 or sig[0] != 0x30:
        raise Error('Unexpected signature from openssl')
    i = 2 if sig[1] < 0x80 else 2 + (sig[1] & 0x7f)
    out = b''
    for _ in range(2):
        if sig[i] != 0x02:
            raise Error('Unexpected signature from openssl')
        n = sig[i + 1]
        v = sig[i + 2:i + 2 + n].lstrip(b'\0')
        out += v.rjust(size, b'\0')
        i += 2 + n
    return out


def jwk_of(key_pem):
    """The public JWK of a P-256 private key."""
    spki = hxcerts.public_der(key_pem)
    point = spki[-65:]
    if len(spki) != 91 or point[0] != 4:
        raise Error('ACME account keys must be ECDSA P-256')
    return {'crv': 'P-256', 'kty': 'EC', 'x': b64u(point[1:33]), 'y': b64u(point[33:])}


def thumbprint(jwk):
    return b64u(hashlib.sha256(json.dumps({k: jwk[k] for k in ('crv', 'kty', 'x', 'y')}, separators=(',', ':'), sort_keys=True).encode()).digest())


def dns_value(key_authorization):
    return b64u(hashlib.sha256(key_authorization.encode()).digest())


def problem_text(body):
    try:
        d = json.loads(body)
    except (ValueError, TypeError):
        return (body or b'')[:200].decode('utf-8', 'replace') if isinstance(body, bytes) else str(body)[:200]
    if not isinstance(d, dict):
        return 'Unexpected answer'
    parts = [str(d.get('detail') or d.get('type') or 'error')]
    for sub in d.get('subproblems') or ():
        if isinstance(sub, dict):
            ident = (sub.get('identifier') or {}).get('value', '')
            parts.append('%s: %s' % (ident, sub.get('detail', '')))
    return '; '.join(parts)[:600]


class Problem(Error):
    def __init__(self, status, body):
        try:
            self.type = json.loads(body).get('type', '')
        except (ValueError, TypeError, AttributeError):
            self.type = ''
        self.status = status
        super().__init__('The certificate authority refused: ' + problem_text(body))


class Client:
    def __init__(self, directory, key_pem, kid='', trust_pem='', http=None, sleep=time.sleep, timeout=30):
        self.url, self.key_pem, self.kid = directory, key_pem, kid
        self.jwk = jwk_of(key_pem)
        self.thumb = thumbprint(self.jwk)
        self.sleep = sleep
        self.timeout = timeout
        self.ctx = ssl.create_default_context()
        if trust_pem:
            self.ctx.load_verify_locations(cadata=trust_pem)
        self.http = http or self._http
        self.nonces = []
        self.dir = None
        self._w = None

    def __enter__(self):
        self._w = hxcerts.workdir()
        w = self._w.__enter__()
        self.key_file = w / 'account.pem'
        self.key_file.write_text(self.key_pem)
        return self

    def __exit__(self, *exc):
        self._w.__exit__(*exc)

    # ------------------------------------------------------------------ transport
    def _http(self, method, url, body=None, headers=None):
        req = urllib.request.Request(url, data=body, method=method, headers=dict({'User-Agent': USER_AGENT}, **(headers or {})))
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx) as r:
                return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(4 * 1024 * 1024)
        except urllib.error.HTTPError as e:
            return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, e.read(65536)
        except (urllib.error.URLError, OSError) as e:
            reason = getattr(e, 'reason', e)
            raise Error('The certificate authority cannot be reached (%s)' % str(reason)[:200])

    def directory(self):
        if self.dir is None:
            s, h, b = self.http('GET', self.url)
            if s != 200:
                raise Error('The ACME directory answered %d (check the URL)' % s)
            try:
                self.dir = json.loads(b)
            except ValueError:
                raise Error('The ACME directory is not JSON (check the URL)')
            if not all(isinstance(self.dir.get(k), str) for k in ('newNonce', 'newAccount', 'newOrder')):
                raise Error('This is not an ACME directory (check the URL)')
        return self.dir

    def nonce(self):
        if self.nonces:
            return self.nonces.pop()
        s, h, b = self.http('HEAD', self.directory()['newNonce'])
        n = h.get('replay-nonce')
        if not n:
            raise Error('The certificate authority sent no nonce')
        return n

    def sign(self, data):
        raw = hxcerts.openssl(['dgst', '-sha256', '-sign', str(self.key_file)], data)
        return _der_ecdsa_to_raw(raw)

    def jws(self, url, payload, use_jwk=False, nonce=None):
        protected = {'alg': 'ES256', 'nonce': nonce or self.nonce(), 'url': url}
        if use_jwk or not self.kid:
            protected['jwk'] = self.jwk
        else:
            protected['kid'] = self.kid
        p64 = b64u(json.dumps(protected).encode())
        b64 = '' if payload is None else b64u(json.dumps(payload).encode())
        sig = self.sign((p64 + '.' + b64).encode())
        return json.dumps({'protected': p64, 'payload': b64, 'signature': b64u(sig)}).encode()

    def post(self, url, payload, use_jwk=False, accept_json=True):
        """(status, headers, body). payload None: POST-as-GET."""
        for attempt in range(3):
            s, h, b = self.http('POST', url, self.jws(url, payload, use_jwk), {'Content-Type': 'application/jose+json'})
            if h.get('replay-nonce'):
                self.nonces.append(h['replay-nonce'])
            if s >= 400:
                p = Problem(s, b)
                if p.type.endswith(':badNonce') and attempt < 2:
                    continue
                raise p
            return s, h, b
        raise Error('The certificate authority kept refusing the nonce')

    def get(self, url):
        s, h, b = self.post(url, None)
        try:
            d = json.loads(b)
        except ValueError:
            raise Error('Unexpected answer from the certificate authority')
        d['_retry'] = h.get('retry-after')
        return d

    # ------------------------------------------------------------------ account
    def eab(self, kid, hmac_b64u):
        key = base64.urlsafe_b64decode(hmac_b64u + '=' * (-len(hmac_b64u) % 4))
        protected = b64u(json.dumps({'alg': 'HS256', 'kid': kid, 'url': self.directory()['newAccount']}).encode())
        payload = b64u(json.dumps(self.jwk).encode())
        sig = hmac.new(key, (protected + '.' + payload).encode(), hashlib.sha256).digest()
        return {'protected': protected, 'payload': payload, 'signature': b64u(sig)}

    def register(self, email='', eab_kid='', eab_hmac=''):
        d = self.directory()
        payload = {'termsOfServiceAgreed': True}
        if email:
            payload['contact'] = ['mailto:' + email]
        if eab_kid:
            payload['externalAccountBinding'] = self.eab(eab_kid, eab_hmac)
        elif (d.get('meta') or {}).get('externalAccountRequired'):
            raise Error('This certificate authority needs External Account Binding (EAB key ID and HMAC key)')
        s, h, b = self.post(d['newAccount'], payload, use_jwk=True)
        kid = h.get('location')
        if not kid:
            raise Error('The certificate authority did not return the account URL')
        try:
            status = json.loads(b).get('status', 'valid')
        except ValueError:
            status = 'valid'
        if status != 'valid':
            raise Error('The ACME account is %s' % status)
        self.kid = kid
        return kid

    def terms(self):
        return (self.directory().get('meta') or {}).get('termsOfService', '')

    # ------------------------------------------------------------------ orders
    def new_order(self, domains):
        ids = [{'type': 'dns', 'value': d} for d in domains]
        s, h, b = self.post(self.directory()['newOrder'], {'identifiers': ids})
        url = h.get('location')
        if not url:
            raise Error('The certificate authority did not return the order URL')
        return url, json.loads(b)

    def key_authorization(self, token):
        if not isinstance(token, str) or not re.fullmatch(r'[A-Za-z0-9_-]{16,256}', token):
            raise Error('The certificate authority sent an invalid challenge token')
        return token + '.' + self.thumb

    def respond(self, url):
        s, h, b = self.post(url, {})
        return json.loads(b)

    def wait(self, url, done, bad=('invalid',), timeout=180, what=None):
        end = time.monotonic() + timeout
        what = what or ('Domain validation' if '/authz' in url else 'The order')
        while True:
            d = self.get(url)
            st = d.get('status')
            if st in done:
                return d
            if st in bad:
                err = d.get('error')
                details = []
                if isinstance(err, dict):
                    details.append(problem_text(json.dumps(err).encode()))
                for ch in d.get('challenges') or ():
                    if isinstance(ch, dict) and isinstance(ch.get('error'), dict):
                        details.append(problem_text(json.dumps(ch['error']).encode()))
                raise Error('%s failed: %s' % (what, '; '.join(details) or st))
            if time.monotonic() > end:
                raise Error('%s did not finish within %d seconds (status %s)' % (what, timeout, st))
            try:
                pause = min(10, max(1, int(d.get('_retry') or 2)))
            except ValueError:
                pause = 2
            self.sleep(pause)

    def finalize(self, order, csr_der, order_url=None):
        s, h, b = self.post(order['finalize'], {'csr': b64u(csr_der)})
        d = json.loads(b)
        if d.get('status') != 'valid' and order_url:
            d = self.wait(order_url, ('valid',), what='Issuing the certificate')
        if d.get('status') != 'valid' or not d.get('certificate'):
            raise Error('The certificate authority did not issue the certificate (status %s)' % d.get('status'))
        return d

    def download(self, url):
        s, h, b = self.post(url, None)
        text = b.decode('ascii', 'replace')
        certs = hxcerts.split_pem(text)
        if not certs:
            raise Error('The certificate authority sent no certificate')
        return certs

    def revoke(self, cert_pem, reason=0):
        der = ssl.PEM_cert_to_DER_cert(cert_pem)
        url = self.directory().get('revokeCert')
        if not url:
            raise Error('This certificate authority does not offer revocation')
        self.post(url, {'certificate': b64u(der), 'reason': int(reason)})
        return True
