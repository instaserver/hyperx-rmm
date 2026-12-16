"""The certificate that the HyperX RMM URL serves, while it is the installer's self-signed one.

A new install publishes its URL with a self-signed certificate. Agents, the enrollment commands and the release
probe then trust exactly that certificate (pinned), next to the normal public CAs. When the URL switches to a
publicly trusted certificate (Let's Encrypt), the record is removed and only normal TLS validation remains.

/etc/hyperx-rmm/tls/server.json (public data, mode 0644):
  pem            the certificate (PEM)
  sha256         SHA-256 of the certificate (DER), upper-case hex: the Windows pin
  spki_sha256    base64 SHA-256 of the public key (SubjectPublicKeyInfo): curl --pinnedpubkey
"""
import base64, hashlib, json, os, pathlib, ssl, subprocess, tempfile

DIR = pathlib.Path(os.environ.get('HXRMM_TLS_DIR', '/etc/hyperx-rmm/tls'))
RECORD = DIR / 'server.json'


def describe(pem):
    """Pins for one PEM certificate."""
    pem = pem.decode('ascii') if isinstance(pem, bytes) else pem
    der = ssl.PEM_cert_to_DER_cert(pem)
    spki = subprocess.run(['/usr/bin/openssl', 'x509', '-pubkey', '-noout'], input=pem.encode(), capture_output=True,
                          check=True, timeout=15).stdout
    spki_der = subprocess.run(['/usr/bin/openssl', 'pkey', '-pubin', '-outform', 'DER'], input=spki, capture_output=True,
                              check=True, timeout=15).stdout
    return {'pem': ssl.DER_cert_to_PEM_cert(der), 'sha256': hashlib.sha256(der).hexdigest().upper(),
            'spki_sha256': base64.b64encode(hashlib.sha256(spki_der).digest()).decode('ascii')}


def save(pem):
    record = describe(pem)
    DIR.mkdir(mode=0o755, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=DIR, prefix='.server-')
    with os.fdopen(fd, 'w') as f:
        json.dump(record, f, indent=2)
        f.write('\n')
    os.chmod(tmp, 0o644)
    os.replace(tmp, RECORD)
    return record


def clear():
    RECORD.unlink(missing_ok=True)


def load():
    """The pinned certificate record, or None when the URL uses a publicly trusted certificate."""
    try:
        d = json.loads(RECORD.read_text())
        return d if isinstance(d, dict) and all(isinstance(d.get(k), str) for k in ('pem', 'sha256', 'spki_sha256')) else None
    except (OSError, ValueError):
        return None


def context():
    """An SSL context that trusts the public CAs and, while there is one, the pinned self-signed certificate."""
    c = ssl.create_default_context()
    r = load()
    if r:
        c.load_verify_locations(cadata=r['pem'])
        c.verify_flags |= getattr(ssl, 'VERIFY_X509_PARTIAL_CHAIN', 0x80000)  # a pinned leaf from an internal CA
    return c


def served(host, address='127.0.0.1', port=443, timeout=8):
    """The certificate (PEM) that Nginx Proxy Manager on this server serves for host, and whether the public CAs
    trust it for that name. Reading it from this server's own proxy is what makes trusting it safe."""
    import socket
    raw = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    raw.check_hostname = False
    raw.verify_mode = ssl.CERT_NONE
    with socket.create_connection((address, port), timeout=timeout) as s, raw.wrap_socket(s, server_hostname=host) as t:
        der = t.getpeercert(binary_form=True)
    try:
        with socket.create_connection((address, port), timeout=timeout) as s, \
                ssl.create_default_context().wrap_socket(s, server_hostname=host):
            public = True
    except ssl.SSLError:
        public = False
    return ssl.DER_cert_to_PEM_cert(der), public


def refresh(host):
    """Follow certificate changes made in Nginx Proxy Manager. Returns 'public', 'pinned', 'changed' or 'unchanged'.

    A publicly trusted certificate removes the pin. A different certificate that is not publicly trusted (a new
    self-signed or an internal-CA one) becomes the new pin; agents receive it over their SSH channel."""
    pem, public = served(host)
    if public:
        had = RECORD.exists()
        clear()
        return 'public' if had else 'unchanged'
    current = load()
    if current and ssl.PEM_cert_to_DER_cert(current['pem']) == ssl.PEM_cert_to_DER_cert(pem):
        return 'unchanged'
    save(pem)
    return 'changed' if current else 'pinned'
