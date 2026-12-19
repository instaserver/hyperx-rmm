#!/usr/bin/env python3
"""HX SSL AUTOMATION 1.0.0: the certificate store behind Security > Certificates & SSL.

What it keeps (one SQLite file, /var/lib/hyperx-rmm/remote/vault/certs.sqlite3, written by the Remote broker)
  certs       managed certificates: their names, how they are issued (ACME, the internal CA, a Windows Server CA, a CSR
              for a commercial CA, or imported), the current certificate and chain, renewal settings and state. The private key is sealed.
  versions    every certificate issued for a managed certificate (public data only), for the history and the CRL.
  targets     where a managed certificate is installed: a device and a kind (nginx, Apache, IIS, RDP, ...) with paths
              or bindings, and what was last installed there.
  accounts    ACME accounts (Let's Encrypt, Google Trust Services, ZeroSSL, DigiCert, Sectigo, GlobalSign and the other
              CAs in DIRECTORIES, or any RFC 8555 CA); the account key and the External Account Binding key are sealed.
  adcs        Windows Server CAs (Active Directory Certificate Services): the CA's config string, the default template
              and the domain-joined Windows device that submits requests to it.
  dns         DNS providers for DNS-01 validation (Cloudflare, Amazon Route 53, DigitalOcean, acme-dns, manual); their
              tokens are sealed.
  ca          the internal certificate authority (one), its key sealed.
  inventory   certificates found on devices (web server configurations, Windows certificate stores, IIS and RDP
              bindings) and by SSL scans of network endpoints, with their problems.
  endpoints   what SSL scans check (host names, addresses or ranges, and ports).
  history     what happened to each certificate (issued, renewed, installed, failed), read by the alert timer.
  settings    renewal, discovery and scan settings (the meta table), changed on the Setup tab.

Secrets
  Private keys and API tokens are sealed with the secrets vault's key and cipher (hxvault.seal: AES-256-CTR by
  openssl under a per-value derived key, HMAC-SHA256 seal), each to its own row, so a value moved to another row is
  refused. Nothing secret is ever listed; exporting a private key needs the Export private keys permission and is
  written to the audit log first. The self-backup carries the store and the key together, like the secrets vault.

Cryptography is done by /usr/bin/openssl (keys, CSRs, the internal CA, PKCS#12), as everywhere in HyperX RMM.

Command line (root on the server; never prints a key):

    hxcerts.py status     key present and matching, counts
    hxcerts.py list       managed certificates with their expiry and state
    hxcerts.py check      unseal every secret and check its seal (exit code 1 when one fails)
    hxcerts.py alerts     expiry and renewal notifications (hyperx-rmm-certs.timer, as root)
"""
from contextlib import contextmanager
import base64, datetime, hashlib, ipaddress, json, os, pathlib, re, secrets, sqlite3, ssl, subprocess, sys, tempfile, time
import hxvault

MARK = 'HX SSL AUTOMATION 1.0.0'
DB = pathlib.Path(os.environ.get('HX_CERTS_DB', '/var/lib/hyperx-rmm/remote/vault/certs.sqlite3'))
ALERT_STATE = pathlib.Path(os.environ.get('HX_CERTS_ALERTS', '/var/lib/hyperx-rmm/cert-alerts/state.json'))
OPENSSL = os.environ.get('HX_OPENSSL', '/usr/bin/openssl')

Error = hxvault.Error
need = hxvault.need

SOURCES = {'acme': 'ACME (Let\'s Encrypt and others)', 'ca': 'Internal CA', 'adcs': 'Windows Server CA (AD CS)', 'csr': 'Commercial CA (CSR)',
           'import': 'Imported'}
RENEWING = ('acme', 'ca', 'adcs')   # sources that renew by themselves
KEY_TYPES = {'ec256': 'ECDSA P-256', 'ec384': 'ECDSA P-384', 'rsa2048': 'RSA 2048', 'rsa3072': 'RSA 3072', 'rsa4096': 'RSA 4096'}
# ACME certificate authorities offered on the Setup tab. Each one has either a fixed directory 'url' or a 'pattern' the
# directory URL must match (CAs that give every customer an own URL, and ACME servers of your own; 'example' is shown
# in the field). 'eab': 'required' (the CA needs External Account Binding: a key ID and an HMAC key from its
# dashboard), 'optional' (some accounts need it) or 'none'. Whatever 'eab' says, a CA whose directory reports
# externalAccountRequired is asked for it by hxacme. The keys of existing accounts must never change.
_ANY = r'https://[A-Za-z0-9.-]+(:\d+)?(/[^\s]*)?'
_ACME_GROUPS = (('free', 'Free, publicly trusted'), ('commercial', 'Commercial, with an account at the CA'),
                ('private', 'Your own ACME server (private CA)'), ('test', 'Testing (not trusted)'))
DIRECTORIES = {
    # free, publicly trusted
    'letsencrypt': {'label': 'Let\'s Encrypt', 'url': 'https://acme-v02.api.letsencrypt.org/directory', 'eab': 'none', 'group': 'free'},
    'google': {'label': 'Google Trust Services', 'url': 'https://dv.acme-v02.api.pki.goog/directory', 'eab': 'required', 'group': 'free',
               'note': 'Create the EAB key with gcloud publicca external-account-keys create. Each key registers one account and expires after 7 days'},
    'zerossl': {'label': 'ZeroSSL', 'url': 'https://acme.zerossl.com/v2/DV90', 'eab': 'required', 'group': 'free',
                'note': 'EAB credentials are under Developer in the ZeroSSL dashboard'},
    'sslcom': {'label': 'SSL.com (RSA)', 'url': 'https://acme.ssl.com/sslcom-dv-rsa', 'eab': 'required', 'group': 'free',
               'note': 'Needs an e-mail address. With funds in the SSL.com account it issues paid one-year certificates'},
    'sslcom-ecc': {'label': 'SSL.com (ECDSA)', 'url': 'https://acme.ssl.com/sslcom-dv-ecc', 'eab': 'required', 'group': 'free',
                   'note': 'Needs an e-mail address. With funds in the SSL.com account it issues paid one-year certificates'},
    'actalis': {'label': 'Actalis', 'url': 'https://acme-api.actalis.com/acme/directory', 'eab': 'required', 'group': 'free',
                'note': 'EAB credentials are in the Actalis customer area. The free plan covers one name plus its www name'},
    'litessl': {'label': 'LiteSSL', 'url': 'https://acme.litessl.com/acme/v2/directory', 'eab': 'optional', 'group': 'free'},
    'freessl': {'label': 'FreeSSL.cn (TrustAsia)', 'url': 'https://acmepro.freessl.cn/v2/DV', 'eab': 'optional', 'group': 'free'},
    # commercial: the customer's own account
    'digicert': {'label': 'DigiCert (United States)', 'url': 'https://one.us.digicert.com/mpki/api/v1/acme/v2/directory', 'eab': 'required',
                 'group': 'commercial', 'note': 'Use the region your DigiCert account is in. EAB credentials come from DigiCert ONE or CertCentral'},
    'digicert-eu': {'label': 'DigiCert (Europe)', 'url': 'https://one.nl.digicert.com/mpki/api/v1/acme/v2/directory', 'eab': 'required',
                    'group': 'commercial', 'note': 'Use the region your DigiCert account is in. EAB credentials come from DigiCert ONE or CertCentral'},
    'digicert-jp': {'label': 'DigiCert (Japan)', 'url': 'https://one.digicert.co.jp/mpki/api/v1/acme/v2/directory', 'eab': 'required',
                    'group': 'commercial', 'note': 'Use the region your DigiCert account is in. EAB credentials come from DigiCert ONE or CertCentral'},
    'digicert-custom': {'label': 'DigiCert (URL from your account)', 'pattern': r'https://([A-Za-z0-9-]+\.)*digicert\.(com|eu|co\.jp)/[^\s]*',
                        'example': 'https://acme.digicert.com/v2/acme/directory/', 'eab': 'required', 'group': 'commercial',
                        'note': 'For CertCentral ACME URLs that are tied to one certificate profile'},
    'sectigo': {'label': 'Sectigo (DV)', 'url': 'https://acme.sectigo.com/v2/DV', 'eab': 'required', 'group': 'commercial',
                'note': 'EAB credentials come from Sectigo Certificate Manager or your reseller'},
    'sectigo-ov': {'label': 'Sectigo (OV)', 'url': 'https://acme.sectigo.com/v2/OV', 'eab': 'required', 'group': 'commercial',
                   'note': 'EAB credentials come from Sectigo Certificate Manager or your reseller'},
    'sectigo-ev': {'label': 'Sectigo (EV)', 'url': 'https://acme.sectigo.com/v2/EV', 'eab': 'required', 'group': 'commercial',
                   'note': 'EAB credentials come from Sectigo Certificate Manager or your reseller'},
    'sectigo-custom': {'label': 'Sectigo (URL from your account)', 'pattern': r'https://acme\.(enterprise\.)?sectigo\.com/[^\s]*',
                       'example': 'https://acme.sectigo.com/v2/<your profile>', 'eab': 'required', 'group': 'commercial',
                       'note': 'For Sectigo Certificate Manager ACME URLs and resellers that sell Sectigo'},
    'incommon': {'label': 'InCommon (Sectigo, OV RSA)', 'url': 'https://acme.sectigo.com/v2/InCommonRSAOV', 'eab': 'required', 'group': 'commercial'},
    'incommon-ecc': {'label': 'InCommon (Sectigo, OV ECDSA)', 'url': 'https://acme.sectigo.com/v2/InCommonECCOV', 'eab': 'required', 'group': 'commercial'},
    'globalsign': {'label': 'GlobalSign Atlas', 'url': 'https://emea.acme.atlas.globalsign.com/directory', 'eab': 'required', 'group': 'commercial',
                   'note': 'The EAB key ID is the Atlas API key; the HMAC key is the ACME MAC key'},
    'telia': {'label': 'Telia', 'url': 'https://acme.trust.telia.com/directory', 'eab': 'required', 'group': 'commercial',
              'note': 'The EAB key ID and HMAC key are made in Telia Secure Manager'},
    'harica': {'label': 'HARICA', 'pattern': r'https://acme(-v02)?\.harica\.gr/[^\s]+', 'example': 'https://acme.harica.gr/<your alias>/directory',
               'eab': 'optional', 'group': 'commercial', 'note': 'Copy the directory URL (and EAB credentials, when shown) from the HARICA portal'},
    'swisssign': {'label': 'SwissSign', 'pattern': r'https://acme\.swisssign\.(ch|com)/[^\s]+', 'example': 'https://acme.swisssign.ch/v1/<your ACME URL>/directory',
                  'eab': 'optional', 'group': 'commercial', 'note': 'The URL is under ACME, ACME Client URLs on ra.swisssign.ch'},
    'amazon': {'label': 'Amazon Trust Services (AWS Certificate Manager)', 'pattern': r'https://acm-acme-enroll\.[a-z0-9-]+\.api\.aws/[^\s]+',
               'example': 'https://acm-acme-enroll.<region>.api.aws/<endpoint ID>/directory', 'eab': 'optional', 'group': 'commercial',
               'note': 'Make an ACME endpoint in AWS Certificate Manager and copy its directory URL and EAB credentials'},
    # private: an ACME server of your own
    'stepca': {'label': 'Smallstep step-ca', 'pattern': _ANY, 'example': 'https://ca.example.com/acme/acme/directory', 'eab': 'optional', 'group': 'private'},
    'vault': {'label': 'HashiCorp Vault or OpenBao PKI', 'pattern': _ANY, 'example': 'https://vault.example.com/v1/pki/acme/directory', 'eab': 'optional',
              'group': 'private', 'note': 'Turn on ACME on the PKI mount (vault write pki/config/acme enabled=true)'},
    'ejbca': {'label': 'Keyfactor EJBCA', 'pattern': _ANY, 'example': 'https://ejbca.example.com/ejbca/acme/directory', 'eab': 'optional', 'group': 'private'},
    'caddy': {'label': 'Caddy ACME server', 'pattern': _ANY, 'example': 'https://caddy.example.com/acme/local/directory', 'eab': 'optional', 'group': 'private'},
    'custom': {'label': 'Other ACME server', 'pattern': _ANY, 'example': 'https://ca.example.com/acme/directory', 'eab': 'optional', 'group': 'private'},
    # testing
    'letsencrypt-staging': {'label': 'Let\'s Encrypt (staging, for tests)', 'url': 'https://acme-staging-v02.api.letsencrypt.org/directory',
                            'eab': 'none', 'group': 'test'},
    'google-staging': {'label': 'Google Trust Services (staging, for tests)', 'url': 'https://dv.acme-v02.test-api.pki.goog/directory',
                       'eab': 'required', 'group': 'test', 'note': 'Needs EAB credentials made for the staging environment'},
}
DNS_KINDS = {'cloudflare': 'Cloudflare', 'route53': 'Amazon Route 53', 'digitalocean': 'DigitalOcean', 'hetzner': 'Hetzner (Console DNS)',
             'desec': 'deSEC', 'azure': 'Azure DNS', 'rfc2136': 'RFC 2136 (BIND, Knot, PowerDNS and others, with a TSIG key)', 'acmedns': 'acme-dns (any DNS host, by CNAME)',
             'manual': 'Manual (you add the TXT record)'}
# Where a certificate can be installed. kind -> (label, platform)
TARGETS = {
    'nginx': ('nginx', 'linux'), 'apache': ('Apache httpd', 'linux'), 'haproxy': ('HAProxy', 'linux'), 'lighttpd': ('lighttpd', 'linux'),
    'postfix': ('Postfix (SMTP)', 'linux'), 'dovecot': ('Dovecot (IMAP)', 'linux'), 'proxmox': ('Proxmox VE web interface', 'linux'),
    'cockpit': ('Cockpit', 'linux'), 'file': ('Files only (any program)', 'linux'),
    'iis': ('IIS site binding', 'windows'), 'rdp': ('Remote Desktop listener', 'windows'), 'store': ('Windows certificate store', 'windows'),
    'winfile': ('PFX or PEM files (any program)', 'windows'),
}
SETTINGS = {'renew_days': 30, 'auto_discover': True, 'discover_days': 7, 'discover_per_round': 5, 'scan_hours': 24,
            'deploy_retry_minutes': 60, 'resolvers': ['1.1.1.1', '8.8.8.8'], 'dns_wait': 30}
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._()-]{0,63}\Z')
HOST = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
DOMAIN = re.compile(r'(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}\Z')
LOCAL_NAME = re.compile(r'([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\Z')
MAX_DOMAINS = 100
MAX_PEM = 64 * 1024
MAX_INVENTORY = 20000
PEM_CERT = re.compile(r'-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----')
PEM_KEY = re.compile(r'-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----[A-Za-z0-9+/=\s:,-]+?-----END (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----')


# ---------------------------------------------------------------- small checks

def name_of(v):
    need(isinstance(v, str) and NAME.fullmatch(v.strip()), 'A name uses letters, digits, spaces and . _ ( ) - (up to 64), '
                                                           'for example Intranet or www.example.com')
    return v.strip()


def text_of(v, n, what):
    v = ' '.join(v.split()) if isinstance(v, str) else ('' if v is None else None)
    need(v is not None and len(v) <= n and v.isprintable(), what + ' is too long or has characters that are not allowed')
    return v


def host_of(v):
    need(isinstance(v, str) and HOST.fullmatch(v.upper()), 'Invalid device')
    return v.upper()


def domain_of(v, public=True):
    """A DNS name for a certificate, in lower case. public=False also allows single-label and .local names and IP
    addresses (internal CA only)."""
    need(isinstance(v, str), 'Enter the names the certificate is for')
    v = v.strip().lower().rstrip('.')
    try:
        if not public:
            return str(ipaddress.ip_address(v))
    except ValueError:
        pass
    if public:
        need(DOMAIN.fullmatch(v) and len(v) <= 253, '"%s" is not a public DNS name (for example www.example.com or *.example.com)' % v[:80])
    else:
        bare = v[2:] if v.startswith('*.') else v
        need(LOCAL_NAME.fullmatch(bare) and len(v) <= 253, '"%s" is not a DNS name or IP address' % v[:80])
    return v


def domains_of(v, public=True):
    if isinstance(v, str):
        v = [x for x in re.split(r'[\s,;]+', v) if x]
    need(isinstance(v, list) and v, 'Enter at least one name')
    out = []
    for d in v:
        d = domain_of(d, public)
        if d not in out:
            out.append(d)
    need(len(out) <= MAX_DOMAINS, 'A certificate can have at most %d names' % MAX_DOMAINS)
    return out


def int_of(v, lo, hi, what):
    need(type(v) is int and lo <= v <= hi, '%s must be a whole number from %d to %d' % (what, lo, hi))
    return v


def key_type_of(v):
    need(v in KEY_TYPES, 'Choose a key type: ' + ', '.join(KEY_TYPES.values()))
    return v


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode('ascii')


# ---------------------------------------------------------------- openssl

def openssl(args, data=None, env=None, timeout=60):
    try:
        p = subprocess.run([OPENSSL] + list(args), input=data, capture_output=True, timeout=timeout,
                           env=dict({'PATH': '/usr/bin:/bin', 'LANG': 'C'}, **(env or {})))
    except subprocess.TimeoutExpired:
        raise Error('openssl did not finish in time')
    if p.returncode:
        raise Error('openssl: ' + (p.stderr.decode('utf-8', 'replace').strip().splitlines() or ['failed'])[-1][:300])
    return p.stdout


@contextmanager
def workdir():
    """A private temporary folder (0700) for key material, removed afterwards."""
    d = tempfile.mkdtemp(prefix='hxcerts-')
    try:
        yield pathlib.Path(d)
    finally:
        for f in pathlib.Path(d).iterdir():
            try:
                f.write_bytes(b'\0' * min(f.stat().st_size, 65536))
            except OSError:
                pass
            f.unlink(missing_ok=True)
        os.rmdir(d)


def new_key(kind):
    key_type_of(kind)
    if kind.startswith('ec'):
        curve = 'P-256' if kind == 'ec256' else 'P-384'
        args = ['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:' + curve, '-pkeyopt', 'ec_param_enc:named_curve']
    else:
        args = ['genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:' + kind[3:]]
    return openssl(args, timeout=120).decode('ascii')


def public_der(key_pem):
    """SubjectPublicKeyInfo (DER) of a private key."""
    return openssl(['pkey', '-pubout', '-outform', 'DER'], key_pem.encode())


def cert_public_der(cert_pem):
    spki = openssl(['x509', '-pubkey', '-noout'], cert_pem.encode())
    return openssl(['pkey', '-pubin', '-outform', 'DER'], spki)


def key_matches(cert_pem, key_pem):
    return public_der(key_pem) == cert_public_der(cert_pem)


def key_of(v):
    """A private key in PEM (PKCS#8, PKCS#1 or SEC1), checked by openssl and returned as unencrypted PKCS#8."""
    need(isinstance(v, str) and len(v) <= MAX_PEM, 'Paste the private key (PEM)')
    m = PEM_KEY.search(v)
    need(m and 'ENCRYPTED' not in m.group(0), 'Paste the private key in PEM form without a password '
                                              '(-----BEGIN PRIVATE KEY-----); for a password-protected key, import the PFX file')
    return openssl(['pkey'], m.group(0).encode()).decode('ascii')


def split_pem(text):
    """The certificates in a PEM text, in order, each normalised."""
    need(isinstance(text, str) and len(text) <= MAX_PEM * 4, 'Paste the certificate (PEM)')
    out = []
    for m in PEM_CERT.finditer(text):
        try:
            body = re.sub(r'\s+', '', m.group(0)[len('-----BEGIN CERTIFICATE-----'):-len('-----END CERTIFICATE-----')])
            out.append(ssl.DER_cert_to_PEM_cert(base64.b64decode(body, validate=True)))
        except (ValueError, TypeError):
            raise Error('A certificate in the text could not be read')
    return out


def der_to_pem(der):
    return ssl.DER_cert_to_PEM_cert(der)


def fingerprint(pem):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper()


def _time(v):
    try:
        return float(ssl.cert_time_to_seconds(v.strip()))
    except ValueError:
        return None


def parse(pem):
    """The facts of one certificate (PEM): subject, issuer, names, validity, key and signature, fingerprints."""
    out = openssl(['x509', '-noout', '-nameopt', 'RFC2253', '-subject', '-issuer', '-serial', '-startdate', '-enddate', '-text'],
                  pem.encode()).decode('utf-8', 'replace')
    d = {'sha256': fingerprint(pem)}
    for line in out.splitlines():
        if line.startswith('subject='):
            d['subject'] = line[8:].strip()
        elif line.startswith('issuer='):
            d['issuer'] = line[7:].strip()
        elif line.startswith('serial='):
            d['serial'] = line[7:].strip().upper()
        elif line.startswith('notBefore='):
            d['not_before'] = _time(line[10:])
        elif line.startswith('notAfter='):
            d['not_after'] = _time(line[9:])
    m = re.search(r'Public Key Algorithm: (\S+)', out)
    alg = m.group(1) if m else ''
    bits = re.search(r'Public-Key: \((\d+) bit\)', out)
    bits = int(bits.group(1)) if bits else 0
    curve = re.search(r'NIST CURVE: (\S+)', out)
    if 'rsa' in alg.lower():
        d['key'], d['key_bits'] = 'RSA %d' % bits, bits
    elif 'ec' in alg.lower():
        d['key'], d['key_bits'] = 'ECDSA ' + (curve.group(1) if curve else '%d bit' % bits), bits
    else:
        d['key'], d['key_bits'] = (alg or 'Unknown'), bits
    m = re.search(r'Signature Algorithm: (\S+)', out)
    d['signature'] = m.group(1) if m else ''
    san = re.search(r'X509v3 Subject Alternative Name:[^\n]*\n\s*([^\n]+)', out)
    names = []
    if san:
        for part in san.group(1).split(','):
            part = part.strip()
            if part.startswith('DNS:'):
                names.append(part[4:].lower())
            elif part.startswith('IP Address:'):
                names.append(part[11:])
    cn = re.search(r'(?:^|,)CN=([^,]+)', d.get('subject', ''))
    d['common_name'] = cn.group(1) if cn else ''
    if not names and d['common_name']:
        names = [d['common_name'].lower()]
    d['names'] = names
    d['ca'] = bool(re.search(r'CA:TRUE', out))
    d['self_signed'] = d.get('subject') == d.get('issuer')
    return d


def problems(info, now=None, warn_days=30, crit_days=7):
    """[(level, text)] for one parsed certificate: expiry, weak keys and signatures, self-signed."""
    now = now or time.time()
    out = []
    na = info.get('not_after')
    if na:
        days = (na - now) / 86400
        if days < 0:
            out.append(('critical', 'Expired %d days ago' % max(1, int(-days))))
        elif days <= crit_days:
            out.append(('critical', 'Expires in %d days' % int(days)))
        elif days <= warn_days:
            out.append(('warning', 'Expires in %d days' % int(days)))
    nb = info.get('not_before')
    if nb and nb > now + 300:
        out.append(('warning', 'Not valid yet'))
    if info.get('key', '').startswith('RSA') and 0 < info.get('key_bits', 0) < 2048:
        out.append(('critical', 'Weak key (%s)' % info['key']))
    sig = info.get('signature', '').lower()
    if 'sha1' in sig or 'md5' in sig:
        out.append(('critical', 'Weak signature (%s)' % info['signature']))
    if info.get('self_signed'):
        out.append(('warning', 'Self-signed'))
    if na and nb and (na - nb) > 398 * 86400 and not info.get('self_signed') and not info.get('ca'):
        out.append(('info', 'Valid for more than 398 days (browsers refuse publicly trusted ones)'))
    return out


def csr(key_pem, domains):
    """A CSR (DER) for these names: the first one is the common name, all of them are subject alternative names."""
    san = ','.join(('IP:' + d) if _is_ip(d) else ('DNS:' + d) for d in domains)
    cn = domains[0] if len(domains[0]) <= 64 else domains[0][-64:].lstrip('.')
    with workdir() as w:
        (w / 'key.pem').write_text(key_pem)
        (w / 'req.cnf').write_text('[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=%s\n' % cn.replace('\n', ''))
        return openssl(['req', '-new', '-key', str(w / 'key.pem'), '-config', str(w / 'req.cnf'), '-addext', 'subjectAltName=' + san,
                        '-outform', 'DER'])


def csr_pem(der):
    return '-----BEGIN CERTIFICATE REQUEST-----\n' + '\n'.join(
        base64.b64encode(der).decode()[i:i + 64] for i in range(0, len(base64.b64encode(der)), 64)) + '\n-----END CERTIFICATE REQUEST-----\n'


def _is_ip(v):
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def pkcs12(cert_pem, chain_pem, key_pem, password, friendly='', legacy=True):
    """A PFX file. legacy: 3DES and SHA-1 MAC, which every Windows version imports; otherwise AES-256 and SHA-256."""
    with workdir() as w:
        (w / 'key.pem').write_text(key_pem)
        (w / 'cert.pem').write_text(cert_pem)
        args = ['pkcs12', '-export', '-inkey', str(w / 'key.pem'), '-in', str(w / 'cert.pem'), '-passout', 'env:HXPW']
        if chain_pem.strip():
            (w / 'chain.pem').write_text(chain_pem)
            args += ['-certfile', str(w / 'chain.pem')]
        if friendly:
            args += ['-name', friendly]
        args += (['-keypbe', 'PBE-SHA1-3DES', '-certpbe', 'PBE-SHA1-3DES', '-macalg', 'sha1'] if legacy else
                 ['-keypbe', 'AES-256-CBC', '-certpbe', 'AES-256-CBC', '-macalg', 'sha256'])
        return openssl(args, env={'HXPW': password})


def from_pkcs12(data, password):
    """(certificates, key) from a PFX file."""
    need(isinstance(data, bytes) and 0 < len(data) <= 256 * 1024, 'Choose a PFX file (up to 256 KB)')
    with workdir() as w:
        (w / 'in.pfx').write_bytes(data)
        out = None
        for extra in ([], ['-legacy']):
            try:
                out = openssl(['pkcs12', '-in', str(w / 'in.pfx'), '-nodes', '-passin', 'env:HXPW'] + extra, env={'HXPW': password or ''}).decode('utf-8', 'replace')
                break
            except Error as e:
                last = e
        if out is None:
            raise Error('The PFX file could not be opened: wrong password or damaged file (%s)' % last)
    certs = split_pem(out)
    m = PEM_KEY.search(out)
    need(certs and m, 'The PFX file holds no certificate with a private key')
    return certs, key_of(m.group(0))


def order_chain(certs):
    """(leaf, [intermediates in order]) from any order of certificates."""
    infos = [(c, parse(c)) for c in certs]
    leaves = [x for x in infos if not x[1]['ca']] or infos[:1]
    leaf = leaves[0]
    rest, chain, cur = [x for x in infos if x is not leaf], [], leaf
    while True:
        nxt = next((x for x in rest if x[1]['subject'] == cur[1]['issuer'] and x is not cur), None)
        if not nxt or nxt[1]['self_signed']:
            break
        chain.append(nxt[0])
        rest.remove(nxt)
        cur = nxt
    return leaf[0], chain


# ---------------------------------------------------------------- storage

SCHEMA = '''
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS certs(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE COLLATE NOCASE, domains TEXT NOT NULL,
  source TEXT NOT NULL, account INTEGER, challenge TEXT NOT NULL DEFAULT '{}', key_type TEXT NOT NULL, auto_renew INTEGER NOT NULL DEFAULT 1,
  renew_days INTEGER NOT NULL DEFAULT 30, validity_days INTEGER NOT NULL DEFAULT 397, auto_deploy INTEGER NOT NULL DEFAULT 1,
  state TEXT NOT NULL DEFAULT 'new', message TEXT NOT NULL DEFAULT '', pem TEXT NOT NULL DEFAULT '', chain TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL DEFAULT '', issuer TEXT NOT NULL DEFAULT '', serial TEXT NOT NULL DEFAULT '', sha256 TEXT NOT NULL DEFAULT '',
  not_before REAL, not_after REAL, key_desc TEXT NOT NULL DEFAULT '', salt BLOB, ct BLOB, mac BLOB,
  pending TEXT NOT NULL DEFAULT '', psalt BLOB, pct BLOB, pmac BLOB, csr TEXT NOT NULL DEFAULT '',
  notes TEXT NOT NULL DEFAULT '', created REAL NOT NULL, created_by TEXT NOT NULL, updated REAL NOT NULL, issued REAL,
  next_try REAL NOT NULL DEFAULT 0, failures INTEGER NOT NULL DEFAULT 0, revoked REAL);
CREATE TABLE IF NOT EXISTS versions(id INTEGER PRIMARY KEY AUTOINCREMENT, cert INTEGER NOT NULL, pem TEXT NOT NULL, chain TEXT NOT NULL,
  sha256 TEXT NOT NULL, serial TEXT NOT NULL, subject TEXT NOT NULL, issuer TEXT NOT NULL, not_before REAL, not_after REAL,
  created REAL NOT NULL, revoked REAL, reason TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS versions_cert ON versions(cert);
CREATE TABLE IF NOT EXISTS targets(id INTEGER PRIMARY KEY AUTOINCREMENT, cert INTEGER NOT NULL, host TEXT NOT NULL, kind TEXT NOT NULL,
  options TEXT NOT NULL, created REAL NOT NULL, created_by TEXT NOT NULL, tried REAL, deployed REAL, deployed_sha256 TEXT NOT NULL DEFAULT '',
  result TEXT NOT NULL DEFAULT '', message TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS targets_cert ON targets(cert);
CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE COLLATE NOCASE, preset TEXT NOT NULL,
  directory TEXT NOT NULL, email TEXT NOT NULL DEFAULT '', eab_kid TEXT NOT NULL DEFAULT '', kid TEXT NOT NULL DEFAULT '',
  trust_pem TEXT NOT NULL DEFAULT '', salt BLOB, ct BLOB, mac BLOB, esalt BLOB, ect BLOB, emac BLOB, status TEXT NOT NULL DEFAULT '',
  created REAL NOT NULL, created_by TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS dns(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE COLLATE NOCASE, kind TEXT NOT NULL,
  config TEXT NOT NULL DEFAULT '{}', salt BLOB, ct BLOB, mac BLOB, created REAL NOT NULL, created_by TEXT NOT NULL,
  tested REAL, test_result TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS adcs(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE COLLATE NOCASE, host TEXT NOT NULL,
  config TEXT NOT NULL, template TEXT NOT NULL, created REAL NOT NULL, created_by TEXT NOT NULL, tested REAL,
  test_result TEXT NOT NULL DEFAULT '', templates TEXT NOT NULL DEFAULT '[]');
CREATE TABLE IF NOT EXISTS ca(id INTEGER PRIMARY KEY CHECK (id = 1), name TEXT NOT NULL, pem TEXT NOT NULL, sha256 TEXT NOT NULL,
  not_after REAL, key_desc TEXT NOT NULL, salt BLOB NOT NULL, ct BLOB NOT NULL, mac BLOB NOT NULL, created REAL NOT NULL,
  created_by TEXT NOT NULL, crl_number INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS inventory(id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL, host TEXT NOT NULL, location TEXT NOT NULL,
  usage TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT '', paths TEXT NOT NULL DEFAULT '{}', sha256 TEXT NOT NULL, subject TEXT NOT NULL,
  issuer TEXT NOT NULL, names TEXT NOT NULL, serial TEXT NOT NULL, not_before REAL, not_after REAL, key_desc TEXT NOT NULL,
  signature TEXT NOT NULL, self_signed INTEGER NOT NULL, trusted INTEGER, problems TEXT NOT NULL, tls TEXT NOT NULL DEFAULT '{}',
  first_seen REAL NOT NULL, last_seen REAL NOT NULL, UNIQUE(source, host, location));
CREATE INDEX IF NOT EXISTS inventory_sha ON inventory(sha256);
CREATE TABLE IF NOT EXISTS endpoints(id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL, ports TEXT NOT NULL, sni TEXT NOT NULL DEFAULT '',
  created REAL NOT NULL, created_by TEXT NOT NULL, scanned REAL, result TEXT NOT NULL DEFAULT '', UNIQUE(target, ports));
CREATE TABLE IF NOT EXISTS discovered(host TEXT PRIMARY KEY, tried REAL NOT NULL, ok INTEGER NOT NULL, message TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY AUTOINCREMENT, cert INTEGER, at REAL NOT NULL, event TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT '', host TEXT NOT NULL DEFAULT '', message TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS history_cert ON history(cert);
'''


@contextmanager
def db(write=False):
    if not write and not DB.exists():
        c = sqlite3.connect(':memory:')
    else:
        old = os.umask(0o077)
        try:
            DB.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            c = sqlite3.connect(DB, timeout=15, isolation_level=None)
        finally:
            os.umask(old)
    c.row_factory = sqlite3.Row
    try:
        c.executescript(SCHEMA)
        if write:
            c.execute('BEGIN IMMEDIATE')
            try:
                yield c
                c.execute('COMMIT')
            except BaseException:
                c.execute('ROLLBACK')
                raise
        else:
            yield c
    finally:
        c.close()


def _key(c, write=False):
    key = hxvault.load_key()
    row = c.execute("SELECT value FROM meta WHERE key='key_id'").fetchone()
    if row:
        need(row['value'] == hxvault.key_id(key), 'The vault key does not belong to the certificate store (was it restored without '
                                                  'its key?). See docs/SSL-AUTOMATION.md.')
    elif write:
        c.execute("INSERT INTO meta VALUES('key_id', ?)", (hxvault.key_id(key),))
    return key


def _seal(c, what, rid, value):
    return hxvault.seal(_key(c, True), 'hxcerts\n%s\n%s' % (what, rid), value)


def _unseal(c, what, rid, salt, ct, mac):
    need(ct is not None, 'Nothing stored')
    try:
        return hxvault.unseal(_key(c), 'hxcerts\n%s\n%s' % (what, rid), salt, ct, mac)
    except Error:
        raise
    except Exception:
        raise Error('A stored secret failed its check (changed or damaged)')


def history(c, cert, event, message='', actor='', host='', now=None):
    c.execute('INSERT INTO history(cert, at, event, actor, host, message) VALUES(?,?,?,?,?,?)',
              (cert, now or time.time(), event, actor[:120], host, message[:600]))
    c.execute('DELETE FROM history WHERE id IN (SELECT id FROM history WHERE cert IS ? ORDER BY id DESC LIMIT -1 OFFSET 300)', (cert,))


# ---------------------------------------------------------------- settings

def settings(c=None):
    def read(c):
        row = c.execute("SELECT value FROM meta WHERE key='settings'").fetchone()
        try:
            d = json.loads(row['value']) if row else {}
        except ValueError:
            d = {}
        out = json.loads(json.dumps(SETTINGS))
        out.update({k: v for k, v in (d if isinstance(d, dict) else {}).items() if k in SETTINGS and type(v) is type(SETTINGS[k])})
        return out
    if c is not None:
        return read(c)
    with db() as c:
        return read(c)


def save_settings(d, actor):
    need(isinstance(d, dict) and set(d) <= set(SETTINGS), 'Unknown setting')
    with db(write=True) as c:
        cur = settings(c)
        for k, lo, hi, what in (('renew_days', 1, 120, 'Renew days'), ('discover_days', 1, 90, 'Discovery interval (days)'),
                                ('discover_per_round', 1, 50, 'Devices per round'), ('scan_hours', 1, 720, 'Scan interval (hours)'),
                                ('deploy_retry_minutes', 5, 1440, 'Retry interval (minutes)'), ('dns_wait', 0, 600, 'DNS wait (seconds)')):
            if k in d:
                cur[k] = int_of(d[k], lo, hi, what)
        if 'auto_discover' in d:
            need(type(d['auto_discover']) is bool, 'Invalid on/off value')
            cur['auto_discover'] = d['auto_discover']
        if 'resolvers' in d:
            v = d['resolvers']
            if isinstance(v, str):
                v = [x for x in re.split(r'[\s,;]+', v) if x]
            need(isinstance(v, list) and len(v) <= 4, 'Up to four DNS resolvers')
            try:
                cur['resolvers'] = [str(ipaddress.ip_address(x)) for x in v]
            except ValueError:
                raise Error('A DNS resolver must be an IP address')
        c.execute("INSERT OR REPLACE INTO meta VALUES('settings', ?)", (json.dumps(cur),))
        history(c, None, 'settings', 'Settings changed', actor)
    return cur


# ---------------------------------------------------------------- managed certificates

PUBLIC = ('id', 'name', 'source', 'account', 'key_type', 'auto_renew', 'renew_days', 'validity_days', 'auto_deploy', 'state', 'message',
          'subject', 'issuer', 'serial', 'sha256', 'not_before', 'not_after', 'key_desc', 'notes', 'created', 'created_by', 'updated',
          'issued', 'next_try', 'failures', 'revoked')


def _public(r, targets=None):
    d = {k: r[k] for k in PUBLIC}
    d['domains'] = json.loads(r['domains'])
    d['challenge'] = json.loads(r['challenge'] or '{}')
    d['auto_renew'] = bool(d['auto_renew'])
    d['auto_deploy'] = bool(d['auto_deploy'])
    d['has_cert'] = bool(r['pem'])
    d['has_key'] = r['ct'] is not None
    d['csr'] = r['csr']
    p = json.loads(r['pending'] or '{}') if r['pending'] else {}
    d['waiting'] = p.get('records') if r['state'] in ('waiting_dns',) else None
    d['request_id'] = p.get('request_id') if r['state'] == 'waiting_approval' else None
    if targets is not None:
        d['targets'] = targets
    return d


def _target_public(r):
    d = {k: r[k] for k in ('id', 'cert', 'host', 'kind', 'created', 'created_by', 'tried', 'deployed', 'deployed_sha256', 'result', 'message')}
    d['options'] = json.loads(r['options'])
    return d


def listing():
    with db() as c:
        targets = {}
        for t in c.execute('SELECT * FROM targets ORDER BY host, id'):
            targets.setdefault(t['cert'], []).append(_target_public(t))
        return [_public(r, targets.get(r['id'], [])) for r in c.execute('SELECT * FROM certs ORDER BY name COLLATE NOCASE')]


def get(cid, c=None):
    def read(c):
        r = c.execute('SELECT * FROM certs WHERE id=?', (cid,)).fetchone()
        need(r, 'Certificate not found')
        return r
    if c is not None:
        return read(c)
    with db() as c:
        return read(c)


def detail(cid):
    with db() as c:
        r = get(cid, c)
        t = [_target_public(x) for x in c.execute('SELECT * FROM targets WHERE cert=? ORDER BY host, id', (cid,))]
        d = _public(r, t)
        d['pem'], d['chain'] = r['pem'], r['chain']
        d['versions'] = [dict(x) for x in c.execute('SELECT id, sha256, serial, not_before, not_after, created, revoked, reason FROM versions '
                                                     'WHERE cert=? ORDER BY id DESC LIMIT 50', (cid,))]
        d['history'] = [dict(x) for x in c.execute('SELECT at, event, actor, host, message FROM history WHERE cert=? ORDER BY id DESC LIMIT 100', (cid,))]
        d['found'] = [dict(x) for x in c.execute('SELECT source, host, location, usage, last_seen FROM inventory WHERE sha256=? AND sha256<>\'\'', (r['sha256'],))]
    return d


def challenge_of(d, source, c=None):
    """ACME: {'type': 'dns-01', 'dns': id} or {'type': 'http-01', 'host': H, 'webroot': path}. Windows Server CA:
    {'adcs': connection id, 'template': template name} (the template of the connection when none is given)."""
    if source == 'adcs':
        need(isinstance(d, dict) and type(d.get('adcs')) is int, 'Choose a Windows Server CA')
        row = c.execute('SELECT template FROM adcs WHERE id=?', (d['adcs'],)).fetchone() if c is not None else None
        need(c is None or row, 'Windows Server CA not found')
        t = d.get('template') or (row['template'] if row else '')
        return {'adcs': d['adcs'], 'template': template_of(t)}
    if source != 'acme':
        return {}
    need(isinstance(d, dict), 'Choose how the CA checks the names')
    kind = d.get('type')
    if kind == 'dns-01':
        need(type(d.get('dns')) is int, 'Choose a DNS provider')
        return {'type': 'dns-01', 'dns': d['dns']}
    need(kind == 'http-01', 'Choose DNS (DNS-01) or a web server (HTTP-01) validation')
    root = d.get('webroot')
    need(isinstance(root, str) and 1 < len(root) <= 255 and '\x00' not in root and '..' not in root.replace('\\', '/').split('/') and
         (root.startswith('/') or re.match(r'[A-Za-z]:\\', root)), 'Enter the web server\'s document root, for example /var/www/html or C:\\inetpub\\wwwroot')
    return {'type': 'http-01', 'host': host_of(d.get('host')), 'webroot': root}


def create(d, actor):
    """A new managed certificate (nothing is issued yet; the caller starts issuing)."""
    need(isinstance(d, dict), 'Invalid request')
    source = d.get('source')
    need(source in ('acme', 'ca', 'adcs', 'csr'), 'Choose how the certificate is issued')
    name = name_of(d.get('name'))
    domains = domains_of(d.get('domains'), public=source not in ('ca', 'adcs'))
    if source == 'acme':
        need(not any(_is_ip(x) for x in domains), 'Public CAs issue certificates for DNS names')
    kt = key_type_of(d.get('key_type', 'ec256'))
    chal = challenge_of(d.get('challenge'), source) if source != 'adcs' else {}
    if chal.get('type') == 'http-01':
        need(not any(x.startswith('*.') for x in domains), 'Wildcard names need DNS validation')
    now = time.time()
    with db(write=True) as c:
        s = settings(c)
        account = None
        if source == 'acme':
            need(type(d.get('account')) is int and c.execute('SELECT id FROM accounts WHERE id=?', (d['account'],)).fetchone(), 'Choose an ACME account')
            account = d['account']
            if chal['type'] == 'dns-01':
                need(c.execute('SELECT id FROM dns WHERE id=?', (chal['dns'],)).fetchone(), 'DNS provider not found')
        if source == 'ca':
            need(c.execute('SELECT id FROM ca').fetchone(), 'Create the internal CA first (Setup tab)')
        if source == 'adcs':
            need(c.execute('SELECT id FROM adcs').fetchone(), 'Add a Windows Server CA first (Setup tab)')
            chal = challenge_of(d.get('challenge'), 'adcs', c)
        renew = int_of(d.get('renew_days', s['renew_days']), 1, 120, 'Renew days')
        validity = int_of(d.get('validity_days', 397), 1, 825, 'Validity (days)') if source == 'ca' else 397
        need(source != 'ca' or renew < validity, 'Renew days must be fewer than the validity days')
        auto = d.get('auto_renew', source in RENEWING)
        need(type(auto) is bool, 'Invalid on/off value')
        deploy = d.get('auto_deploy', True)
        need(type(deploy) is bool, 'Invalid on/off value')
        notes = text_of(d.get('notes', ''), 500, 'Notes')
        need(not c.execute('SELECT id FROM certs WHERE name=?', (name,)).fetchone(), 'A certificate with that name exists')
        need(c.execute('SELECT count(*) FROM certs').fetchone()[0] < 2000, 'Too many certificates')
        cur = c.execute('INSERT INTO certs(name, domains, source, account, challenge, key_type, auto_renew, renew_days, validity_days, auto_deploy, '
                        'notes, created, created_by, updated) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                        (name, json.dumps(domains), source, account, json.dumps(chal), kt, int(auto and source in RENEWING), renew, validity,
                         int(deploy), notes, now, actor, now))
        cid = cur.lastrowid
        history(c, cid, 'created', '%s for %s' % (SOURCES[source], ', '.join(domains[:5])), actor)
    return cid


def update(cid, d, actor):
    need(isinstance(d, dict) and set(d) <= {'id', 'auto_renew', 'renew_days', 'auto_deploy', 'notes', 'domains', 'challenge', 'validity_days', 'key_type'},
         'Unknown field')
    with db(write=True) as c:
        r = get(cid, c)
        sets = {}
        if 'auto_renew' in d:
            need(type(d['auto_renew']) is bool, 'Invalid on/off value')
            need(not d['auto_renew'] or r['source'] in RENEWING, 'Only ACME, internal CA and Windows Server CA certificates renew by themselves')
            sets['auto_renew'] = int(d['auto_renew'])
        if 'auto_deploy' in d:
            need(type(d['auto_deploy']) is bool, 'Invalid on/off value')
            sets['auto_deploy'] = int(d['auto_deploy'])
        if 'renew_days' in d:
            sets['renew_days'] = int_of(d['renew_days'], 1, 120, 'Renew days')
        if 'validity_days' in d and r['source'] == 'ca':
            sets['validity_days'] = int_of(d['validity_days'], 1, 825, 'Validity (days)')
        if 'notes' in d:
            sets['notes'] = text_of(d['notes'], 500, 'Notes')
        if 'key_type' in d and r['source'] in ('acme', 'ca', 'adcs', 'csr'):
            sets['key_type'] = key_type_of(d['key_type'])
        if 'domains' in d and r['source'] in ('acme', 'ca', 'adcs', 'csr'):
            sets['domains'] = json.dumps(domains_of(d['domains'], public=r['source'] not in ('ca', 'adcs')))
        if 'challenge' in d and r['source'] == 'adcs':
            sets['challenge'] = json.dumps(challenge_of(d['challenge'], 'adcs', c))
        if 'challenge' in d and r['source'] == 'acme':
            ch = challenge_of(d['challenge'], 'acme')
            if ch['type'] == 'dns-01':
                need(c.execute('SELECT id FROM dns WHERE id=?', (ch['dns'],)).fetchone(), 'DNS provider not found')
            sets['challenge'] = json.dumps(ch)
        if sets:
            sets['updated'] = time.time()
            c.execute('UPDATE certs SET %s WHERE id=?' % ', '.join(k + '=?' for k in sets), (*sets.values(), cid))
            history(c, cid, 'changed', ', '.join(k for k in sets if k != 'updated'), actor)
    return detail(cid)


def set_state(cid, state, message='', actor='', event=None, host=''):
    with db(write=True) as c:
        c.execute('UPDATE certs SET state=?, message=?, updated=? WHERE id=?', (state, message[:600], time.time(), cid))
        if event:
            history(c, cid, event, message, actor, host)


def failed(cid, message, actor='system'):
    """An issue or renewal failed: try again later (1, 3, 6, 12, then every 24 hours)."""
    now = time.time()
    with db(write=True) as c:
        r = get(cid, c)
        n = r['failures'] + 1
        wait = (3600, 3 * 3600, 6 * 3600, 12 * 3600)[n - 1] if n <= 4 else 86400
        c.execute('UPDATE certs SET state=?, message=?, failures=?, next_try=?, updated=? WHERE id=?',
                  ('failed', message[:600], n, now + wait, now, cid))
        history(c, cid, 'failed', message, actor)


def private_key(cid, pending=False):
    with db() as c:
        r = get(cid, c)
        if pending:
            return _unseal(c, 'pending', cid, r['psalt'], r['pct'], r['pmac'])
        return _unseal(c, 'key', cid, r['salt'], r['ct'], r['mac'])


def set_pending(cid, key_pem=None, pending=None, csr_text=None, state=None, message=''):
    with db(write=True) as c:
        get(cid, c)
        sets = {'updated': time.time()}
        if key_pem is not None:
            sets['psalt'], sets['pct'], sets['pmac'] = _seal(c, 'pending', cid, key_pem)
        if pending is not None:
            sets['pending'] = json.dumps(pending) if pending else ''
        if csr_text is not None:
            sets['csr'] = csr_text
        if state:
            sets['state'], sets['message'] = state, message[:600]
        c.execute('UPDATE certs SET %s WHERE id=?' % ', '.join(k + '=?' for k in sets), (*sets.values(), cid))


def pending_of(cid):
    with db() as c:
        r = get(cid, c)
        return json.loads(r['pending']) if r['pending'] else {}


def install(cid, cert_pem, chain_pems, key_pem, actor, event='issued', c=None):
    """Store a newly issued (or imported) certificate with its key; the earlier one goes to the versions."""
    info = parse(cert_pem)
    need(key_matches(cert_pem, key_pem), 'The certificate does not belong to the private key')
    chain = ''.join(chain_pems)

    def go(c):
        r = get(cid, c)
        now = time.time()
        salt, ct, mac = _seal(c, 'key', cid, key_pem)
        c.execute('UPDATE certs SET pem=?, chain=?, subject=?, issuer=?, serial=?, sha256=?, not_before=?, not_after=?, key_desc=?, salt=?, ct=?, mac=?, '
                  'state=?, message=?, updated=?, issued=?, failures=0, next_try=0, pending=\'\', psalt=NULL, pct=NULL, pmac=NULL, revoked=NULL '
                  'WHERE id=?', (cert_pem, chain, info.get('subject', ''), info.get('issuer', ''), info.get('serial', ''), info['sha256'],
                                 info.get('not_before'), info.get('not_after'), info['key'], salt, ct, mac, 'issued',
                                 'Valid until ' + _date(info.get('not_after')), now, now, cid))
        c.execute('INSERT INTO versions(cert, pem, chain, sha256, serial, subject, issuer, not_before, not_after, created) VALUES(?,?,?,?,?,?,?,?,?,?)',
                  (cid, cert_pem, chain, info['sha256'], info.get('serial', ''), info.get('subject', ''), info.get('issuer', ''),
                   info.get('not_before'), info.get('not_after'), now))
        c.execute('DELETE FROM versions WHERE id IN (SELECT id FROM versions WHERE cert=? ORDER BY id DESC LIMIT -1 OFFSET 100)', (cid,))
        history(c, cid, event if r['pem'] == '' or event != 'issued' else 'renewed', '%s, valid until %s (serial %s)' % (
            info.get('issuer', '')[:120], _date(info.get('not_after')), info.get('serial', '')[:40]), actor)
        return info
    if c is not None:
        return go(c)
    with db(write=True) as c:
        return go(c)


def _date(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime('%Y-%m-%d') if t else '?'


def import_cert(d, actor):
    """A certificate with its key, from PEM text or a PFX file (Base64), as a new managed certificate or a new version
    of one (to replace a commercial certificate, or complete a CSR)."""
    need(isinstance(d, dict) and set(d) <= {'name', 'id', 'cert', 'key', 'pfx', 'password', 'notes', 'auto_deploy'}, 'Unknown field')
    if d.get('pfx'):
        try:
            raw = base64.b64decode(d['pfx'], validate=True)
        except (ValueError, TypeError):
            raise Error('The PFX file could not be read')
        certs, key = from_pkcs12(raw, d.get('password') or '')
    else:
        certs = split_pem(d.get('cert') or '')
        need(certs, 'Paste the certificate (PEM), or choose a PFX file')
        key = key_of(d.get('key') or '')
    leaf, chain = order_chain(certs)
    need(key_matches(leaf, key), 'The certificate does not belong to the private key')
    info = parse(leaf)
    now = time.time()
    with db(write=True) as c:
        if d.get('id') is not None:
            r = get(d['id'], c)
            need(r['source'] in ('import', 'csr'), 'Only imported and CSR certificates take a new certificate this way')
            cid = r['id']
        else:
            name = name_of(d.get('name') or info.get('common_name') or 'Imported')
            need(not c.execute('SELECT id FROM certs WHERE name=?', (name,)).fetchone(), 'A certificate with that name exists')
            cur = c.execute('INSERT INTO certs(name, domains, source, key_type, auto_renew, auto_deploy, notes, created, created_by, updated) '
                            'VALUES(?,?,?,?,?,?,?,?,?,?)', (name, json.dumps(info['names'][:MAX_DOMAINS] or [info.get('common_name', '')]), 'import',
                                                             _key_type_guess(info), 0, int(d.get('auto_deploy', True) is not False),
                                                             text_of(d.get('notes', ''), 500, 'Notes'), now, actor, now))
            cid = cur.lastrowid
        install(cid, leaf, chain, key, actor, 'imported', c)
        c.execute('UPDATE certs SET domains=? WHERE id=?', (json.dumps(info['names'][:MAX_DOMAINS] or [info.get('common_name', '')]), cid))
    return cid


def _key_type_guess(info):
    k = info.get('key', '')
    if k.startswith('ECDSA'):
        return 'ec384' if '384' in k else 'ec256'
    return {3072: 'rsa3072', 4096: 'rsa4096'}.get(info.get('key_bits'), 'rsa2048')


def complete_csr(cid, text, actor):
    """The signed certificate for a CSR made here: it must hold the CSR's key."""
    certs = split_pem(text or '')
    need(certs, 'Paste the certificate the CA sent (PEM), with its chain if you have it')
    leaf, chain = order_chain(certs)
    key = private_key(cid, pending=True)
    need(key_matches(leaf, key), 'This certificate is not for the CSR made here (its public key differs)')
    with db(write=True) as c:
        r = get(cid, c)
        need(r['source'] == 'csr', 'Only CSR certificates are completed this way')
        install(cid, leaf, chain, key, actor, 'issued', c)
        c.execute('UPDATE certs SET csr=\'\' WHERE id=?', (cid,))
    return detail(cid)


def delete(cid, actor):
    with db(write=True) as c:
        r = get(cid, c)
        c.execute('DELETE FROM targets WHERE cert=?', (cid,))
        c.execute('DELETE FROM certs WHERE id=?', (cid,))
        history(c, None, 'deleted', 'Certificate %s deleted' % r['name'], actor)


def export(cid, fmt, password='', include_key=False):
    """(filename, bytes, content type). PEM bundles without the key for anyone who sees the page; with the key, or as
    PFX, only for Export private keys (the route checks and audits)."""
    r = get(cid)
    need(r['pem'], 'No certificate has been issued yet')
    base = re.sub(r'[^A-Za-z0-9._-]+', '-', r['name']).strip('-') or 'certificate'
    if fmt == 'cert':
        return base + '.crt', r['pem'].encode(), 'application/x-pem-file'
    if fmt == 'chain':
        return base + '-chain.pem', r['chain'].encode(), 'application/x-pem-file'
    if fmt == 'fullchain':
        return base + '-fullchain.pem', (r['pem'] + r['chain']).encode(), 'application/x-pem-file'
    need(include_key, 'Exporting the private key needs the Export private keys permission')
    key = private_key(cid)
    if fmt == 'key':
        return base + '.key', key.encode(), 'application/x-pem-file'
    if fmt == 'pem':
        return base + '-with-key.pem', (key + r['pem'] + r['chain']).encode(), 'application/x-pem-file'
    need(fmt in ('pfx', 'pfx-legacy'), 'Unknown format')
    need(isinstance(password, str) and 8 <= len(password) <= 128, 'A PFX password needs 8 to 128 characters')
    return base + '.pfx', pkcs12(r['pem'], r['chain'], key, password, r['name'], legacy=fmt == 'pfx-legacy'), 'application/x-pkcs12'


def revoked(cid, reason, actor):
    with db(write=True) as c:
        r = get(cid, c)
        now = time.time()
        c.execute('UPDATE versions SET revoked=?, reason=? WHERE cert=? AND sha256=?', (now, reason, cid, r['sha256']))
        c.execute('UPDATE certs SET revoked=?, auto_renew=0, state=?, message=?, updated=? WHERE id=?', (now, 'revoked', 'Revoked: ' + reason, now, cid))
        history(c, cid, 'revoked', reason, actor)


# ---------------------------------------------------------------- deployment targets

def _path(v, windows=False, what='Path'):
    need(isinstance(v, str) and 1 < len(v) <= 255 and '\x00' not in v and v.isprintable(), what + ' is missing or too long')
    parts = re.split(r'[\\/]', v)
    need('..' not in parts, what + ' must not contain ..')
    if windows:
        need(re.match(r'[A-Za-z]:\\', v), what + ' must be a full path such as C:\\Certificates\\site.pfx')
    else:
        need(v.startswith('/') and not v.startswith(('/proc/', '/sys/', '/dev/')), what + ' must be a full path such as /etc/ssl/hyperx/site/cert.pem')
    return v


def target_options(kind, d, name='site'):
    """Checked options for one kind of target. The device program trusts nothing either, but checks here give clear
    messages before anything is sent."""
    need(kind in TARGETS, 'Choose where the certificate goes')
    d = d if isinstance(d, dict) else {}
    slug = re.sub(r'[^a-z0-9-]+', '-', name.lower()).strip('-')[:40] or 'site'
    base = '/etc/ssl/hyperx/' + slug
    out = {}
    if TARGETS[kind][1] == 'linux':
        defaults = {'nginx': ('cert_path', 'key_path'), 'apache': ('cert_path', 'key_path'), 'lighttpd': ('cert_path', 'key_path'),
                    'postfix': ('cert_path', 'key_path'), 'dovecot': ('cert_path', 'key_path'), 'haproxy': ('combined_path',),
                    'file': ('cert_path', 'key_path', 'chain_path', 'fullchain_path', 'combined_path', 'pfx_path')}
        if kind in ('proxmox', 'cockpit'):
            pass   # fixed places on the device
        else:
            for k in defaults[kind]:
                v = d.get(k)
                if v in (None, '') and kind != 'file':
                    v = {'cert_path': base + '/fullchain.pem', 'key_path': base + '/privkey.pem', 'combined_path': base + '/combined.pem'}[k]
                if v not in (None, ''):
                    out[k] = _path(v, what=k.replace('_', ' ').capitalize())
            if kind == 'file':
                need(out, 'Enter at least one file path')
                if d.get('fullchain') is not None:
                    need(type(d['fullchain']) is bool, 'Invalid on/off value')
                    out['fullchain'] = d['fullchain']
            if kind == 'apache' and d.get('chain_path'):
                out['chain_path'] = _path(d['chain_path'], what='Chain path')
        if d.get('group'):
            need(isinstance(d['group'], str) and re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', d['group']), 'Invalid group name')
            out['group'] = d['group']
        unit = d.get('reload')
        if unit not in (None, ''):
            # HX SECURITY REVIEW 1.7.0: a service only; "reboot.target" or "poweroff.target" would restart or stop the device
            need(isinstance(unit, str) and re.fullmatch(r'[A-Za-z0-9@_.:-]{1,80}', unit) and not unit.startswith('-') and
                 not unit.endswith(('.target', '.socket', '.mount', '.automount', '.swap', '.timer', '.path', '.slice', '.scope', '.device')),
                 'Invalid service name: enter a service such as nginx or php8.2-fpm')
            out['reload'] = unit
    else:
        if kind == 'iis':
            site = d.get('site')
            need(isinstance(site, str) and 0 < len(site) <= 120 and site.isprintable(), 'Enter the IIS site name, for example Default Web Site')
            out['site'] = site
            out['port'] = int_of(d.get('port', 443), 1, 65535, 'Port')
            hostname = (d.get('hostname') or '').strip().lower()
            if hostname:
                hostname = domain_of(hostname, public=False)
            out['hostname'] = hostname
            ip = (d.get('ip') or '*').strip()
            if ip != '*':
                try:
                    ip = str(ipaddress.ip_address(ip))
                except ValueError:
                    raise Error('Enter an IP address or * for all addresses')
            out['ip'] = ip
            sni = d.get('sni', bool(hostname))
            need(type(sni) is bool, 'Invalid on/off value')
            need(not sni or hostname, 'SNI needs a host name')
            out['sni'] = sni
        if kind == 'winfile':
            out['pfx_path'] = _path(d.get('pfx_path') or '', True, 'PFX path') if d.get('pfx_path') else ''
            for k in ('cert_path', 'key_path', 'fullchain_path'):
                if d.get(k):
                    out[k] = _path(d[k], True, k.replace('_', ' ').capitalize())
            need(any(out.values()), 'Enter at least one file path')
        store = d.get('store', 'My')
        need(store in ('My', 'WebHosting'), 'Choose the Personal (My) or Web Hosting store')
        out['store'] = store
        keep = d.get('remove_old', True)
        need(type(keep) is bool, 'Invalid on/off value')
        out['remove_old'] = keep
    return out


def add_target(cid, host, kind, options, actor):
    host = host_of(host)
    with db(write=True) as c:
        r = get(cid, c)
        opts = target_options(kind, options, r['name'])
        need(c.execute('SELECT count(*) FROM targets WHERE cert=?', (cid,)).fetchone()[0] < 200, 'Too many places for one certificate')
        same = c.execute('SELECT id FROM targets WHERE cert=? AND host=? AND kind=? AND options=?', (cid, host, kind, json.dumps(opts, sort_keys=True))).fetchone()
        need(not same, 'This place is already in the list')
        cur = c.execute('INSERT INTO targets(cert, host, kind, options, created, created_by) VALUES(?,?,?,?,?,?)',
                        (cid, host, kind, json.dumps(opts, sort_keys=True), time.time(), actor))
        history(c, cid, 'target', 'Added %s on %s' % (TARGETS[kind][0], host), actor, host)
        return cur.lastrowid


def target(tid):
    with db() as c:
        r = c.execute('SELECT * FROM targets WHERE id=?', (tid,)).fetchone()
        need(r, 'Place not found')
        return _target_public(r)


def targets_of(cid):
    with db() as c:
        return [_target_public(x) for x in c.execute('SELECT * FROM targets WHERE cert=? ORDER BY id', (cid,))]


def remove_target(tid, actor):
    with db(write=True) as c:
        r = c.execute('SELECT * FROM targets WHERE id=?', (tid,)).fetchone()
        need(r, 'Place not found')
        c.execute('DELETE FROM targets WHERE id=?', (tid,))
        history(c, r['cert'], 'target', 'Removed %s on %s (nothing was changed on the device)' % (TARGETS.get(r['kind'], (r['kind'],))[0], r['host']), actor, r['host'])


def deployed(tid, ok, message, sha, actor):
    now = time.time()
    with db(write=True) as c:
        r = c.execute('SELECT * FROM targets WHERE id=?', (tid,)).fetchone()
        if not r:
            return
        if ok:
            c.execute('UPDATE targets SET tried=?, deployed=?, deployed_sha256=?, result=?, message=? WHERE id=?', (now, now, sha, 'ok', message[:600], tid))
        else:
            c.execute('UPDATE targets SET tried=?, result=?, message=? WHERE id=?', (now, 'failed', message[:600], tid))
        history(c, r['cert'], 'deployed' if ok else 'deploy_failed', '%s: %s' % (TARGETS.get(r['kind'], (r['kind'],))[0], message), actor, r['host'])


def due_targets(now=None):
    """Places whose installed certificate is not the current one, and that were not tried recently."""
    now = now or time.time()
    with db() as c:
        s = settings(c)
        rows = c.execute('SELECT t.*, c.sha256 AS want FROM targets t JOIN certs c ON c.id=t.cert WHERE c.pem<>\'\' AND c.auto_deploy=1 '
                         'AND c.revoked IS NULL AND t.deployed_sha256<>c.sha256').fetchall()
    return [_target_public(r) for r in rows if not r['tried'] or now - r['tried'] >= s['deploy_retry_minutes'] * 60]


def due_renewals(now=None):
    now = now or time.time()
    with db() as c:
        rows = c.execute("SELECT * FROM certs WHERE auto_renew=1 AND source IN ('acme','ca','adcs') AND revoked IS NULL "
                         "AND state NOT IN ('issuing','waiting_dns','waiting_approval','deploying')").fetchall()
    out = []
    for r in rows:
        if r['next_try'] and r['next_try'] > now:
            continue
        # A certificate valid for less than its renew days (a short Windows CA template, a short-lived ACME profile)
        # renews when a third of its life is left, not right after it was issued.
        life = (r['not_after'] or 0) - (r['not_before'] or 0)
        window = min(r['renew_days'] * 86400, life / 3) if life > 0 else r['renew_days'] * 86400
        if not r['pem'] or (r['not_after'] or 0) - now <= window:
            out.append(r['id'])
    return out


def interrupted():
    """After a restart: work that was running is marked as failed so it is tried again."""
    with db(write=True) as c:
        for r in c.execute("SELECT id FROM certs WHERE state IN ('issuing','deploying')").fetchall():
            c.execute("UPDATE certs SET state='failed', message='Interrupted by a restart of the Remote service; tried again soon', next_try=? WHERE id=?",
                      (time.time() + 300, r['id']))


# ---------------------------------------------------------------- ACME accounts and DNS providers

def email_of(v):
    v = (v or '').strip()
    need(v == '' or re.fullmatch(r'[^@\s<>"]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,}', v), 'Enter a valid e-mail address (or none)')
    return v


def directory_url(preset, url=''):
    """The ACME directory URL of an account: the CA's own, or the one entered, checked against what the CA uses."""
    need(preset in DIRECTORIES, 'Choose a certificate authority')
    p = DIRECTORIES[preset]
    if p.get('url'):
        return p['url']
    url = (url or '').strip()
    need(re.fullmatch(_ANY, url) and len(url) <= 300, 'Enter the ACME directory URL (https://...)')
    need(re.fullmatch(p['pattern'], url), 'This is not a %s directory URL (for example %s)' % (p['label'], p['example']))
    return url


def account_add(d, actor):
    need(isinstance(d, dict) and set(d) <= {'name', 'preset', 'directory', 'email', 'eab_kid', 'eab_hmac', 'trust_pem', 'agree'}, 'Unknown field')
    preset = d.get('preset')
    url = directory_url(preset, d.get('directory'))
    p = DIRECTORIES[preset]
    need(d.get('agree') is True, 'Agree to the certificate authority\'s terms of service')
    eab_kid = text_of(d.get('eab_kid') or '', 200, 'EAB key ID')
    eab = (d.get('eab_hmac') or '').strip()
    need(p['eab'] != 'required' or (eab_kid and eab), '%s needs External Account Binding: the key ID and HMAC key from its dashboard' % p['label'])
    need(bool(eab_kid) == bool(eab), 'Enter both the EAB key ID and the HMAC key')
    if eab:
        need(re.fullmatch(r'[A-Za-z0-9_-]{16,200}=*', eab), 'The EAB HMAC key is Base64url text')
    need(not (preset in ('sslcom', 'sslcom-ecc') and not (d.get('email') or '').strip()), 'SSL.com needs an e-mail address on the account')
    trust = d.get('trust_pem') or ''
    if trust:
        need(not p.get('url'), 'A trusted root is only for an ACME server of your own')
        need(split_pem(trust), 'The trusted CA must be a PEM certificate')
    with db(write=True) as c:
        name = name_of(d.get('name') or p['label'].split(' (')[0])
        need(not c.execute('SELECT id FROM accounts WHERE name=?', (name,)).fetchone(), 'An account with that name exists')
        cur = c.execute('INSERT INTO accounts(name, preset, directory, email, eab_kid, trust_pem, created, created_by) VALUES(?,?,?,?,?,?,?,?)',
                        (name, preset, url, email_of(d.get('email')), eab_kid, ''.join(split_pem(trust)) if trust else '', time.time(), actor))
        aid = cur.lastrowid
        key = new_key('ec256')
        salt, ct, mac = _seal(c, 'account', aid, key)
        sets = [salt, ct, mac]
        if eab:
            sets += list(_seal(c, 'eab', aid, eab))
        else:
            sets += [None, None, None]
        c.execute('UPDATE accounts SET salt=?, ct=?, mac=?, esalt=?, ect=?, emac=? WHERE id=?', (*sets, aid))
        history(c, None, 'account', 'ACME account %s added (%s)' % (name, url), actor)
    return aid


def directories():
    """The ACME CAs for the Setup page, in their groups."""
    return {'groups': [{'key': k, 'label': v} for k, v in _ACME_GROUPS],
            'cas': {k: {'label': v['label'], 'url': v.get('url', ''), 'example': v.get('example', ''), 'eab': v['eab'], 'group': v['group'],
                        'note': v.get('note', ''), 'own_url': not v.get('url')} for k, v in DIRECTORIES.items()}}


def accounts():
    with db() as c:
        return [{k: r[k] for k in ('id', 'name', 'preset', 'directory', 'email', 'eab_kid', 'kid', 'status', 'created', 'created_by')} |
                {'custom_trust': bool(r['trust_pem']), 'used': c.execute('SELECT count(*) FROM certs WHERE account=?', (r['id'],)).fetchone()[0]}
                for r in c.execute('SELECT * FROM accounts ORDER BY name')]


def account(aid):
    """Everything the ACME client needs, secrets included (server side only)."""
    with db() as c:
        r = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
        need(r, 'ACME account not found')
        return {'id': r['id'], 'name': r['name'], 'directory': r['directory'], 'email': r['email'], 'kid': r['kid'], 'trust_pem': r['trust_pem'],
                'key': _unseal(c, 'account', aid, r['salt'], r['ct'], r['mac']), 'eab_kid': r['eab_kid'],
                'eab_hmac': _unseal(c, 'eab', aid, r['esalt'], r['ect'], r['emac']) if r['ect'] is not None else ''}


def account_registered(aid, kid, status='valid'):
    with db(write=True) as c:
        c.execute('UPDATE accounts SET kid=?, status=? WHERE id=?', (kid, status, aid))


def account_delete(aid, actor):
    with db(write=True) as c:
        r = c.execute('SELECT name FROM accounts WHERE id=?', (aid,)).fetchone()
        need(r, 'ACME account not found')
        need(not c.execute('SELECT id FROM certs WHERE account=?', (aid,)).fetchone(), 'Certificates still use this account')
        c.execute('DELETE FROM accounts WHERE id=?', (aid,))
        history(c, None, 'account', 'ACME account %s deleted' % r['name'], actor)


def dns_add(d, actor):
    import hxdns
    need(isinstance(d, dict), 'Invalid request')
    kind = d.get('kind')
    need(kind in DNS_KINDS, 'Choose a DNS provider')
    config, secret = hxdns.check_config(kind, d)
    with db(write=True) as c:
        name = name_of(d.get('name') or DNS_KINDS[kind].split(' (')[0])
        need(not c.execute('SELECT id FROM dns WHERE name=?', (name,)).fetchone(), 'A DNS provider with that name exists')
        cur = c.execute('INSERT INTO dns(name, kind, config, created, created_by) VALUES(?,?,?,?,?)', (name, kind, json.dumps(config), time.time(), actor))
        did = cur.lastrowid
        if secret:
            c.execute('UPDATE dns SET salt=?, ct=?, mac=? WHERE id=?', (*_seal(c, 'dns', did, json.dumps(secret)), did))
        history(c, None, 'dns', 'DNS provider %s added (%s)' % (name, DNS_KINDS[kind]), actor)
    return did


def dns_list():
    with db() as c:
        return [{'id': r['id'], 'name': r['name'], 'kind': r['kind'], 'config': json.loads(r['config']), 'created': r['created'],
                 'created_by': r['created_by'], 'tested': r['tested'], 'test_result': r['test_result'],
                 'used': sum(1 for x in c.execute('SELECT challenge FROM certs') if json.loads(x['challenge'] or '{}').get('dns') == r['id'])}
                for r in c.execute('SELECT * FROM dns ORDER BY name')]


def dns_provider(did):
    with db() as c:
        r = c.execute('SELECT * FROM dns WHERE id=?', (did,)).fetchone()
        need(r, 'DNS provider not found')
        secret = json.loads(_unseal(c, 'dns', did, r['salt'], r['ct'], r['mac'])) if r['ct'] is not None else {}
        return {'id': r['id'], 'name': r['name'], 'kind': r['kind'], 'config': json.loads(r['config']), 'secret': secret}


def dns_tested(did, result):
    with db(write=True) as c:
        c.execute('UPDATE dns SET tested=?, test_result=? WHERE id=?', (time.time(), result[:300], did))


def dns_delete(did, actor):
    with db(write=True) as c:
        r = c.execute('SELECT name FROM dns WHERE id=?', (did,)).fetchone()
        need(r, 'DNS provider not found')
        need(not any(json.loads(x['challenge'] or '{}').get('dns') == did for x in c.execute('SELECT challenge FROM certs')),
             'Certificates still use this DNS provider')
        c.execute('DELETE FROM dns WHERE id=?', (did,))
        history(c, None, 'dns', 'DNS provider %s deleted' % r['name'], actor)


# ---------------------------------------------------------------- internal CA

# ---------------------------------------------------------------- Windows Server CA (Active Directory Certificate Services)
# HyperX RMM sends the CSR to the CA from a domain-joined Windows device with the HyperX agent (the CA itself or any
# member server): certificates_windows.ps1 submits it there as SYSTEM, so the CA sees the device's computer account,
# which needs Enroll on the template. The private key never leaves this server.
ADCS_CONFIG = re.compile(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}\\[^\\"\x00-\x1f]{1,64}\Z')
ADCS_TEMPLATE = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}\Z')


def template_of(v):
    need(isinstance(v, str) and ADCS_TEMPLATE.fullmatch(v.strip()), 'Enter the certificate template name (its short name, for example WebServer)')
    return v.strip()


def adcs_config_of(v):
    need(isinstance(v, str) and ADCS_CONFIG.fullmatch(v.strip()), 'Enter the CA as host name\\CA name, for example ca01.corp.example.com\\Example Issuing CA')
    return v.strip()


def adcs_add(d, actor):
    need(isinstance(d, dict) and set(d) <= {'name', 'host', 'config', 'template'}, 'Unknown field')
    host = host_of(d.get('host'))
    config = adcs_config_of(d.get('config'))
    template = template_of(d.get('template') or 'WebServer')
    with db(write=True) as c:
        name = name_of(d.get('name') or config.split('\\', 1)[1][:64])
        need(not c.execute('SELECT id FROM adcs WHERE name=?', (name,)).fetchone(), 'A Windows Server CA with that name exists')
        need(c.execute('SELECT count(*) FROM adcs').fetchone()[0] < 50, 'Too many Windows Server CAs')
        cur = c.execute('INSERT INTO adcs(name, host, config, template, created, created_by) VALUES(?,?,?,?,?,?)', (name, host, config, template, time.time(), actor))
        history(c, None, 'adcs', 'Windows Server CA %s added (%s, through %s)' % (name, config, host), actor)
        return cur.lastrowid


def adcs_list():
    with db() as c:
        used = {}
        for r in c.execute("SELECT challenge FROM certs WHERE source='adcs'"):
            k = json.loads(r['challenge'] or '{}').get('adcs')
            used[k] = used.get(k, 0) + 1
        return [{k: r[k] for k in ('id', 'name', 'host', 'config', 'template', 'created', 'created_by', 'tested', 'test_result')} |
                {'templates': json.loads(r['templates'] or '[]'), 'used': used.get(r['id'], 0)} for r in c.execute('SELECT * FROM adcs ORDER BY name')]


def adcs_get(aid):
    with db() as c:
        r = c.execute('SELECT * FROM adcs WHERE id=?', (aid,)).fetchone()
        need(r, 'Windows Server CA not found')
        return dict(r)


def adcs_tested(aid, result, templates=None):
    with db(write=True) as c:
        if templates is None:
            c.execute('UPDATE adcs SET tested=?, test_result=? WHERE id=?', (time.time(), result[:400], aid))
        else:
            c.execute('UPDATE adcs SET tested=?, test_result=?, templates=? WHERE id=?', (time.time(), result[:400], json.dumps(templates[:200]), aid))


def adcs_delete(aid, actor):
    with db(write=True) as c:
        r = c.execute('SELECT name FROM adcs WHERE id=?', (aid,)).fetchone()
        need(r, 'Windows Server CA not found')
        for x in c.execute("SELECT challenge FROM certs WHERE source='adcs'"):
            need(json.loads(x['challenge'] or '{}').get('adcs') != aid, 'Certificates still use this Windows Server CA')
        c.execute('DELETE FROM adcs WHERE id=?', (aid,))
        history(c, None, 'adcs', 'Windows Server CA %s deleted' % r['name'], actor)


def adcs_waiting():
    """Certificates whose request waits for a CA manager's approval."""
    with db() as c:
        return [r['id'] for r in c.execute("SELECT id FROM certs WHERE source='adcs' AND state='waiting_approval' AND revoked IS NULL")]


def adcs_issued(cid, certs_pem, actor):
    """The CA's answer (the certificate, and its chain when the CA sent one) for the pending key."""
    certs = []
    for t in certs_pem:
        certs += split_pem(t or '')
    need(certs, 'The CA sent no certificate')
    leaf, chain = order_chain(certs)
    key = private_key(cid, pending=True)
    need(key_matches(leaf, key), 'The CA sent a certificate for another key')
    install(cid, leaf, chain, key, actor)


def ca_info():
    with db() as c:
        r = c.execute('SELECT * FROM ca WHERE id=1').fetchone()
        if not r:
            return None
        issued = c.execute("SELECT count(*) FROM certs WHERE source='ca'").fetchone()[0]
        rev = c.execute("SELECT count(*) FROM versions v JOIN certs c ON c.id=v.cert WHERE c.source='ca' AND v.revoked IS NOT NULL").fetchone()[0]
        return {'name': r['name'], 'pem': r['pem'], 'sha256': r['sha256'], 'not_after': r['not_after'], 'key': r['key_desc'], 'created': r['created'],
                'created_by': r['created_by'], 'issued': issued, 'revoked': rev, 'subject': parse(r['pem']).get('subject', '')}


def ca_create(d, actor):
    need(isinstance(d, dict) and set(d) <= {'name', 'key_type', 'years', 'organization'}, 'Unknown field')
    name = name_of(d.get('name') or 'HyperX RMM Internal CA')
    org = text_of(d.get('organization') or '', 64, 'Organization')
    kt = key_type_of(d.get('key_type') or 'ec384')
    years = int_of(d.get('years', 10), 1, 30, 'Years')
    key = new_key(kt)
    subj = '/CN=' + name.replace('/', ' ') + ('/O=' + org.replace('/', ' ') if org else '')
    with workdir() as w:
        (w / 'ca.key').write_text(key)
        pem = openssl(['req', '-x509', '-new', '-key', str(w / 'ca.key'), '-subj', subj, '-days', str(years * 365 + years // 4),
                       '-sha384' if kt == 'ec384' else '-sha256', '-addext', 'basicConstraints=critical,CA:TRUE',
                       '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-addext', 'subjectKeyIdentifier=hash',
                       '-set_serial', '0x' + secrets.token_hex(16)]).decode('ascii')
    info = parse(pem)
    with db(write=True) as c:
        need(not c.execute('SELECT id FROM ca').fetchone(), 'The internal CA exists already')
        salt, ct, mac = _seal(c, 'ca', 1, key)
        c.execute('INSERT INTO ca(id, name, pem, sha256, not_after, key_desc, salt, ct, mac, created, created_by) VALUES(1,?,?,?,?,?,?,?,?,?,?)',
                  (name, pem, info['sha256'], info['not_after'], info['key'], salt, ct, mac, time.time(), actor))
        history(c, None, 'ca', 'Internal CA %s created (%s, %d years)' % (name, info['key'], years), actor)
    return ca_info()


def ca_delete(actor):
    with db(write=True) as c:
        need(c.execute('SELECT id FROM ca').fetchone(), 'There is no internal CA')
        need(not c.execute("SELECT id FROM certs WHERE source='ca'").fetchone(), 'Delete the certificates the internal CA issued first')
        c.execute('DELETE FROM ca')
        history(c, None, 'ca', 'Internal CA deleted', actor)


def ca_issue(cid, actor):
    """Issue (or renew) a certificate from the internal CA, with a new key."""
    r = get(cid)
    need(r['source'] == 'ca', 'Not an internal CA certificate')
    domains = json.loads(r['domains'])
    key = new_key(r['key_type'])
    req = csr(key, domains)
    with db() as c:
        ca = c.execute('SELECT * FROM ca WHERE id=1').fetchone()
        need(ca, 'The internal CA was deleted')
        ca_key = _unseal(c, 'ca', 1, ca['salt'], ca['ct'], ca['mac'])
    need(not ca['not_after'] or ca['not_after'] - time.time() > r['validity_days'] * 86400,
         'The internal CA expires before this certificate would; create a new CA or shorten the validity')
    san = ','.join(('IP:' + d) if _is_ip(d) else ('DNS:' + d) for d in domains)
    with workdir() as w:
        (w / 'ca.key').write_text(ca_key)
        (w / 'ca.pem').write_text(ca['pem'])
        (w / 'req.der').write_bytes(req)
        (w / 'ext.cnf').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n'
                                   'extendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=%s\nsubjectKeyIdentifier=hash\n'
                                   'authorityKeyIdentifier=keyid\n' % san)
        pem = openssl(['x509', '-req', '-inform', 'DER', '-in', str(w / 'req.der'), '-CA', str(w / 'ca.pem'), '-CAkey', str(w / 'ca.key'),
                       '-set_serial', '0x' + secrets.token_hex(16), '-days', str(r['validity_days']), '-sha256', '-extfile', str(w / 'ext.cnf')]).decode('ascii')
    install(cid, pem, [ca['pem']], key, actor)
    return pem


def crl():
    """A CRL of the internal CA (PEM), signed now, valid for 7 days. Publish it where devices can fetch it."""
    with db(write=True) as c:
        ca = c.execute('SELECT * FROM ca WHERE id=1').fetchone()
        need(ca, 'There is no internal CA')
        ca_key = _unseal(c, 'ca', 1, ca['salt'], ca['ct'], ca['mac'])
        rows = c.execute("SELECT v.serial, v.not_after, v.subject, v.revoked FROM versions v JOIN certs c ON c.id=v.cert "
                         "WHERE c.source='ca' AND v.revoked IS NOT NULL").fetchall()
        number = ca['crl_number']
        c.execute('UPDATE ca SET crl_number=crl_number+1 WHERE id=1')
    stamp = lambda t: datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime('%y%m%d%H%M%SZ')
    with workdir() as w:
        (w / 'ca.key').write_text(ca_key)
        (w / 'ca.pem').write_text(ca['pem'])
        (w / 'index.txt').write_text(''.join('R\t%s\t%s\t%s\tunknown\t/%s\n' % (stamp(r['not_after'] or time.time()), stamp(r['revoked']), r['serial'],
                                                                               r['subject'].replace(',', '/')) for r in rows))
        (w / 'crlnumber').write_text('%04X\n' % number)
        (w / 'ca.cnf').write_text('[ca]\ndefault_ca=hx\n[hx]\ndatabase=%s\ncrlnumber=%s\ndefault_md=sha256\ndefault_crl_days=7\n'
                                  'unique_subject=no\n' % (w / 'index.txt', w / 'crlnumber'))
        return openssl(['ca', '-gencrl', '-config', str(w / 'ca.cnf'), '-keyfile', str(w / 'ca.key'), '-cert', str(w / 'ca.pem')]).decode('ascii')


# ---------------------------------------------------------------- inventory (discovered and scanned certificates)

INV_PUBLIC = ('id', 'source', 'host', 'location', 'usage', 'kind', 'sha256', 'subject', 'issuer', 'serial', 'not_before', 'not_after', 'key_desc',
              'signature', 'self_signed', 'trusted', 'first_seen', 'last_seen')


def _inv_public(r, managed):
    d = {k: r[k] for k in INV_PUBLIC}
    d['names'] = json.loads(r['names'])
    d['problems'] = json.loads(r['problems'])
    d['paths'] = json.loads(r['paths'] or '{}')
    d['tls'] = json.loads(r['tls'] or '{}')
    d['self_signed'] = bool(d['self_signed'])
    d['trusted'] = None if d['trusted'] is None else bool(d['trusted'])
    d['managed'] = managed.get(r['sha256'])
    return d


def inventory(host=None):
    with db() as c:
        managed = {r['sha256']: {'id': r['id'], 'name': r['name']} for r in c.execute("SELECT id, name, sha256 FROM certs WHERE sha256<>''")}
        for v in c.execute("SELECT v.cert, v.sha256, c.name FROM versions v JOIN certs c ON c.id=v.cert"):
            managed.setdefault(v['sha256'], {'id': v['cert'], 'name': v['name'], 'old': True})
        q, args = 'SELECT * FROM inventory', ()
        if host:
            q, args = q + ' WHERE host=?', (host,)
        return [_inv_public(r, managed) for r in c.execute(q + ' ORDER BY not_after', args)]


def record_found(source, host, found, now=None, cfg=None):
    """Put what a device discovery or a scan found in the inventory. found: [{location, usage, kind, paths, pem,
    trusted, tls}]. Places of this source and host not found again are dropped."""
    now = now or time.time()
    warn, crit = cfg or alert_days()
    seen = set()
    rows = []
    for f in found[:2000]:
        try:
            pem = split_pem(f.get('pem') or '')[0]
            info = parse(pem)
        except (Error, IndexError):
            continue
        loc = str(f.get('location') or '')[:400]
        if not loc or loc in seen:
            continue
        seen.add(loc)
        probs = [p for p in problems(info, now, warn, crit)] + [tuple(x) for x in f.get('problems') or () if isinstance(x, (list, tuple)) and len(x) == 2]
        rows.append((source, host, loc, str(f.get('usage') or '')[:400], str(f.get('kind') or '')[:40], json.dumps(f.get('paths') or {})[:2000], info['sha256'],
                     info.get('subject', ''), info.get('issuer', ''), json.dumps(info['names'][:200]), info.get('serial', ''), info.get('not_before'),
                     info.get('not_after'), info['key'], info['signature'], int(info['self_signed']),
                     None if f.get('trusted') is None else int(bool(f['trusted'])), json.dumps(probs), json.dumps(f.get('tls') or {}), now, now))
    with db(write=True) as c:
        for r in rows:
            c.execute('INSERT INTO inventory(source, host, location, usage, kind, paths, sha256, subject, issuer, names, serial, not_before, not_after, '
                      'key_desc, signature, self_signed, trusted, problems, tls, first_seen, last_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) '
                      'ON CONFLICT(source, host, location) DO UPDATE SET usage=excluded.usage, kind=excluded.kind, paths=excluded.paths, '
                      'sha256=excluded.sha256, subject=excluded.subject, issuer=excluded.issuer, names=excluded.names, serial=excluded.serial, '
                      'not_before=excluded.not_before, not_after=excluded.not_after, key_desc=excluded.key_desc, signature=excluded.signature, '
                      'self_signed=excluded.self_signed, trusted=excluded.trusted, problems=excluded.problems, tls=excluded.tls, '
                      'first_seen=CASE WHEN inventory.sha256=excluded.sha256 THEN inventory.first_seen ELSE excluded.first_seen END, '
                      'last_seen=excluded.last_seen', r)
        old = [x['location'] for x in c.execute('SELECT location FROM inventory WHERE source=? AND host=?', (source, host))]
        for loc in old:
            if loc not in seen:
                c.execute('DELETE FROM inventory WHERE source=? AND host=? AND location=?', (source, host, loc))
        n = c.execute('SELECT count(*) FROM inventory').fetchone()[0]
        if n > MAX_INVENTORY:
            c.execute('DELETE FROM inventory WHERE id IN (SELECT id FROM inventory ORDER BY last_seen LIMIT ?)', (n - MAX_INVENTORY,))
    return len(rows)


def inventory_delete(iid):
    with db(write=True) as c:
        need(c.execute('DELETE FROM inventory WHERE id=?', (iid,)).rowcount, 'Not found')


def discovery_due(host, days, now=None):
    now = now or time.time()
    with db() as c:
        r = c.execute('SELECT tried, ok FROM discovered WHERE host=?', (host,)).fetchone()
    return not r or now - r['tried'] >= (days * 86400 if r['ok'] else 6 * 3600)


def discovery_done(host, ok, message):
    with db(write=True) as c:
        c.execute('INSERT OR REPLACE INTO discovered VALUES(?,?,?,?)', (host, time.time(), int(ok), message[:300]))


def discoveries():
    with db() as c:
        return {r['host']: {'tried': r['tried'], 'ok': bool(r['ok']), 'message': r['message']} for r in c.execute('SELECT * FROM discovered')}


def endpoint_add(d, actor):
    import hxsslscan
    need(isinstance(d, dict) and set(d) <= {'target', 'ports', 'sni'}, 'Unknown field')
    target = hxsslscan.target_of(d.get('target'))
    ports = hxsslscan.ports_of(d.get('ports') or '443')
    sni = (d.get('sni') or '').strip().lower()
    if sni:
        sni = domain_of(sni, public=False)
    with db(write=True) as c:
        need(c.execute('SELECT count(*) FROM endpoints').fetchone()[0] < 500, 'Too many scan targets')
        need(not c.execute('SELECT id FROM endpoints WHERE target=? AND ports=?', (target, ','.join(map(str, ports)))).fetchone(), 'This target is already in the list')
        cur = c.execute('INSERT INTO endpoints(target, ports, sni, created, created_by) VALUES(?,?,?,?,?)', (target, ','.join(map(str, ports)), sni, time.time(), actor))
        history(c, None, 'scan', 'Scan target %s:%s added' % (target, ','.join(map(str, ports))), actor)
        return cur.lastrowid


def endpoints():
    with db() as c:
        return [{'id': r['id'], 'target': r['target'], 'ports': [int(x) for x in r['ports'].split(',')], 'sni': r['sni'], 'created': r['created'],
                 'created_by': r['created_by'], 'scanned': r['scanned'], 'result': r['result']} for r in c.execute('SELECT * FROM endpoints ORDER BY target')]


def endpoint_delete(eid, actor):
    with db(write=True) as c:
        r = c.execute('SELECT * FROM endpoints WHERE id=?', (eid,)).fetchone()
        need(r, 'Scan target not found')
        c.execute('DELETE FROM endpoints WHERE id=?', (eid,))
        c.execute('DELETE FROM inventory WHERE source=? AND host=?', ('scan', 'scan:%d' % eid))
        history(c, None, 'scan', 'Scan target %s removed' % r['target'], actor)


def endpoint_scanned(eid, result):
    with db(write=True) as c:
        c.execute('UPDATE endpoints SET scanned=?, result=? WHERE id=?', (time.time(), result[:300], eid))


def scans_due(hours, now=None):
    now = now or time.time()
    return [e for e in endpoints() if not e['scanned'] or now - e['scanned'] >= hours * 3600]


# ---------------------------------------------------------------- overview, status and alerts

def alert_days():
    """(warning days, critical days) from Settings > Warnings & thresholds (hxalerts cert.expiring rules)."""
    try:
        import hxalerts
        rules = hxalerts.load()['rules']
        return rules['cert.expiring']['value'], rules['cert.expiring_soon']['value']
    except Exception:
        return 30, 7


def summary(now=None):
    now = now or time.time()
    warn, crit = alert_days()
    with db() as c:
        certs = c.execute('SELECT state, not_after, pem, revoked FROM certs').fetchall()
        inv = c.execute('SELECT not_after, problems, sha256 FROM inventory').fetchall()
        tg = c.execute('SELECT t.result, t.deployed_sha256, c.sha256 FROM targets t JOIN certs c ON c.id=t.cert').fetchall()
        managed = {r['sha256'] for r in c.execute("SELECT sha256 FROM certs WHERE sha256<>''")}
    days = lambda t: (t - now) / 86400 if t else None
    return {
        'managed': len(certs),
        'expiring': sum(1 for r in certs if r['pem'] and not r['revoked'] and days(r['not_after']) is not None and 0 <= days(r['not_after']) <= warn),
        'failed': sum(1 for r in certs if r['state'] == 'failed'),
        'waiting': sum(1 for r in certs if r['state'] in ('waiting_dns', 'waiting_csr', 'waiting_approval')),
        'targets': len(tg), 'targets_ok': sum(1 for r in tg if r['result'] == 'ok' and r['deployed_sha256'] == r['sha256']),
        'targets_failed': sum(1 for r in tg if r['result'] == 'failed'),
        'discovered': len({r['sha256'] for r in inv}),
        'found_expired': len({r['sha256'] for r in inv if r['not_after'] and r['not_after'] < now}),
        'found_expiring': len({r['sha256'] for r in inv if r['not_after'] and 0 <= days(r['not_after']) <= warn}),
        'found_problems': len({r['sha256'] for r in inv if any(p[0] == 'critical' for p in json.loads(r['problems']))}),
        'unmanaged': len({r['sha256'] for r in inv} - managed),
        'warn_days': warn, 'crit_days': crit,
    }


def status():
    out = {'key': False, 'matches': None, 'certs': 0, 'problem': ''}
    try:
        key = hxvault.load_key()
        out['key'] = True
    except Error as e:
        key = None
        out['problem'] = str(e)
    with db() as c:
        out['certs'] = c.execute('SELECT count(*) FROM certs').fetchone()[0]
        out['inventory'] = c.execute('SELECT count(*) FROM inventory').fetchone()[0]
        row = c.execute("SELECT value FROM meta WHERE key='key_id'").fetchone()
    if key and row:
        out['matches'] = row['value'] == hxvault.key_id(key)
        if not out['matches']:
            out['problem'] = 'The vault key does not belong to the certificate store (restored without its key?)'
    return out


def pair_problem(key_path=None, db_path=None):
    """'' when the store at db_path opens with the key at key_path (or holds no secret yet), else why not."""
    db_path = pathlib.Path(db_path or DB)
    if not db_path.exists():
        return ''
    c = sqlite3.connect('file:%s?mode=ro' % db_path, uri=True, timeout=10)
    try:
        row = c.execute("SELECT value FROM meta WHERE key='key_id'").fetchone()
    except sqlite3.Error:
        return 'Certificates: the store cannot be read'
    finally:
        c.close()
    if not row:
        return ''
    try:
        key = hxvault.load_key(key_path)
    except Error as e:
        return 'Certificates: ' + str(e)
    return '' if row[0] == hxvault.key_id(key) else 'Certificates: the vault key does not belong to the restored store'


def check():
    bad = 0
    with db() as c:
        items = [('key', r['id'], r['salt'], r['ct'], r['mac']) for r in c.execute('SELECT * FROM certs WHERE ct IS NOT NULL')]
        items += [('pending', r['id'], r['psalt'], r['pct'], r['pmac']) for r in c.execute('SELECT * FROM certs WHERE pct IS NOT NULL')]
        items += [('account', r['id'], r['salt'], r['ct'], r['mac']) for r in c.execute('SELECT * FROM accounts WHERE ct IS NOT NULL')]
        items += [('eab', r['id'], r['esalt'], r['ect'], r['emac']) for r in c.execute('SELECT * FROM accounts WHERE ect IS NOT NULL')]
        items += [('dns', r['id'], r['salt'], r['ct'], r['mac']) for r in c.execute('SELECT * FROM dns WHERE ct IS NOT NULL')]
        items += [('ca', 1, r['salt'], r['ct'], r['mac']) for r in c.execute('SELECT * FROM ca')]
        for what, rid, salt, ct, mac in items:
            try:
                _unseal(c, what, rid, salt, ct, mac)
            except Error as e:
                bad += 1
                print('FAILED %s %s: %s' % (what, rid, e))
    print('%d secrets checked, %d failed' % (len(items), bad))
    return 1 if bad else 0


def alerts(now=None, send=None, emit=None, state_path=None):
    """Notifications for certificates that expire (managed and discovered) and for renewals and installs that fail,
    once per certificate and level; and webhook events. Run as root by hyperx-rmm-certs.timer."""
    now = now or time.time()
    state_path = pathlib.Path(state_path or ALERT_STATE)
    try:
        st = json.loads(state_path.read_text())
    except (OSError, ValueError):
        st = {}
    sent = st.get('sent') if isinstance(st.get('sent'), dict) else {}
    last = st.get('history') if isinstance(st.get('history'), int) else None
    warn, crit = alert_days()
    try:
        import hxalerts
        cfg = hxalerts.load()
        on = {k: hxalerts.on(k, cfg) for k in ('cert.expiring', 'cert.expiring_soon', 'cert.expired')}
        sev = {k: hxalerts.severity(k, cfg) for k in on}
    except Exception:
        on = {'cert.expiring': True, 'cert.expiring_soon': True, 'cert.expired': True}
        sev = {'cert.expiring': 'warning', 'cert.expiring_soon': 'critical', 'cert.expired': 'critical'}
    if send is None:
        import hxnotify
        send = lambda subject, body, severity: hxnotify.send(subject, body, severity=severity) if hxnotify.configured() else 'not configured'
    if emit is None:
        try:
            import hxwebhooks
            emit = hxwebhooks.emit
        except ImportError:
            emit = lambda *a, **k: 0
    with db() as c:
        certs = c.execute('SELECT id, name, domains, sha256, not_after, auto_renew, state, message FROM certs WHERE pem<>\'\' AND revoked IS NULL').fetchall()
        inv = c.execute('SELECT sha256, subject, names, not_after, host, location, source FROM inventory').fetchall()
        hist = c.execute('SELECT h.*, c.name FROM history h LEFT JOIN certs c ON c.id=h.cert WHERE h.id>? ORDER BY h.id', (last or 0,)).fetchall()
        top = c.execute('SELECT max(id) FROM history').fetchone()[0] or 0
    items = {}
    for r in certs:
        items[r['sha256']] = {'name': r['name'], 'names': json.loads(r['domains']), 'not_after': r['not_after'], 'where': [], 'managed': True,
                              'auto': bool(r['auto_renew'])}
    for r in inv:
        it = items.setdefault(r['sha256'], {'name': r['subject'], 'names': json.loads(r['names']), 'not_after': r['not_after'], 'where': [], 'managed': False, 'auto': False})
        it['where'].append(('%s %s' % (r['host'], r['location'])) if r['source'] == 'device' else r['location'])
    out = []
    current = {}
    for sha, it in items.items():
        if not it['not_after']:
            continue
        days = (it['not_after'] - now) / 86400
        key = 'cert.expired' if days < 0 else 'cert.expiring_soon' if days <= crit else 'cert.expiring' if days <= warn else None
        if not key or not on.get(key):
            continue
        current[sha] = key
        if sent.get(sha) == key:
            continue
        what = 'expired %d days ago' % int(-days) if days < 0 else 'expires in %d days' % int(days)
        subject = 'HyperX RMM: certificate %s %s' % (it['name'][:80], what)
        lines = ['Certificate: %s' % it['name'], 'Names: %s' % ', '.join(it['names'][:10]), 'Valid until: %s' % _date(it['not_after'])]
        if it['managed']:
            lines.append('Managed by HyperX RMM; ' + ('it renews by itself. Check Security > Certificates & SSL for renewal problems.' if it['auto']
                                                     else 'renew it by hand (it does not renew by itself).'))
        if it['where']:
            lines.append('Found at: ' + '; '.join(it['where'][:10]))
        out.append(('notify', send(subject, '\n'.join(lines), sev[key])))
        emit('certificate.expiring', {'name': it['name'], 'names': it['names'][:20], 'not_after': it['not_after'], 'days': int(days),
                                      'level': key, 'managed': it['managed'], 'sha256': sha})
        sent[sha] = key
    sent = {k: v for k, v in sent.items() if k in current}
    if last is not None:
        for h in hist:
            if h['event'] in ('failed', 'deploy_failed'):
                subject = 'HyperX RMM: %s for certificate %s' % ('renewal failed' if h['event'] == 'failed' else 'install failed', (h['name'] or '?')[:80])
                out.append(('notify', send(subject, '%s\n%s%s' % (h['name'] or '', ('Device: %s\n' % h['host']) if h['host'] else '', h['message']), 'warning')))
                emit('certificate.failed', {'name': h['name'], 'event': h['event'], 'device': h['host'], 'message': h['message']}, [h['host']] if h['host'] else ())
            elif h['event'] in ('issued', 'renewed', 'imported'):
                emit('certificate.renewed', {'name': h['name'], 'event': h['event'], 'message': h['message']})
            elif h['event'] == 'deployed':
                emit('certificate.deployed', {'name': h['name'], 'device': h['host'], 'message': h['message']}, [h['host']] if h['host'] else ())
    state_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = state_path.with_name('.state.tmp')
    tmp.write_text(json.dumps({'sent': sent, 'history': top}))
    os.replace(tmp, state_path)
    return out


def main(argv):
    cmd = argv[1] if len(argv) > 1 else 'status'
    if cmd == 'status':
        print(json.dumps(status(), indent=2))
        return 0
    if cmd == 'list':
        for r in listing():
            print('%-30s %-8s %-12s %s  %s' % (r['name'][:30], r['source'], r['state'], _date(r['not_after']), ', '.join(r['domains'][:3])))
        return 0
    if cmd == 'check':
        return check()
    if cmd == 'alerts':
        for kind, result in alerts():
            print(kind, result)
        return 0
    print(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
