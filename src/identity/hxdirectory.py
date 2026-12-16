#!/usr/bin/env python3
"""Directory sign-in for HyperX RMM: on-premises Active Directory (LDAPS or StartTLS) and Microsoft Entra ID (OpenID
Connect). Standard library only.

Settings live in /etc/hyperx-rmm/identity/directory/directory.json (owner hxops-identity, mode 0600): one service
account for Active Directory and one client secret for Entra ID. Groups map to a HyperX RMM role:

    admin   Administrator: everything
    viewer  Read-only: sees every page, changes nothing (no commands, remote sessions, uploads or settings)

A person who is in no mapped group cannot sign in. Local accounts (password + authenticator app) always keep
working, so a local administrator is the break-glass account when the directory is unreachable.

Command line (as root on the RMM server):
    python3 /opt/hyperx-rmm/identity/hxdirectory.py status
    python3 /opt/hyperx-rmm/identity/hxdirectory.py disable ad|entra
    python3 /opt/hyperx-rmm/identity/hxdirectory.py check-ad USERNAME
"""
import base64, datetime, hashlib, json, os, pathlib, re, secrets, subprocess, sys, tempfile, time
import urllib.error, urllib.parse, urllib.request
import hxldap
import hxrbac  # HX RMM ROLES 1.0.0

PATH = pathlib.Path(os.environ.get('HXRMM_DIRECTORY', '/etc/hyperx-rmm/identity/directory/directory.json'))
ROLES = {'admin': 'Administrator', 'viewer': 'Read-only'}
RANK = {'viewer': 1, 'admin': 2}
GUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
LOGIN = 'https://login.microsoftonline.com'
CALLBACK = '/auth/sso/entra/callback'
TIMEOUT = 10
DEFAULT = {'ad': {'enabled': False, 'servers': [], 'base_dn': '', 'bind_user': '', 'bind_password': '', 'ca_pem': '',
                  'pin': '', 'groups': []},
           'entra': {'enabled': False, 'tenant_id': '', 'client_id': '', 'client_secret': '', 'secret_expires': '',
                     'groups': []}}
SECRETS = {'ad': ('bind_password',), 'entra': ('client_secret',)}


class Denied(Exception):
    """Sign-in refused, with a message safe to show on the sign-in page."""


class BadCredentials(Denied):
    def __init__(self, msg='Invalid username or password'):
        super().__init__(msg)


# ---- Settings -----------------------------------------------------------------------------------------------------

def load():
    try:
        raw = json.loads(PATH.read_text())
    except FileNotFoundError:
        raw = {}
    except (OSError, ValueError):
        raw = {}
    out = json.loads(json.dumps(DEFAULT))
    for k in out:
        if isinstance(raw.get(k), dict):
            out[k].update({x: y for x, y in raw[k].items() if x in out[k]})
    return out


def save(cfg):
    PATH.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=PATH.parent, prefix='.directory-')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(cfg, f, indent=2)
            f.flush()
            os.fchmod(f.fileno(), 0o600)
            st = PATH.parent.stat()
            if os.geteuid() == 0 and st.st_uid != 0:  # run from the command line as root: keep the service's ownership
                os.fchown(f.fileno(), st.st_uid, st.st_gid)
            os.fsync(f.fileno())
        os.replace(tmp, PATH)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def public(cfg, ops_url=''):
    """Settings for the wizard: secrets replaced by has_* flags."""
    out = {}
    for k, v in cfg.items():
        out[k] = {x: y for x, y in v.items() if x not in SECRETS[k] and x != 'ca_pem'}
        for s in SECRETS[k]:
            out[k]['has_' + s] = bool(v.get(s))
        if k == 'ad':
            out[k]['ca'] = cert_info_pem(v['ca_pem']) if v.get('ca_pem') else None
    out['entra']['redirect_uri'] = ops_url + CALLBACK
    out['entra']['secret_warning'] = secret_warning(cfg['entra'].get('secret_expires', ''))
    out['roles'] = hxrbac.names()
    return out


def secret_warning(expires, today=None):
    if not expires:
        return None
    try:
        d = datetime.date.fromisoformat(expires)
    except ValueError:
        return None
    left = (d - (today or datetime.date.today())).days
    if left < 0:
        return 'The Entra ID client secret expired on %s. Create a new one (step 2) and save it here.' % expires
    if left <= 30:
        return 'The Entra ID client secret expires in %d days (%s). Create a new one (step 2) and save it here.' % (left, expires)
    return None


def _role(v):
    if not hxrbac.known(v):   # HX RMM ROLES 1.0.0: a built-in or custom role
        raise ValueError('Role must be one of: ' + ', '.join(hxrbac.names().values()))
    return v


def validate_ad(d, old):
    """Normalize Active Directory settings from the wizard. An empty password keeps the saved one."""
    servers = d.get('servers')
    if isinstance(servers, str):
        servers = [x for x in re.split(r'[\s,]+', servers) if x]
    if not isinstance(servers, list) or not 1 <= len(servers) <= 4:
        raise ValueError('Enter 1 to 4 domain controllers')
    norm = []
    for s in servers:
        s = str(s).strip()
        if '://' not in s:
            s = 'ldaps://' + s
        hxldap.parse_url(s)
        norm.append(s.lower().rstrip('/'))
    base = str(d.get('base_dn', '')).strip()
    if not re.fullmatch(r'(?i)(?:[a-z]+=[^,=]+,)*dc=[^,=]+(?:,dc=[^,=]+)*', base) or len(base) > 400:
        raise ValueError('Base DN looks like DC=example,DC=com (or OU=Staff,DC=example,DC=com)')
    user = str(d.get('bind_user', '')).strip()
    if not 3 <= len(user) <= 256 or not ('@' in user or '=' in user or '\\' in user):
        raise ValueError('Service account: use its user principal name, such as svc-hxrmm@example.com')
    # HX SECURITY REVIEW 1.2.0: the saved password is kept only for the same account on the same domain controllers.
    same = set(norm) <= set(old.get('servers') or []) and user.lower() == str(old.get('bind_user', '')).lower()
    pw = d.get('bind_password') or (old.get('bind_password', '') if same else '')
    if not isinstance(pw, str) or not 1 <= len(pw) <= 256:
        raise ValueError('Enter the service account password')
    ca = str(d.get('ca_pem') or old.get('ca_pem', '') or '').strip()
    if ca:
        if not ca.startswith('-----BEGIN CERTIFICATE-----') or len(ca) > 16000:
            raise ValueError('The CA certificate must be in PEM format (Base-64 encoded X.509, starts with -----BEGIN CERTIFICATE-----)')
        hxldap.tls_context(ca_pem=ca + '\n')
        ca += '\n'
    pin = str(d.get('pin', old.get('pin', '')) or '').replace(':', '').upper()
    if pin and not re.fullmatch(r'[0-9A-F]{64}', pin):
        raise ValueError('Invalid certificate fingerprint')
    groups = []
    for g in d.get('groups') or []:
        dn = str(g.get('dn', '')).strip()
        if not dn or '=' not in dn or len(dn) > 512:
            raise ValueError('Each group needs its distinguished name (use Find)')
        groups.append({'dn': dn, 'name': str(g.get('name', '') or dn.split(',')[0].split('=', 1)[-1])[:120], 'role': _role(g.get('role'))})
    if len(groups) > 20:
        raise ValueError('Up to 20 groups')
    return {'enabled': bool(d.get('enabled', old.get('enabled', False))), 'servers': norm, 'base_dn': base,
            'bind_user': user, 'bind_password': pw, 'ca_pem': ca, 'pin': pin, 'groups': groups}


def validate_entra(d, old):
    tenant = str(d.get('tenant_id', '')).strip().lower()
    client = str(d.get('client_id', '')).strip().lower()
    if not GUID.fullmatch(tenant):
        raise ValueError('Directory (tenant) ID is a GUID such as 00000000-0000-0000-0000-000000000000')
    if not GUID.fullmatch(client):
        raise ValueError('Application (client) ID is a GUID such as 00000000-0000-0000-0000-000000000000')
    secret = d.get('client_secret') or old.get('client_secret', '')
    if not isinstance(secret, str) or not 8 <= len(secret) <= 256 or not secret.isprintable():
        raise ValueError('Enter the client secret Value (not the Secret ID)')
    if GUID.fullmatch(secret.strip().lower()):
        raise ValueError('That looks like the Secret ID. Copy the secret Value instead')
    exp = str(d.get('secret_expires', '') or '').strip()[:10]
    if exp:
        try:
            datetime.date.fromisoformat(exp)
        except ValueError:
            raise ValueError('Secret expiry date: use YYYY-MM-DD')
    groups = []
    for g in d.get('groups') or []:
        gid = str(g.get('id', '')).strip()
        if not gid or len(gid) > 120 or not gid.isprintable():
            raise ValueError('Each mapping needs a group object ID or an app role value')
        groups.append({'id': gid.lower() if GUID.fullmatch(gid.lower()) else gid, 'name': str(g.get('name', '') or gid)[:120], 'role': _role(g.get('role'))})
    if len(groups) > 20:
        raise ValueError('Up to 20 groups')
    return {'enabled': bool(d.get('enabled', old.get('enabled', False))), 'tenant_id': tenant, 'client_id': client,
            'client_secret': secret.strip(), 'secret_expires': exp, 'groups': groups}


def best(roles):
    return hxrbac.best(roles)


def local_name(raw, taken=()):
    """HyperX RMM account name for a directory user: lower case, letters/digits/.-_, starts with a letter."""
    n = re.sub(r'[^a-z0-9_.-]', '', str(raw).lower())
    n = re.sub(r'^[^a-z]+', '', n)[:32]
    if len(n) < 2:
        raise Denied('This account name cannot be used in HyperX RMM. Ask an administrator to check the account.')
    return n


def cert_info_der(der):
    if not der:
        return None
    try:
        out = subprocess.run(['/usr/bin/openssl', 'x509', '-inform', 'DER', '-noout', '-subject', '-issuer', '-enddate'],
                             input=der, capture_output=True, timeout=10, check=True).stdout.decode('utf-8', 'replace')
    except (OSError, subprocess.SubprocessError):
        out = ''
    f = dict(line.split('=', 1) for line in out.splitlines() if '=' in line)
    return {'sha256': hashlib.sha256(der).hexdigest().upper(), 'subject': f.get('subject', '').strip(),
            'issuer': f.get('issuer', '').strip(), 'expires': f.get('notAfter', '').strip()}


def cert_info_pem(pem):
    try:
        import ssl
        return cert_info_der(ssl.PEM_cert_to_DER_cert(pem.strip()))
    except ValueError:
        return None


# ---- Active Directory ---------------------------------------------------------------------------------------------

def ad_connect(ad, bind=True):
    """Connect to the first domain controller that answers and bind as the service account."""
    errors = []
    for url in ad['servers']:
        try:
            c = hxldap.Connection(url, ca_pem=ad.get('ca_pem', ''), pin=ad.get('pin', ''), timeout=TIMEOUT)
        except hxldap.UntrustedCertificate:
            raise
        except hxldap.Error as e:
            errors.append(str(e))
            continue
        try:
            if bind:
                c.bind(ad['bind_user'], ad['bind_password'])
            return c
        except hxldap.ResultError as e:
            c.close()
            if e.code == 49:
                raise hxldap.Error('The service account name or password is wrong (or the account is locked or expired)')
            raise
        except BaseException:
            c.close()
            raise
    raise hxldap.Error('No domain controller answered: ' + '; '.join(errors))


def _user_filter(username):
    u = str(username).strip()
    if not 1 <= len(u) <= 256 or any(ord(ch) < 32 for ch in u):
        raise BadCredentials()
    if '\\' in u:
        who = ('eq', 'sAMAccountName', u.split('\\', 1)[1])
    elif '@' in u:
        who = ('eq', 'userPrincipalName', u)
    else:
        who = ('eq', 'sAMAccountName', u)
    return ('and', [('eq', 'objectClass', 'user'), ('not', ('eq', 'objectClass', 'computer')), who])


ATTRS = ['sAMAccountName', 'userPrincipalName', 'displayName', 'mail', 'objectGUID', 'userAccountControl']


def _find_user(c, ad, username):
    rows = c.search(ad['base_dn'], _user_filter(username), ATTRS, limit=2)
    if len(rows) != 1:
        return None
    dn, a = rows[0]
    return {'dn': dn, 'external': hxldap.guid((a.get('objectguid') or [b''])[0]), 'sam': hxldap.text(a, 'sAMAccountName'),
            'upn': hxldap.text(a, 'userPrincipalName'), 'display': hxldap.text(a, 'displayName')[:120],
            'email': hxldap.text(a, 'mail')[:200], 'disabled': bool(int(hxldap.text(a, 'userAccountControl') or 0) & 2)}


def _ad_role(c, ad, dn):
    hits = []
    for g in ad['groups']:
        if c.search(dn, ('ext', hxldap.IN_CHAIN, 'memberOf', g['dn']), ['cn'], scope=0):
            hits.append(g)
    return best([g['role'] for g in hits]), [g['name'] for g in hits]


AD_REASONS = {'532': 'Your Windows password has expired. Change it in Windows first, then sign in again.',
              '773': 'You must change your Windows password before you can sign in. Change it in Windows first.',
              '775': 'Your Windows account is locked. Wait, or ask an administrator to unlock it.',
              '701': 'Your Windows account has expired.', '533': 'Your Windows account is disabled.'}


def ad_login(ad, username, password):
    """Check a password against Active Directory. Returns the user with the role from the mapped groups."""
    if not ad.get('enabled'):
        raise BadCredentials()
    if not isinstance(password, str) or not 1 <= len(password) <= 256:
        raise BadCredentials()
    with ad_connect(ad) as c:
        u = _find_user(c, ad, username)
        if not u or u['disabled']:
            raise BadCredentials()
        try:
            c.bind(u['dn'], password)
        except hxldap.ResultError as e:
            if e.code == 49:
                m = re.search(r'data ([0-9a-f]{3})', e.diagnostic)
                if m and m.group(1) in AD_REASONS:
                    raise Denied(AD_REASONS[m.group(1)])
                raise BadCredentials()
            raise
        c.bind(ad['bind_user'], ad['bind_password'])
        u['role'], u['groups'] = _ad_role(c, ad, u['dn'])
    if not u['role']:
        e = Denied('Your account is not in a HyperX RMM group. Ask an administrator to add you.')
        e.external = u['external']
        raise e
    return u


def ad_check_user(ad, username):
    """For the wizard: would this user be allowed in, and with which role? (No password involved.)"""
    with ad_connect(ad) as c:
        u = _find_user(c, ad, username)
        if not u:
            return {'found': False}
        u['role'], u['groups'] = _ad_role(c, ad, u['dn'])
    return {'found': True, 'dn': u['dn'], 'name': u['sam'], 'display': u['display'], 'disabled': u['disabled'],
            'role': u['role'], 'groups': u['groups']}


def ad_find_group(ad, name):
    name = str(name).strip()
    if not 1 <= len(name) <= 256:
        raise ValueError('Enter a group name')
    with ad_connect(ad) as c:
        if '=' in name:
            rows = c.search(name, ('eq', 'objectClass', 'group'), ['cn'], scope=0)
        else:
            rows = c.search(ad['base_dn'], ('and', [('eq', 'objectClass', 'group'), ('or', [('eq', 'cn', name), ('eq', 'sAMAccountName', name)])]), ['cn'], limit=10)
    return [{'dn': dn, 'name': hxldap.text(a, 'cn') or dn} for dn, a in rows]


def ad_test(ad):
    """Connection test for the wizard: TLS, service account, base DN. Returns details or the certificate to trust."""
    try:
        with ad_connect(ad) as c:
            base = c.search(ad['base_dn'], ('present', 'objectClass'), ['distinguishedName'], scope=0)
            cert = cert_info_der(c.certificate)
            server = '%s://%s:%d' % (c.scheme, c.host, c.port)
    except hxldap.UntrustedCertificate as e:
        return {'ok': False, 'untrusted': cert_info_der(e.der), 'error': str(e)}
    except hxldap.ResultError as e:
        if e.code == 32:
            return {'ok': False, 'error': 'The base DN %s was not found. Use the domain, such as DC=example,DC=com.' % ad['base_dn']}
        return {'ok': False, 'error': str(e)}
    except hxldap.Error as e:
        return {'ok': False, 'error': str(e)}
    return {'ok': bool(base), 'server': server, 'certificate': cert,
            'error': None if base else 'The base DN %s was not found.' % ad['base_dn']}


# ---- Microsoft Entra ID (OpenID Connect, authorization code flow with PKCE) ----------------------------------------

def _post(url, form):
    req = urllib.request.Request(url, data=urllib.parse.urlencode(form).encode(), method='POST',
                                 headers={'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read(1024 * 1024))
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read(65536))
        except ValueError:
            body = {}
        desc = str(body.get('error_description') or body.get('error') or e.reason).split('\r\n')[0][:300]
        raise Denied('Microsoft refused the request: ' + desc)
    except (OSError, ValueError) as e:
        raise Denied('Cannot reach login.microsoftonline.com from the RMM server: %s' % e)


def _get(url):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={'Accept': 'application/json'}), timeout=15) as r:
            return json.loads(r.read(1024 * 1024))
    except urllib.error.HTTPError as e:
        raise Denied('Microsoft answered %d for %s' % (e.code, url))
    except (OSError, ValueError) as e:
        raise Denied('Cannot reach login.microsoftonline.com from the RMM server: %s' % e)


def issuer(entra):
    return '%s/%s/v2.0' % (LOGIN, entra['tenant_id'])


def entra_test(entra):
    """Tenant exists, and the client ID and secret are accepted (client credentials token, no API permissions needed)."""
    try:
        meta = _get(issuer(entra) + '/.well-known/openid-configuration')
        if meta.get('issuer') != issuer(entra):
            return {'ok': False, 'error': 'That tenant ID was not found in Microsoft Entra ID'}
        _post('%s/%s/oauth2/v2.0/token' % (LOGIN, entra['tenant_id']), {
            'grant_type': 'client_credentials', 'client_id': entra['client_id'], 'client_secret': entra['client_secret'],
            'scope': 'https://graph.microsoft.com/.default'})
    except Denied as e:
        return {'ok': False, 'error': str(e)}
    return {'ok': True}


def pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    return verifier, challenge


def authorize_url(entra, redirect, state, nonce, challenge):
    q = {'client_id': entra['client_id'], 'response_type': 'code', 'redirect_uri': redirect, 'response_mode': 'query',
         'scope': 'openid profile email', 'state': state, 'nonce': nonce, 'code_challenge': challenge,
         'code_challenge_method': 'S256', 'prompt': 'select_account'}
    return '%s/%s/oauth2/v2.0/authorize?%s' % (LOGIN, entra['tenant_id'], urllib.parse.urlencode(q))


def _b64(part):
    return base64.urlsafe_b64decode(part + '=' * (-len(part) % 4))


def check_claims(entra, token, nonce, now=None):
    """Validate the ID token's claims. The token comes straight from Microsoft's token endpoint over verified TLS,
    so (OpenID Connect Core 3.1.3.7, step 6) TLS server validation stands in for the signature check."""
    try:
        h, p, _ = token.split('.')
        header, claims = json.loads(_b64(h)), json.loads(_b64(p))
    except (ValueError, AttributeError):
        raise Denied('Microsoft returned an unreadable sign-in token')
    now = time.time() if now is None else now
    if not isinstance(claims, dict) or not isinstance(header, dict):
        raise Denied('Microsoft returned an unreadable sign-in token')
    if claims.get('iss') != issuer(entra) or claims.get('tid') != entra['tenant_id']:
        raise Denied('The sign-in came from a different Microsoft Entra tenant')
    aud = claims.get('aud')
    if aud != entra['client_id'] and not (isinstance(aud, list) and entra['client_id'] in aud):
        raise Denied('The sign-in token was issued for a different application')
    if not isinstance(claims.get('exp'), (int, float)) or claims['exp'] < now - 300:
        raise Denied('The sign-in token has expired. Try again.')
    if isinstance(claims.get('nbf'), (int, float)) and claims['nbf'] > now + 300:
        raise Denied('The sign-in token is not valid yet. Check the RMM server clock.')
    if not isinstance(nonce, str) or not secrets.compare_digest(str(claims.get('nonce', '')), nonce):
        raise Denied('The sign-in could not be matched to this browser. Try again.')
    if not isinstance(claims.get('oid'), str) or not GUID.fullmatch(claims['oid']):
        raise Denied('The sign-in token has no user ID')
    return claims


def entra_role(entra, claims):
    """Role from the groups claim (object IDs) and app roles claim. Returns (role, matched names)."""
    names = claims.get('_claim_names')
    if isinstance(names, dict) and 'groups' in names:
        raise Denied('Your account is in too many groups for Microsoft to list them in the sign-in. Ask an administrator '
                     'to map an app role instead of a group (see the Entra ID setup, step 3).')
    have = {str(x).lower() for x in (claims.get('groups') or []) if isinstance(x, str)}
    have |= {str(x) for x in (claims.get('roles') or []) if isinstance(x, str)}
    hits = [g for g in entra['groups'] if g['id'] in have]
    return best([g['role'] for g in hits]), [g['name'] for g in hits]


def entra_redeem(entra, code, redirect, verifier, nonce):
    if not isinstance(code, str) or not 10 <= len(code) <= 4096:
        raise Denied('Microsoft did not return a sign-in code')
    tok = _post('%s/%s/oauth2/v2.0/token' % (LOGIN, entra['tenant_id']), {
        'grant_type': 'authorization_code', 'client_id': entra['client_id'], 'client_secret': entra['client_secret'],
        'code': code, 'redirect_uri': redirect, 'code_verifier': verifier, 'scope': 'openid profile email'})
    claims = check_claims(entra, tok.get('id_token'), nonce)
    role, groups = entra_role(entra, claims)
    upn = str(claims.get('preferred_username') or claims.get('email') or '')
    if not role:
        e = Denied('Your Microsoft account (%s) is not in a HyperX RMM group. Ask an administrator to add you.' % upn[:120])
        e.external = claims['oid']
        raise e
    return {'external': claims['oid'], 'upn': upn[:200], 'display': str(claims.get('name', ''))[:120],
            'email': str(claims.get('email', '') or '')[:200], 'role': role, 'groups': groups,
            'sam': upn.split('@')[0] if upn else str(claims.get('name', ''))}


# ---- Command line -------------------------------------------------------------------------------------------------

def main(argv):
    if len(argv) >= 1 and argv[0] == 'status':
        cfg = load()
        for k, label in (('ad', 'Active Directory'), ('entra', 'Entra ID')):
            v = cfg[k]
            print('%s: %s' % (label, 'on' if v['enabled'] else 'off'))
            if k == 'ad' and v['servers']:
                print('  servers: %s\n  base DN: %s\n  service account: %s' % (', '.join(v['servers']), v['base_dn'], v['bind_user']))
            if k == 'entra' and v['tenant_id']:
                print('  tenant: %s\n  client: %s\n  secret expires: %s' % (v['tenant_id'], v['client_id'], v['secret_expires'] or 'not recorded'))
            for g in v['groups']:
                print('  %s -> %s' % (g['name'], hxrbac.names().get(g['role'], g['role'])))
        return 0
    if len(argv) == 2 and argv[0] == 'disable' and argv[1] in ('ad', 'entra'):
        cfg = load()
        cfg[argv[1]]['enabled'] = False
        save(cfg)
        print('Turned off. Local accounts keep working; directory sign-ins stop now.')
        return 0
    if len(argv) == 2 and argv[0] == 'check-ad':
        r = ad_check_user(load()['ad'], argv[1])
        print(json.dumps(r, indent=2))
        return 0
    print(__doc__.split('Command line')[1].split('\n', 1)[1], file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
