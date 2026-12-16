#!/usr/bin/env python3
"""Generic OpenID Connect sign-in for HyperX RMM: authentik, Keycloak, Okta, Microsoft Entra ID or any other provider
that publishes /.well-known/openid-configuration. Standard library only.

Authorization code flow with PKCE and a confidential client (client ID + client secret). The ID token comes straight
from the provider's token endpoint over verified TLS; RS256/RS384/RS512 and HS256/HS384/HS512 signatures are also
checked against the provider's published keys (or the client secret). One claim (normally "groups") maps to a
HyperX RMM role:

    admin   Administrator: everything
    viewer  Read-only: sees every page, changes nothing

A person who is in no mapped group cannot sign in. Local accounts (password + authenticator app) always keep working,
so a local administrator is the break-glass account when the provider is unreachable.

Settings live in /etc/hyperx-rmm/identity/directory/oidc.json (owner hxops-identity, mode 0600).

Command line (as root on the RMM server):
    python3 /opt/hyperx-rmm/identity/hxoidc.py status
    python3 /opt/hyperx-rmm/identity/hxoidc.py test
    python3 /opt/hyperx-rmm/identity/hxoidc.py disable
    python3 /opt/hyperx-rmm/identity/hxoidc.py enable
    python3 /opt/hyperx-rmm/identity/hxoidc.py set --provider keycloak --issuer URL --client-id ID \\
        [--label NAME] [--scopes "openid profile email"] [--group-claim groups] [--username-claim preferred_username] \\
        [--ca-file FILE] [--require-mfa yes|no] [--map "GROUP=admin"]... [--enable]
        (the client secret is read from standard input, or kept when nothing is typed)
"""
import argparse, base64, getpass, hashlib, hmac, json, os, pathlib, re, secrets, ssl, sys, tempfile, time
import urllib.error, urllib.parse, urllib.request
import hxrbac  # HX RMM ROLES 1.0.0

PATH = pathlib.Path(os.environ.get('HXRMM_OIDC', '/etc/hyperx-rmm/identity/directory/oidc.json'))
ROLES = {'admin': 'Administrator', 'viewer': 'Read-only'}
RANK = {'viewer': 1, 'admin': 2}
CALLBACK = '/auth/sso/oidc/callback'
PROVIDERS = {'authentik': 'authentik', 'keycloak': 'Keycloak', 'okta': 'Okta', 'entra': 'Microsoft Entra ID', 'other': 'Other provider'}
DEFAULT_SCOPES = {'okta': 'openid profile email groups'}
DEFAULT = {'enabled': False, 'provider': 'other', 'label': '', 'issuer': '', 'client_id': '', 'client_secret': '',
           'scopes': 'openid profile email', 'group_claim': 'groups', 'username_claim': 'preferred_username',
           'ca_pem': '', 'require_mfa': False, 'groups': []}
MAX_BODY = 1024 * 1024
CACHE = 3600
SKEW = 300
# RFC 8176 authentication method references, by factor kind. A sign-in counts as multifactor when the provider says
# "mfa" or names methods of two different kinds.
AMR = {'pwd': 'know', 'pin': 'know', 'kba': 'know', 'otp': 'have', 'hwk': 'have', 'swk': 'have', 'sms': 'have',
       'tel': 'have', 'sc': 'have', 'pop': 'have', 'fpt': 'are', 'face': 'are', 'iris': 'are', 'retina': 'are', 'vbm': 'are'}
DIGEST_INFO = {'RS256': ('sha256', bytes.fromhex('3031300d060960864801650304020105000420')),
               'RS384': ('sha384', bytes.fromhex('3041300d060960864801650304020205000430')),
               'RS512': ('sha512', bytes.fromhex('3051300d060960864801650304020305000440'))}
HMAC = {'HS256': 'sha256', 'HS384': 'sha384', 'HS512': 'sha512'}
SCOPE = re.compile(r'[A-Za-z0-9_.:/-]{1,100}\Z')
CLAIM = re.compile(r'[A-Za-z0-9_.:/-]{1,120}\Z')
_meta, _keys = {}, {}


class Denied(Exception):
    """Sign-in refused, with a message safe to show on the sign-in page."""


# ---- Settings -----------------------------------------------------------------------------------------------------

def load():
    try:
        raw = json.loads(PATH.read_text())
    except (OSError, ValueError):
        raw = {}
    out = json.loads(json.dumps(DEFAULT))
    if isinstance(raw, dict):
        out.update({k: v for k, v in raw.items() if k in out})
    return out


def save(cfg):
    PATH.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=PATH.parent, prefix='.oidc-')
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


def label(cfg):
    return cfg.get('label') or (PROVIDERS.get(cfg.get('provider'), '') if cfg.get('provider') != 'other' else '') or 'single sign-on'


def public(cfg, ops_url=''):
    """Settings for the wizard: the secret replaced by has_client_secret, the CA by a summary."""
    out = {k: v for k, v in cfg.items() if k not in ('client_secret', 'ca_pem')}
    out['has_client_secret'] = bool(cfg.get('client_secret'))
    out['ca'] = _ca_summary(cfg['ca_pem']) if cfg.get('ca_pem') else None
    out['redirect_uri'] = ops_url + CALLBACK
    out['button'] = 'Sign in with ' + label(cfg)
    out['providers'] = PROVIDERS
    out['roles'] = hxrbac.names()
    return out


def _ca_summary(pem):
    try:
        der = ssl.PEM_cert_to_DER_cert(pem.strip())
    except ValueError:
        return None
    return {'sha256': hashlib.sha256(der).hexdigest().upper()}


def _role(v):
    if not hxrbac.known(v):   # HX RMM ROLES 1.0.0: a built-in or custom role
        raise ValueError('Role must be one of: ' + ', '.join(hxrbac.names().values()))
    return v


def validate(d, old):
    """Normalize the wizard's (or the command line's) settings. An empty secret or CA keeps the saved one."""
    provider = str(d.get('provider') or old.get('provider') or 'other')
    if provider not in PROVIDERS:
        raise ValueError('Unknown provider')
    issuer = str(d.get('issuer', '')).strip()
    u = urllib.parse.urlsplit(issuer)
    if u.scheme != 'https' or not u.hostname or u.query or u.fragment or u.username or len(issuer) > 400:
        raise ValueError('Issuer URL must start with https://, for example https://sso.example.com/application/o/hyperx-rmm/')
    client = str(d.get('client_id', '')).strip()
    if not 1 <= len(client) <= 256 or not client.isprintable() or ' ' in client:
        raise ValueError('Enter the client ID')
    # HX SECURITY REVIEW 1.2.0: the saved secret is kept only for the same provider and application, so it is never
    # sent to the token endpoint of a different issuer.
    same = issuer.rstrip('/') == str(old.get('issuer', '')).rstrip('/') and client == old.get('client_id')
    secret = d.get('client_secret') or (old.get('client_secret', '') if same else '')
    if not isinstance(secret, str) or not 8 <= len(secret.strip()) <= 512 or not secret.strip().isprintable():
        raise ValueError('Enter the client secret (8 to 512 characters)')
    scopes = str(d.get('scopes') or DEFAULT_SCOPES.get(provider, DEFAULT['scopes'])).split()
    if 'openid' not in scopes or len(scopes) > 12 or not all(SCOPE.fullmatch(s) for s in scopes):
        raise ValueError('Scopes are separated by spaces and must include openid')
    scopes = list(dict.fromkeys(scopes))
    gclaim = str(d.get('group_claim') or 'groups').strip()
    uclaim = str(d.get('username_claim') or 'preferred_username').strip()
    for c, what in ((gclaim, 'Group claim'), (uclaim, 'User name claim')):
        if not CLAIM.fullmatch(c):
            raise ValueError(what + ': letters, digits and . _ : / - only, such as groups or realm_access.roles')
    name = str(d.get('label', '') or '').strip()
    if len(name) > 40 or not name.isprintable():
        raise ValueError('Button name: up to 40 characters')
    ca = d.get('ca_pem')
    ca = str(old.get('ca_pem', '') if ca is None or ca == '' else ca).strip()
    if d.get('clear_ca'):
        ca = ''
    if ca:
        if not ca.startswith('-----BEGIN CERTIFICATE-----') or len(ca) > 16000:
            raise ValueError('The CA certificate must be in PEM format (starts with -----BEGIN CERTIFICATE-----)')
        try:
            ssl.create_default_context(cadata=ca + '\n')
        except (ssl.SSLError, ValueError):
            raise ValueError('The CA certificate could not be read')
        ca += '\n'
    groups = []
    for g in d.get('groups') or []:
        if not isinstance(g, dict):
            raise ValueError('Invalid group mapping')
        v = str(g.get('value', '')).strip()
        if not v or len(v) > 256 or not v.isprintable():
            raise ValueError('Each mapping needs the group name or ID exactly as the provider sends it')
        groups.append({'value': v, 'name': str(g.get('name', '') or v).strip()[:120], 'role': _role(g.get('role'))})
    if len(groups) > 20:
        raise ValueError('Up to 20 groups')
    return {'enabled': bool(d.get('enabled', old.get('enabled', False))), 'provider': provider, 'label': name,
            'issuer': issuer, 'client_id': client, 'client_secret': secret.strip(), 'scopes': ' '.join(scopes),
            'group_claim': gclaim, 'username_claim': uclaim, 'ca_pem': ca, 'require_mfa': bool(d.get('require_mfa')),
            'groups': groups}


# ---- HTTP ---------------------------------------------------------------------------------------------------------

def _ctx(cfg):
    c = ssl.create_default_context(cadata=cfg['ca_pem']) if cfg.get('ca_pem') else ssl.create_default_context()
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    return c


def _host(url):
    return urllib.parse.urlsplit(url).hostname or url


def _https(url, what):
    if not isinstance(url, str) or urllib.parse.urlsplit(url).scheme != 'https':
        raise Denied('The provider\'s %s is not an https:// address' % what)
    return url


def _read(req, cfg):
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ctx(cfg)) as r:
            body = r.read(MAX_BODY + 1)
            if len(body) > MAX_BODY:
                raise Denied('The provider sent too large an answer')
            return json.loads(body)
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read(65536))
        except ValueError:
            body = {}
        e.body = body if isinstance(body, dict) else {}
        raise
    except ssl.SSLCertVerificationError as e:
        raise Denied('The certificate of %s is not trusted (%s). Paste the CA certificate that issued it in the wizard.'
                     % (_host(req.full_url), e.verify_message or e))
    except urllib.error.URLError as e:
        if isinstance(e.reason, ssl.SSLCertVerificationError):
            raise Denied('The certificate of %s is not trusted (%s). Paste the CA certificate that issued it in the wizard.'
                         % (_host(req.full_url), e.reason.verify_message or e.reason))
        raise Denied('Cannot reach %s from the RMM server: %s' % (_host(req.full_url), e.reason))
    except (OSError, ValueError) as e:
        raise Denied('Cannot reach %s from the RMM server: %s' % (_host(req.full_url), e))


def _get(url, cfg, token=None):
    h = {'Accept': 'application/json'}
    if token:
        h['Authorization'] = 'Bearer ' + token
    try:
        return _read(urllib.request.Request(url, headers=h), cfg)
    except urllib.error.HTTPError as e:
        raise Denied('%s answered %d for %s' % (_host(url), e.code, urllib.parse.urlsplit(url).path))


def _token(meta, cfg, form):
    """POST to the token endpoint with the client credentials (HTTP Basic unless the provider supports only POST)."""
    form = dict(form)
    h = {'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json'}
    methods = meta.get('token_endpoint_auth_methods_supported') or ['client_secret_basic']
    if 'client_secret_basic' in methods:
        q = urllib.parse.quote
        h['Authorization'] = 'Basic ' + base64.b64encode(('%s:%s' % (q(cfg['client_id'], safe=''), q(cfg['client_secret'], safe=''))).encode()).decode()
    else:
        form.update(client_id=cfg['client_id'], client_secret=cfg['client_secret'])
    req = urllib.request.Request(_https(meta['token_endpoint'], 'token endpoint'), data=urllib.parse.urlencode(form).encode(),
                                 method='POST', headers=h)
    try:
        return _read(req, cfg)
    except urllib.error.HTTPError as e:
        desc = str(e.body.get('error_description') or e.body.get('error') or e.reason).split('\r\n')[0][:300]
        err = Denied('The provider refused the request: ' + desc)
        err.code, err.error = e.code, str(e.body.get('error', ''))
        raise err


# ---- Discovery and keys -------------------------------------------------------------------------------------------

def discover(cfg, fresh=False):
    """The provider's metadata. The issuer it states must be the configured one (a trailing slash aside)."""
    iss = cfg['issuer']
    hit = _meta.get((iss, cfg.get('ca_pem', '')))
    if hit and not fresh and time.monotonic() - hit[0] < CACHE:
        return hit[1]
    meta = _get(iss.rstrip('/') + '/.well-known/openid-configuration', cfg)
    if not isinstance(meta, dict) or not isinstance(meta.get('issuer'), str):
        raise Denied('%s has no OpenID Connect configuration' % _host(iss))
    if meta['issuer'].rstrip('/') != iss.rstrip('/'):
        raise Denied('The provider calls itself %s, not %s. Use its exact issuer URL.' % (meta['issuer'][:200], iss[:200]))
    for k in ('authorization_endpoint', 'token_endpoint'):
        _https(meta.get(k), k.replace('_', ' '))
    if 'code' not in (meta.get('response_types_supported') or ['code']):
        raise Denied('The provider does not support the authorization code flow')
    _meta[(iss, cfg.get('ca_pem', ''))] = (time.monotonic(), meta)
    return meta


def _jwks(meta, cfg, kid, fresh=False):
    url = _https(meta.get('jwks_uri'), 'key list')
    hit = _keys.get(url)
    if hit and not fresh and time.monotonic() - hit[0] < CACHE:
        keys = hit[1]
    else:
        d = _get(url, cfg)
        keys = [k for k in (d.get('keys') if isinstance(d, dict) else None) or [] if isinstance(k, dict)]
        _keys[url] = (time.monotonic(), keys)
    found = [k for k in keys if k.get('kty') == 'RSA' and (kid is None or k.get('kid') == kid) and k.get('use', 'sig') == 'sig']
    if not found and not fresh and (not hit or time.monotonic() - hit[0] > 60):
        return _jwks(meta, cfg, kid, fresh=True)  # the provider rotated its keys
    return found


def _b64(part):
    return base64.urlsafe_b64decode(part + '=' * (-len(part) % 4))


def _int(part):
    return int.from_bytes(_b64(part), 'big')


def rsa_verify(key, alg, signed, sig):
    """RSASSA-PKCS1-v1_5 (RFC 8017 8.2.2) with the JWK's modulus and exponent."""
    name, info = DIGEST_INFO[alg]
    try:
        n, e = _int(key['n']), _int(key['e'])
    except (KeyError, ValueError, TypeError):
        return False
    k = (n.bit_length() + 7) // 8
    if n.bit_length() < 2048 or len(sig) != k:
        return False
    s = int.from_bytes(sig, 'big')
    if s >= n:
        return False
    t = info + hashlib.new(name, signed).digest()
    want = b'\x00\x01' + b'\xff' * (k - len(t) - 3) + b'\x00' + t
    return hmac.compare_digest(pow(s, e, n).to_bytes(k, 'big'), want)


def verify_signature(token, cfg, meta):
    try:
        h, p, s = token.split('.')
        header, sig = json.loads(_b64(h)), _b64(s)
    except (ValueError, AttributeError):
        raise Denied('The provider returned an unreadable sign-in token')
    alg = header.get('alg') if isinstance(header, dict) else None
    signed = (h + '.' + p).encode()
    if alg in DIGEST_INFO:
        keys = _jwks(meta, cfg, header.get('kid'))
        if not any(rsa_verify(k, alg, signed, sig) for k in keys):
            raise Denied('The sign-in token\'s signature does not match the provider\'s keys')
        return 'checked'
    if alg in HMAC:
        if not hmac.compare_digest(hmac.new(cfg['client_secret'].encode(), signed, HMAC[alg]).digest(), sig):
            raise Denied('The sign-in token\'s signature does not match the client secret')
        return 'checked'
    if not isinstance(alg, str) or alg.lower() == 'none' or not alg:
        raise Denied('The provider sent an unsigned sign-in token')
    # ES*/PS*/EdDSA: the token came straight from the token endpoint over verified TLS, which OpenID Connect Core
    # 3.1.3.7 step 6 accepts in place of the signature check.
    return 'tls'


# ---- Sign-in ------------------------------------------------------------------------------------------------------

def pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    return verifier, challenge


def authorize_url(cfg, meta, redirect, state, nonce, challenge):
    q = {'client_id': cfg['client_id'], 'response_type': 'code', 'redirect_uri': redirect, 'scope': cfg['scopes'],
         'state': state, 'nonce': nonce, 'code_challenge': challenge, 'code_challenge_method': 'S256'}
    url = meta['authorization_endpoint']
    return url + ('&' if '?' in url else '?') + urllib.parse.urlencode(q)


def check_claims(cfg, meta, token, nonce, now=None):
    try:
        _, p, _ = token.split('.')
        claims = json.loads(_b64(p))
    except (ValueError, AttributeError):
        raise Denied('The provider returned an unreadable sign-in token')
    if not isinstance(claims, dict):
        raise Denied('The provider returned an unreadable sign-in token')
    now = time.time() if now is None else now
    if claims.get('iss') != meta['issuer']:
        raise Denied('The sign-in token came from a different issuer')
    aud = claims.get('aud')
    auds = aud if isinstance(aud, list) else [aud]
    if cfg['client_id'] not in auds:
        raise Denied('The sign-in token was issued for a different application')
    if len(auds) > 1 and claims.get('azp', cfg['client_id']) != cfg['client_id']:
        raise Denied('The sign-in token was issued for a different application')
    if not isinstance(claims.get('exp'), (int, float)) or claims['exp'] < now - SKEW:
        raise Denied('The sign-in token has expired. Try again.')
    for k in ('nbf', 'iat'):
        if isinstance(claims.get(k), (int, float)) and claims[k] > now + SKEW:
            raise Denied('The sign-in token is not valid yet. Check the RMM server clock.')
    if not isinstance(nonce, str) or not secrets.compare_digest(str(claims.get('nonce', '')), nonce):
        raise Denied('The sign-in could not be matched to this browser. Try again.')
    if not isinstance(claims.get('sub'), str) or not 1 <= len(claims['sub']) <= 255:
        raise Denied('The sign-in token has no user ID (sub)')
    return claims


def claim(claims, path):
    """A claim by name, or by a dotted path into nested objects (realm_access.roles)."""
    if path in claims:
        return claims[path]
    cur = claims
    for part in path.split('.'):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def values(v):
    if isinstance(v, str):
        return {v}
    if isinstance(v, list):
        return {str(x) for x in v if isinstance(x, (str, int))}
    return set()


def role_of(cfg, claims):
    """Role from the group claim. Keycloak full paths (/Group) also match a mapping without the slash."""
    have = values(claim(claims, cfg['group_claim']))
    have |= {x.lstrip('/') for x in have}
    lower = {x.lower() for x in have}
    hits = [g for g in cfg['groups'] if g['value'] in have or g['value'].lower() in lower]
    return hxrbac.best([g['role'] for g in hits]), [g['name'] for g in hits], sorted(have)[:50]


def multifactor(claims):
    amr = values(claims.get('amr'))
    return 'mfa' in amr or len({AMR[a] for a in amr if a in AMR}) >= 2


def redeem(cfg, code, redirect, verifier, nonce):
    if not isinstance(code, str) or not 4 <= len(code) <= 4096:
        raise Denied('The provider did not return a sign-in code')
    meta = discover(cfg)
    tok = _token(meta, cfg, {'grant_type': 'authorization_code', 'code': code, 'redirect_uri': redirect, 'code_verifier': verifier})
    idt = tok.get('id_token') if isinstance(tok, dict) else None
    if not isinstance(idt, str):
        raise Denied('The provider returned no ID token. Check that the scopes include openid.')
    verify_signature(idt, cfg, meta)
    claims = check_claims(cfg, meta, idt, nonce)
    names = claims.get('_claim_names')
    if claim(claims, cfg['group_claim']) is None and not (isinstance(names, dict) and cfg['group_claim'] in names) \
            and meta.get('userinfo_endpoint') and isinstance(tok.get('access_token'), str):
        info = _get(_https(meta['userinfo_endpoint'], 'user info endpoint'), cfg, tok['access_token'])
        if isinstance(info, dict) and info.get('sub') == claims['sub']:
            claims = dict(info, **claims)
    if isinstance(claims.get('_claim_names'), dict) and cfg['group_claim'] in claims['_claim_names']:
        raise Denied('Your account is in too many groups for the provider to list them in the sign-in. Ask an '
                     'administrator to map an app role or a smaller group claim instead.')
    user = str(claim(claims, cfg['username_claim']) or claims.get('preferred_username') or claims.get('email') or '')
    role, groups, _ = role_of(cfg, claims)
    external = hashlib.sha256(meta['issuer'].encode()).hexdigest()[:12] + ':' + claims['sub']
    if not role:
        e = Denied('Your account (%s) is not in a HyperX RMM group. Ask an administrator to add you.' % (user[:120] or claims['sub'][:60]))
        e.external = external
        raise e
    if cfg.get('require_mfa') and not multifactor(claims):
        raise Denied('HyperX RMM requires multifactor sign-in, and the provider did not report one (amr claim). '
                     'Sign in again with your second factor, or ask an administrator.')
    return {'external': external, 'upn': user[:200], 'display': str(claims.get('name', '') or '')[:120],
            'email': str(claims.get('email', '') or '')[:200], 'role': role, 'groups': groups,
            'sam': user.split('@')[0] if user else str(claims.get('name', '') or claims['sub'])}


def test(cfg):
    """Discovery, keys and the client credentials, without a person signing in. Nothing is changed at the provider."""
    try:
        meta = discover(cfg, fresh=True)
        notes = []
        if meta.get('jwks_uri'):
            _jwks(meta, cfg, None, fresh=True)
        if meta.get('code_challenge_methods_supported') and 'S256' not in meta['code_challenge_methods_supported']:
            return {'ok': False, 'error': 'The provider does not support PKCE (S256), which HyperX RMM requires'}
        missing = [s for s in cfg['scopes'].split() if meta.get('scopes_supported') and s not in meta['scopes_supported']]
        if missing:
            notes.append('The provider does not list the scope %s; it may ignore it.' % ', '.join(missing))
        # A client credentials request proves the client ID and secret. Most providers refuse the grant itself for an
        # interactive application (unauthorized_client): that still means the credentials were accepted.
        try:
            form = {'grant_type': 'client_credentials'}
            if cfg['issuer'].startswith('https://login.microsoftonline.com/'):
                form['scope'] = 'https://graph.microsoft.com/.default'  # Entra ID needs a resource scope here
            _token(meta, cfg, form)
        except Denied as e:
            if getattr(e, 'error', '') == 'invalid_client' or getattr(e, 'code', 0) == 401:
                return {'ok': False, 'error': 'The provider did not accept the client ID and secret: ' + str(e).split(': ', 1)[-1]}
    except Denied as e:
        return {'ok': False, 'error': str(e)}
    return {'ok': True, 'issuer': meta['issuer'], 'authorize': meta['authorization_endpoint'], 'notes': notes}


# ---- Command line -------------------------------------------------------------------------------------------------

def _status(cfg):
    print('OpenID Connect: %s' % ('on' if cfg['enabled'] else 'off'))
    if cfg['issuer']:
        print('  provider: %s\n  button: Sign in with %s\n  issuer: %s\n  client ID: %s\n  client secret: %s\n  scopes: %s'
              '\n  group claim: %s\n  user name claim: %s\n  own CA: %s\n  require multifactor (amr): %s' % (
                  PROVIDERS[cfg['provider']], label(cfg), cfg['issuer'], cfg['client_id'], 'saved' if cfg['client_secret'] else 'missing',
                  cfg['scopes'], cfg['group_claim'], cfg['username_claim'], 'yes' if cfg['ca_pem'] else 'no', 'yes' if cfg['require_mfa'] else 'no'))
    for g in cfg['groups']:
        print('  %s -> %s' % (g['value'], hxrbac.names().get(g['role'], g['role'])))


def main(argv):
    p = argparse.ArgumentParser(prog='hxoidc.py', description='OpenID Connect sign-in for HyperX RMM')
    sub = p.add_subparsers(dest='cmd')
    for c in ('status', 'test', 'disable', 'enable'):
        sub.add_parser(c)
    s = sub.add_parser('set')
    s.add_argument('--provider', choices=sorted(PROVIDERS))
    s.add_argument('--issuer', required=True)
    s.add_argument('--client-id', required=True)
    s.add_argument('--label')
    s.add_argument('--scopes')
    s.add_argument('--group-claim')
    s.add_argument('--username-claim')
    s.add_argument('--ca-file')
    s.add_argument('--require-mfa', choices=('yes', 'no'))
    s.add_argument('--map', action='append', default=[], metavar='GROUP=ROLE', help='ROLE is admin or viewer; repeat for each group')
    s.add_argument('--enable', action='store_true', help='turn sign-in on after a passing test')
    a = p.parse_args(argv)
    cfg = load()
    if a.cmd == 'status':
        _status(cfg)
        return 0
    if a.cmd == 'test':
        r = test(cfg)
        print('OK: %s' % r['issuer'] if r['ok'] else 'FAILED: %s' % r['error'])
        for n in r.get('notes', []):
            print('  ' + n)
        return 0 if r['ok'] else 1
    if a.cmd in ('disable', 'enable'):
        if a.cmd == 'enable' and not cfg['groups']:
            print('Map at least one group first (hxoidc.py set ... --map "GROUP=admin")', file=sys.stderr)
            return 1
        cfg['enabled'] = a.cmd == 'enable'
        save(cfg)
        print('Turned on.' if cfg['enabled'] else 'Turned off. Local accounts keep working; OpenID Connect sign-ins stop now.')
        return 0
    if a.cmd == 'set':
        secret = ''
        if sys.stdin.isatty():
            secret = getpass.getpass('Client secret (Enter keeps the saved one): ')
        else:
            secret = sys.stdin.readline().strip()
        groups = []
        for m in a.map:
            value, _, role = m.rpartition('=')
            groups.append({'value': value, 'name': value, 'role': role})
        form = {'provider': a.provider, 'issuer': a.issuer, 'client_id': a.client_id, 'client_secret': secret,
                'label': cfg['label'] if a.label is None else a.label, 'scopes': a.scopes or (cfg['scopes'] if cfg['issuer'] else None),
                'group_claim': a.group_claim or cfg['group_claim'], 'username_claim': a.username_claim or cfg['username_claim'],
                'ca_pem': pathlib.Path(a.ca_file).read_text() if a.ca_file else None,
                'require_mfa': cfg['require_mfa'] if a.require_mfa is None else a.require_mfa == 'yes',
                'groups': groups or cfg['groups'], 'enabled': False}
        try:
            new = validate(form, cfg)
        except ValueError as e:
            print(e, file=sys.stderr)
            return 1
        r = test(new)
        print('Test: %s' % ('OK' if r['ok'] else 'FAILED: ' + r['error']))
        for n in r.get('notes', []):
            print('  ' + n)
        if not r['ok']:
            print('Not saved.', file=sys.stderr)
            return 1
        new['enabled'] = bool(a.enable or cfg['enabled']) and bool(new['groups'])
        save(new)
        _status(new)
        if new['enabled']:
            print('Saved and turned on. Open HyperX RMM in a private window and click "Sign in with %s".' % label(new))
        else:
            print('Saved; sign-in stays off. Turn it on with: python3 %s enable' % pathlib.Path(__file__).resolve())
        return 0
    p.print_help(sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
