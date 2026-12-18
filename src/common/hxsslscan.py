"""HX SSL AUTOMATION 1.0.0: SSL/TLS scans of network endpoints, run by the HyperX RMM server.

A scan target is a host name, an IP address or a range (CIDR, up to 1024 addresses) with up to 16 ports. For every
address and port that answers TLS it records the certificate, whether it is trusted and matches the name, which TLS
versions are accepted and the cipher, and the problems found:

  critical  expired, expires within the critical days, the name does not match, no TLS 1.2 or 1.3, weak cipher
            (RC4, 3DES, NULL, EXPORT), weak key or SHA-1 signature
  warning   expires within the warning days, TLS 1.0 or 1.1 still accepted, self-signed or not publicly trusted,
            incomplete chain (the server does not send its intermediate certificate)

Old protocol versions are tested with this server's OpenSSL at security level 0; a version this server's OpenSSL
cannot speak at all is reported as not tested, never as refused. Nothing is changed on the scanned hosts.
"""
import concurrent.futures, ipaddress, re, socket, ssl
import hxcerts

MARK = 'HX SSL AUTOMATION 1.0.0'
Error = hxcerts.Error
need = hxcerts.need
MAX_ADDRESSES = 1024
VERSIONS = (('TLSv1', 'TLSv1'), ('TLSv1.1', 'TLSv1_1'), ('TLSv1.2', 'TLSv1_2'), ('TLSv1.3', 'TLSv1_3'))
WEAK_CIPHER = re.compile(r'RC4|3DES|DES-CBC|NULL|EXPORT|anon', re.I)


def target_of(v):
    need(isinstance(v, str) and v.strip(), 'Enter a host name, an IP address or a range such as 192.0.2.0/24')
    v = v.strip().lower().rstrip('.')
    if '/' in v:
        try:
            net = ipaddress.ip_network(v, strict=False)
        except ValueError:
            raise Error('Enter a range such as 192.0.2.0/24')
        need(net.num_addresses <= MAX_ADDRESSES, 'A range can have at most %d addresses (/22)' % MAX_ADDRESSES)
        return str(net)
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        return hxcerts.domain_of(v, public=False)


def ports_of(v):
    if isinstance(v, int):
        v = [v]
    if isinstance(v, str):
        v = [x for x in re.split(r'[\s,;]+', v) if x]
    need(isinstance(v, list) and v, 'Enter at least one port')
    out = []
    for p in v:
        try:
            p = int(p)
        except (TypeError, ValueError):
            raise Error('A port is a number from 1 to 65535')
        need(1 <= p <= 65535, 'A port is a number from 1 to 65535')
        if p not in out:
            out.append(p)
    need(len(out) <= 16, 'At most 16 ports')
    return sorted(out)


def expand(target):
    if '/' in target:
        net = ipaddress.ip_network(target)
        hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
        return [str(h) for h in hosts]
    return [target]


def _is_ip(v):
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _handshake(host, port, ctx, sni, timeout):
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        s = ctx.wrap_socket(raw, server_hostname=sni)
    except BaseException:
        raw.close()
        raise
    return s


def _loose(minv=None, maxv=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers('ALL:@SECLEVEL=0')
    except ssl.SSLError:
        pass
    if minv:
        ctx.minimum_version = minv
    if maxv:
        ctx.maximum_version = maxv
    return ctx


def scan_one(host, port, sni='', timeout=4.0, trust_pem=''):
    """What one address and port serve, or None when nothing answers TLS there."""
    name = sni or (None if _is_ip(host) else host)
    try:
        s = _handshake(host, port, _loose(), name, timeout)
    except (OSError, ssl.SSLError, ValueError):
        return None
    try:
        der = s.getpeercert(True)
        try:
            chain = [c if isinstance(c, bytes) else c.public_bytes(ssl.Encoding.DER) for c in (s.get_unverified_chain() or [])]
        except (AttributeError, ValueError):
            chain = []
        version, cipher = s.version(), (s.cipher() or ('',))[0]
    finally:
        s.close()
    if not der:
        return None
    out = {'host': host, 'port': port, 'sni': name or '', 'pem': hxcerts.der_to_pem(der), 'chain_length': len(chain), 'version': version, 'cipher': cipher}
    # Trust and name, the way a client would check them
    ctx = ssl.create_default_context()
    if trust_pem:
        ctx.load_verify_locations(cadata=trust_pem)
    ctx.check_hostname = False
    try:
        _handshake(host, port, ctx, name, timeout).close()
        out['trusted'], out['trust_error'] = True, ''
    except ssl.SSLCertVerificationError as e:
        out['trusted'], out['trust_error'] = False, (e.verify_message or str(e))[:200]
    except (OSError, ssl.SSLError, ValueError):
        out['trusted'], out['trust_error'] = None, ''
    out['name_ok'] = None
    if name:
        try:
            info = hxcerts.parse(out['pem'])
            out['name_ok'] = _matches(name, info['names'])
        except hxcerts.Error:
            pass
    protos = {}
    for label, attr in VERSIONS:
        v = getattr(ssl.TLSVersion, attr, None)
        try:
            ctx = _loose(v, v)
        except (ValueError, ssl.SSLError):
            protos[label] = None
            continue
        try:
            _handshake(host, port, ctx, name, timeout).close()
            protos[label] = True
        except ssl.SSLError:
            protos[label] = False if _local_supports(v) else None
        except (OSError, ValueError):
            protos[label] = False
    out['protocols'] = protos
    return out


_LOCAL = {}


def _local_supports(v):
    """Can this server's OpenSSL speak this version at all? (Some builds have TLS 1.0 and 1.1 compiled out.)"""
    if v not in _LOCAL:
        try:
            ctx = _loose(v, v)
            _LOCAL[v] = bool(ctx.get_ciphers())
        except (ValueError, ssl.SSLError):
            _LOCAL[v] = False
    return _LOCAL[v]


def _matches(name, names):
    name = name.lower()
    for n in names:
        n = n.lower()
        if n == name:
            return True
        if n.startswith('*.') and '.' in name and name.split('.', 1)[1] == n[2:]:
            return True
    return False


def findings(r):
    """Problems a scan adds to those of the certificate itself (hxcerts.problems)."""
    p = []
    if r.get('name_ok') is False:
        p.append(('critical', 'Name %s is not in the certificate' % r['sni']))
    if r.get('trusted') is False:
        err = r.get('trust_error', '')
        if 'unable to get local issuer' in err and r.get('chain_length', 0) <= 1:
            p.append(('warning', 'Chain incomplete: the server does not send its intermediate certificate'))
        elif 'self' in err.lower():
            pass   # hxcerts.problems says "Self-signed"
        else:
            p.append(('warning', 'Not publicly trusted (%s)' % err[:80]))
    pr = r.get('protocols') or {}
    old = [k for k in ('TLSv1', 'TLSv1.1') if pr.get(k)]
    if old:
        p.append(('warning', 'Accepts %s' % ' and '.join(x.replace('TLSv', 'TLS ') for x in old)))
    if pr and not pr.get('TLSv1.2') and not pr.get('TLSv1.3'):
        p.append(('critical', 'Neither TLS 1.2 nor TLS 1.3'))
    if WEAK_CIPHER.search(r.get('cipher') or ''):
        p.append(('critical', 'Weak cipher %s' % r['cipher']))
    return p


def scan(endpoint, timeout=4.0, workers=32, one=scan_one):
    """[found] for hxcerts.record_found('scan', 'scan:<id>', ...): one entry per address and port that answers TLS."""
    pairs = [(h, p) for h in expand(endpoint['target']) for p in endpoint['ports']]
    out = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(workers, max(1, len(pairs)))) as ex:
        futs = {ex.submit(one, h, p, endpoint.get('sni') or '', timeout): (h, p) for h, p in pairs}
        for f in concurrent.futures.as_completed(futs):
            try:
                r = f.result()
            except Exception:
                r = None
            if not r:
                continue
            h, p = futs[f]
            out.append({'location': '%s:%d' % (h, p), 'usage': r['sni'] or h, 'kind': 'tls', 'pem': r['pem'], 'trusted': r.get('trusted'),
                        'problems': findings(r), 'tls': {k: r.get(k) for k in ('version', 'cipher', 'protocols', 'trust_error', 'name_ok', 'chain_length', 'sni')}})
    return sorted(out, key=lambda x: x['location'])
