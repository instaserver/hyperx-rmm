"""HX SSL AUTOMATION 1.0.0: DNS providers for ACME DNS-01 validation, and a small TXT lookup.

DNS-01 proves control of a name by a TXT record at _acme-challenge.<name>. It works for wildcard names and for
servers that are not reachable from the internet. Providers:

  cloudflare    API token with Zone > DNS > Edit for the zone (the zone is found from the name)
  route53       Amazon Route 53: an IAM access key with route53:ChangeResourceRecordSets, route53:GetChange and
                route53:ListHostedZonesByName (the hosted zone is found from the name, or given)
  digitalocean  personal access token with write scope (the domain is found from the name)
  hetzner       Hetzner DNS in the Hetzner Console (Cloud API, api.hetzner.cloud): a project API token with Read &
                Write (the zone is found from the name). Zones still on the old dns.hetzner.com are not supported
  desec         deSEC (desec.io): an API token (the domain is found from the name with owns_qname)
  azure         Azure DNS: an app registration (tenant, client ID, client secret) with DNS Zone Contributor on the
                zone, plus the subscription and resource group (the zone is found from the name, or given)
  rfc2136       any DNS server that takes RFC 2136 dynamic updates signed with a TSIG key (BIND, Knot, PowerDNS,
                Technitium, Windows DNS with a TSIG-aware front end): server, zone, key name, algorithm and secret
  acmedns       acme-dns (github.com/joohoi/acme-dns): any DNS host. Each name gets a CNAME
                _acme-challenge.<name> -> <subdomain>.<acme-dns domain> once; the account is registered when the
                provider is added, or typed in
  manual        nothing is changed: the certificate waits, the page shows the TXT records to add, and issuing goes
                on when you select Continue (it checks the record first)

Secrets (tokens, keys, passwords) are returned separately by check_config and sealed by hxcerts. Every call that
changes DNS goes to the provider's HTTPS API with a 20-second timeout (RFC 2136: DNS over TCP to the server); the
record is removed again afterwards.
"""
import base64, datetime, hashlib, hmac, ipaddress, json, os, random, re, socket, struct, time, urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
import hxcerts

MARK = 'HX SSL AUTOMATION 1.0.0'
Error = hxcerts.Error
need = hxcerts.need
USER_AGENT = 'HyperX-RMM-DNS/1.0'
TIMEOUT = 20
CF = 'https://api.cloudflare.com/client/v4'
DO = 'https://api.digitalocean.com/v2'
HZ = 'https://api.hetzner.cloud/v1'
DESEC = 'https://desec.io/api/v1'
R53 = 'route53.amazonaws.com'
AZ = 'https://management.azure.com'
AZ_LOGIN = 'https://login.microsoftonline.com'
AZ_API = '2018-05-01'
GUID = re.compile(r'[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}')
TSIG_ALGS = {'hmac-sha256': hashlib.sha256, 'hmac-sha384': hashlib.sha384, 'hmac-sha512': hashlib.sha512}
RCODES = {1: 'FORMERR (the server could not read the update)', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP (the server does not take updates)',
          5: 'REFUSED (the key may not change this name)', 6: 'YXDOMAIN', 7: 'YXRRSET', 8: 'NXRRSET',
          9: 'NOTAUTH (the server is not authoritative for the zone, or the key is wrong)', 10: 'NOTZONE (the name is not in the zone)'}
TSIG_ERRORS = {16: 'BADSIG (wrong secret)', 17: 'BADKEY (unknown key name or algorithm)', 18: 'BADTIME (the clocks differ by more than five minutes)'}


def _token(v, what, lo=8, hi=400):
    need(isinstance(v, str) and lo <= len(v.strip()) <= hi and v.strip().isprintable() and ' ' not in v.strip(), 'Enter the ' + what)
    return v.strip()


def check_config(kind, d):
    """(config, secret) from the Add DNS provider form."""
    need(kind in hxcerts.DNS_KINDS, 'Choose a DNS provider')
    zone = (d.get('zone') or '').strip().lower().rstrip('.')
    if zone:
        zone = hxcerts.domain_of(zone)
    if kind == 'cloudflare':
        return {'zone': zone}, {'token': _token(d.get('token'), 'Cloudflare API token')}
    if kind == 'digitalocean':
        return {'zone': zone}, {'token': _token(d.get('token'), 'DigitalOcean access token')}
    if kind == 'hetzner':
        return {'zone': zone}, {'token': _token(d.get('token'), 'Hetzner Console API token')}
    if kind == 'desec':
        return {'zone': zone}, {'token': _token(d.get('token'), 'deSEC token')}
    if kind == 'route53':
        ak = _token(d.get('access_key'), 'AWS access key ID', 16, 128)
        need(re.fullmatch(r'[A-Z0-9]{16,128}', ak), 'An AWS access key ID uses capital letters and digits')
        hz = (d.get('hosted_zone') or '').strip()
        need(hz == '' or re.fullmatch(r'(/hostedzone/)?Z[A-Z0-9]{4,40}', hz), 'A hosted zone ID looks like Z0123456789ABCDEFGHIJ')
        return {'zone': zone, 'access_key': ak, 'hosted_zone': hz.split('/')[-1]}, {'secret_key': _token(d.get('secret_key'), 'AWS secret access key', 20, 128)}
    if kind == 'azure':
        ids = {k: str(d.get(k) or '').strip() for k in ('tenant', 'client_id', 'subscription')}
        need(GUID.fullmatch(ids['tenant']), 'Enter the Azure tenant ID (a GUID)')
        need(GUID.fullmatch(ids['client_id']), 'Enter the application (client) ID (a GUID)')
        need(GUID.fullmatch(ids['subscription']), 'Enter the subscription ID (a GUID)')
        rg = str(d.get('resource_group') or '').strip()
        need(re.fullmatch(r'[-\w.()]{1,90}', rg) and not rg.endswith('.'), 'Enter the resource group of the DNS zone')
        return dict(ids, resource_group=rg, zone=zone), {'client_secret': _token(d.get('client_secret'), 'client secret', 8, 200)}
    if kind == 'rfc2136':
        server = str(d.get('server') or '').strip().lower().rstrip('.')
        try:
            ipaddress.ip_address(server)
        except ValueError:
            need(re.fullmatch(r'[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*', server), 'Enter the DNS server (a name or an IP address)')
        try:
            port = int(d.get('port') or 53)
        except (TypeError, ValueError):
            port = 0
        need(1 <= port <= 65535, 'The port is a number from 1 to 65535')
        need(zone, 'Enter the zone the server takes updates for')
        key = str(d.get('key_name') or '').strip().lower().rstrip('.')
        need(re.fullmatch(r'[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_][a-z0-9_-]{0,62})*', key), 'Enter the TSIG key name, such as acme-update')
        alg = str(d.get('algorithm') or 'hmac-sha256').strip().lower()
        need(alg in TSIG_ALGS, 'The TSIG algorithm is hmac-sha256, hmac-sha384 or hmac-sha512')
        sec = _token(d.get('secret'), 'TSIG secret (base64)', 16, 200)
        try:
            need(len(base64.b64decode(sec, validate=True)) >= 16, 'The TSIG secret is too short')
        except (ValueError, TypeError):
            raise Error('The TSIG secret must be base64, as in the key file') from None
        return {'server': server, 'port': port, 'zone': zone, 'key_name': key, 'algorithm': alg}, {'secret': sec}
    if kind == 'acmedns':
        url = (d.get('url') or '').strip().rstrip('/')
        need(re.fullmatch(r'https://[A-Za-z0-9.-]+(:\d+)?(/[A-Za-z0-9._~/-]*)?', url), 'Enter the acme-dns server URL (https://...)')
        user, key, sub, full = (str(d.get(k) or '').strip() for k in ('username', 'password', 'subdomain', 'fulldomain'))
        if not user:
            reg = register_acmedns(url, d.get('_http'))
            user, key, sub, full = reg['username'], reg['password'], reg['subdomain'], reg['fulldomain']
        need(re.fullmatch(r'[A-Za-z0-9-]{8,64}', user) and re.fullmatch(r'[A-Za-z0-9_-]{8,128}', key), 'Enter the acme-dns user name and password')
        need(re.fullmatch(r'[A-Za-z0-9-]{8,64}', sub), 'Enter the acme-dns subdomain')
        full = hxcerts.domain_of(full) if full else ''
        return {'url': url, 'username': user, 'subdomain': sub, 'fulldomain': full}, {'password': key}
    return {}, {}


def _http(method, url, body=None, headers=None):
    req = urllib.request.Request(url, data=body, method=method, headers=dict({'User-Agent': USER_AGENT}, **(headers or {})))
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.status, r.read(1024 * 1024)
    except urllib.error.HTTPError as e:
        return e.code, e.read(65536)
    except (urllib.error.URLError, OSError) as e:
        raise Error('The DNS provider cannot be reached (%s)' % str(getattr(e, 'reason', e))[:200])


def register_acmedns(url, http=None):
    s, b = (http or _http)('POST', url + '/register', b'{}', {'Content-Type': 'application/json'})
    need(s in (200, 201), 'acme-dns refused to register an account (%d)' % s)
    try:
        d = json.loads(b)
    except ValueError:
        raise Error('Unexpected answer from acme-dns')
    need(all(isinstance(d.get(k), str) for k in ('username', 'password', 'subdomain', 'fulldomain')), 'Unexpected answer from acme-dns')
    return d


def _candidates(fqdn):
    labels = fqdn.rstrip('.').split('.')
    return ['.'.join(labels[i:]) for i in range(len(labels) - 1)]


class Provider:
    """set(fqdn, values) publishes TXT values at fqdn and returns what clear() needs to remove them again."""
    def __init__(self, p, http=None, dns=None):
        self.p, self.cfg, self.secret = p, p.get('config') or {}, p.get('secret') or {}
        self.http = http or _http
        self.dns = dns or _tcp_exchange

    def manual(self):
        return self.p['kind'] == 'manual'

    def json_call(self, method, url, body=None, headers=None, ok=(200, 201, 204)):
        data = None if body is None else json.dumps(body).encode()
        h = dict(headers or {})
        if data is not None:
            h['Content-Type'] = 'application/json'
        s, b = self.http(method, url, data, h)
        try:
            d = json.loads(b) if b else {}
        except ValueError:
            d = {}
        if s not in ok:
            msg = ''
            if isinstance(d, dict):
                errs = d.get('errors') or []
                msg = '; '.join(str(e.get('message', e)) for e in errs if isinstance(e, dict)) if isinstance(errs, list) else ''
                msg = msg or str(d.get('message') or d.get('error') or '')
            raise Error('%s answered %d%s' % (hxcerts.DNS_KINDS[self.p['kind']], s, (': ' + msg[:200]) if msg else ''))
        return d

    # --------------------------------------------------------------- Cloudflare
    def cf_zone(self, fqdn):
        auth = {'Authorization': 'Bearer ' + self.secret['token']}
        for name in ([self.cfg['zone']] if self.cfg.get('zone') else _candidates(fqdn)):
            d = self.json_call('GET', CF + '/zones?' + urllib.parse.urlencode({'name': name, 'status': 'active'}), headers=auth)
            if d.get('result'):
                return d['result'][0]['id'], name
        raise Error('Cloudflare has no zone for %s that this token can edit' % fqdn)

    # --------------------------------------------------------------- DigitalOcean
    def do_zone(self, fqdn):
        auth = {'Authorization': 'Bearer ' + self.secret['token']}
        for name in ([self.cfg['zone']] if self.cfg.get('zone') else _candidates(fqdn)):
            s, b = self.http('GET', DO + '/domains/' + urllib.parse.quote(name), None, auth)
            if s == 200:
                return name
            if s in (401, 403):
                raise Error('DigitalOcean refused the token (%d)' % s)
        raise Error('DigitalOcean has no domain for %s' % fqdn)

    # --------------------------------------------------------------- Hetzner (Console DNS, Cloud API)
    def hz_auth(self):
        return {'Authorization': 'Bearer ' + self.secret['token'], 'Accept': 'application/json'}

    def hz_zone(self, fqdn):
        for name in ([self.cfg['zone']] if self.cfg.get('zone') else _candidates(fqdn)):
            s, b = self.http('GET', HZ + '/zones/' + urllib.parse.quote(name), None, self.hz_auth())
            if s == 200:
                return name
            if s in (401, 403):
                raise Error('Hetzner refused the token (%d)' % s)
        raise Error('Hetzner has no zone for %s in this project (zones still on dns.hetzner.com must be moved to the Console first)' % fqdn)

    @staticmethod
    def rel(fqdn, zone):
        return fqdn[:-len(zone) - 1] if fqdn.endswith('.' + zone) else '@'

    def hz_rrset(self, zone, rel):
        return HZ + '/zones/%s/rrsets/%s/TXT' % (urllib.parse.quote(zone), urllib.parse.quote(rel, safe=''))

    # --------------------------------------------------------------- deSEC
    def desec_auth(self):
        return {'Authorization': 'Token ' + self.secret['token']}

    def desec_domain(self, fqdn):
        if self.cfg.get('zone'):
            d = self.json_call('GET', DESEC + '/domains/%s/' % urllib.parse.quote(self.cfg['zone']), headers=self.desec_auth())
        else:
            found = self.json_call('GET', DESEC + '/domains/?' + urllib.parse.urlencode({'owns_qname': fqdn}), headers=self.desec_auth())
            need(isinstance(found, list) and found, 'deSEC has no domain for %s in this account' % fqdn)
            d = found[0]
        return d['name'], max(int(d.get('minimum_ttl') or 3600), 60)

    # --------------------------------------------------------------- Azure DNS
    def az_auth(self):
        if not getattr(self, '_az_token', None):
            body = urllib.parse.urlencode({'grant_type': 'client_credentials', 'client_id': self.cfg['client_id'],
                                           'client_secret': self.secret['client_secret'], 'scope': AZ + '/.default'}).encode()
            s, b = self.http('POST', AZ_LOGIN + '/%s/oauth2/v2.0/token' % self.cfg['tenant'], body,
                             {'Content-Type': 'application/x-www-form-urlencoded'})
            try:
                d = json.loads(b or b'{}')
            except ValueError:
                d = {}
            if s != 200 or not d.get('access_token'):
                why = str(d.get('error_description') or d.get('error') or '').split('\r\n')[0][:200]
                raise Error('Microsoft Entra ID refused the app (%d)%s' % (s, (': ' + why) if why else ''))
            self._az_token = d['access_token']
        return {'Authorization': 'Bearer ' + self._az_token}

    def az_url(self, zone, rel=None):
        u = AZ + '/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Network/dnsZones/%s' % (
            self.cfg['subscription'], urllib.parse.quote(self.cfg['resource_group']), urllib.parse.quote(zone))
        if rel is not None:
            u += '/TXT/' + urllib.parse.quote(rel, safe='')
        return u + '?api-version=' + AZ_API

    def az_zone(self, fqdn):
        for name in ([self.cfg['zone']] if self.cfg.get('zone') else _candidates(fqdn)):
            s, b = self.http('GET', self.az_url(name), None, self.az_auth())
            if s == 200:
                return name
            if s in (401, 403):
                raise Error('Azure refused the app (%d): give it DNS Zone Contributor on the zone' % s)
        raise Error('Azure DNS has no zone for %s in resource group %s' % (fqdn, self.cfg['resource_group']))

    def az_get(self, zone, rel):
        s, b = self.http('GET', self.az_url(zone, rel), None, self.az_auth())
        if s == 404:
            return None, [], 60
        if s != 200:
            raise Error('Azure DNS answered %d' % s)
        d = json.loads(b)
        p = d.get('properties') or {}
        return d.get('etag'), [v for r in p.get('TXTRecords') or [] for v in [''.join(r.get('value') or [])]], int(p.get('TTL') or 60)

    def az_put(self, zone, rel, etag, values, ttl):
        h = dict(self.az_auth(), **({'If-Match': etag} if etag else {'If-None-Match': '*'}))
        if not values:
            self.json_call('DELETE', self.az_url(zone, rel), headers=h)
            return
        self.json_call('PUT', self.az_url(zone, rel), {'properties': {'TTL': ttl, 'TXTRecords': [{'value': [v]} for v in values]}}, h)

    # --------------------------------------------------------------- RFC 2136 with TSIG
    def ddns(self, updates):
        """Send one signed DNS UPDATE for the zone. updates: [(name, cls, ttl, value)]; cls 1 adds, 254 deletes."""
        zone, key, alg = self.cfg['zone'], self.cfg['key_name'], self.cfg['algorithm']
        qid = random.SystemRandom().randrange(65536)
        body = _qname(zone) + struct.pack('>HH', 6, 1)
        for name, cls, ttl, value in updates:
            rd = b''.join(bytes([len(c)]) + c for c in (value.encode()[i:i + 255] for i in range(0, max(len(value.encode()), 1), 255)))
            body += _qname(name) + struct.pack('>HHIH', 16, cls, ttl, len(rd)) + rd
        head = struct.pack('>HHHHHH', qid, 5 << 11, 1, 0, len(updates), 0)
        now = int(time.time())
        algn = _qname(alg)
        var = _qname(key) + struct.pack('>HI', 255, 0) + algn + struct.pack('>HIHHH', now >> 32, now & 0xffffffff, 300, 0, 0)
        mac = hmac.new(base64.b64decode(self.secret['secret']), head + body + var, TSIG_ALGS[alg]).digest()
        rdata = algn + struct.pack('>HIHH', now >> 32, now & 0xffffffff, 300, len(mac)) + mac + struct.pack('>HHH', qid, 0, 0)
        tsig = _qname(key) + struct.pack('>HHIH', 250, 255, 0, len(rdata)) + rdata
        msg = struct.pack('>HHHHHH', qid, 5 << 11, 1, 0, len(updates), 1) + body + tsig
        answer = self.dns(self.cfg['server'], int(self.cfg.get('port') or 53), msg)
        need(len(answer) >= 12, 'The DNS server sent a short answer')
        aid, flags = struct.unpack('>HH', answer[:4])
        need(aid == qid and flags & 0x8000, 'The DNS server sent an answer to another question')
        rcode = flags & 0xF
        if rcode:
            err = _tsig_error(answer)
            raise Error('The DNS server refused the update: ' + (TSIG_ERRORS.get(err) or RCODES.get(rcode) or 'code %d' % rcode))
        return True

    # --------------------------------------------------------------- Route 53
    def r53(self, method, path, query='', body=b''):
        now = datetime.datetime.now(datetime.timezone.utc)
        amz, day = now.strftime('%Y%m%dT%H%M%SZ'), now.strftime('%Y%m%d')
        ph = hashlib.sha256(body).hexdigest()
        canon = '\n'.join([method, path, query, 'host:%s\nx-amz-date:%s\n' % (R53, amz), 'host;x-amz-date', ph])
        scope = '%s/us-east-1/route53/aws4_request' % day
        sts = '\n'.join(['AWS4-HMAC-SHA256', amz, scope, hashlib.sha256(canon.encode()).hexdigest()])
        k = ('AWS4' + self.secret['secret_key']).encode()
        for part in (day, 'us-east-1', 'route53', 'aws4_request'):
            k = hmac.new(k, part.encode(), hashlib.sha256).digest()
        sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
        auth = 'AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=host;x-amz-date, Signature=%s' % (self.cfg['access_key'], scope, sig)
        headers = {'X-Amz-Date': amz, 'Authorization': auth}
        if body:
            headers['Content-Type'] = 'application/xml'
        s, b = self.http(method, 'https://%s%s%s' % (R53, path, ('?' + query) if query else ''), body or None, headers)
        if s >= 300:
            m = re.search(rb'<Message>([^<]{0,300})</Message>', b or b'')
            raise Error('Route 53 answered %d%s' % (s, (': ' + m.group(1).decode('utf-8', 'replace')) if m else ''))
        return ET.fromstring(b) if b else None

    def r53_zone(self, fqdn):
        if self.cfg.get('hosted_zone'):
            return self.cfg['hosted_zone']
        for name in ([self.cfg['zone']] if self.cfg.get('zone') else _candidates(fqdn)):
            x = self.r53('GET', '/2013-04-01/hostedzonesbyname', urllib.parse.urlencode({'dnsname': name, 'maxitems': '1'}))
            for z in (x.iterfind('.//{*}HostedZone') if x is not None else ()):
                zname = (z.findtext('{*}Name') or '').rstrip('.')
                if zname == name and z.findtext('.//{*}PrivateZone') != 'true':
                    return (z.findtext('{*}Id') or '').split('/')[-1]
        raise Error('Route 53 has no public hosted zone for %s' % fqdn)

    def r53_change(self, zone, action, fqdn, values):
        rr = ''.join('<ResourceRecord><Value>"%s"</Value></ResourceRecord>' % v for v in values)
        body = ('<?xml version="1.0" encoding="UTF-8"?><ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/">'
                '<ChangeBatch><Changes><Change><Action>%s</Action><ResourceRecordSet><Name>%s.</Name><Type>TXT</Type><TTL>60</TTL>'
                '<ResourceRecords>%s</ResourceRecords></ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>'
                % (action, fqdn, rr)).encode()
        return self.r53('POST', '/2013-04-01/hostedzone/%s/rrset' % zone, '', body)

    # --------------------------------------------------------------- common
    def set(self, fqdn, values):
        k = self.p['kind']
        if k == 'manual':
            return {}
        if k == 'cloudflare':
            zid, _ = self.cf_zone(fqdn)
            auth = {'Authorization': 'Bearer ' + self.secret['token']}
            ids = [self.json_call('POST', CF + '/zones/%s/dns_records' % zid, {'type': 'TXT', 'name': fqdn, 'content': v, 'ttl': 120},
                                  auth)['result']['id'] for v in values]
            return {'zone': zid, 'ids': ids}
        if k == 'digitalocean':
            zone = self.do_zone(fqdn)
            rel = fqdn[:-len(zone) - 1] if fqdn.endswith('.' + zone) else fqdn
            auth = {'Authorization': 'Bearer ' + self.secret['token']}
            ids = [self.json_call('POST', DO + '/domains/%s/records' % urllib.parse.quote(zone), {'type': 'TXT', 'name': rel, 'data': v, 'ttl': 30},
                                  auth)['domain_record']['id'] for v in values]
            return {'zone': zone, 'ids': ids}
        if k == 'hetzner':
            zone = self.hz_zone(fqdn); rel = self.rel(fqdn, zone)
            recs = [{'value': '"%s"' % v, 'comment': 'HyperX RMM ACME validation'} for v in values]
            s, _ = self.http('POST', self.hz_rrset(zone, rel) + '/actions/add_records', json.dumps({'records': recs}).encode(),
                             dict(self.hz_auth(), **{'Content-Type': 'application/json'}))
            if s == 404:   # no TXT set at that name yet
                self.json_call('POST', HZ + '/zones/%s/rrsets' % urllib.parse.quote(zone),
                               {'name': rel, 'type': 'TXT', 'ttl': 300, 'records': recs}, self.hz_auth())
            elif s >= 300:
                raise Error('Hetzner answered %d' % s)
            return {'zone': zone, 'rel': rel, 'values': values}
        if k == 'desec':
            domain, ttl = self.desec_domain(fqdn)
            sub = fqdn[:-len(domain) - 1] if fqdn.endswith('.' + domain) else ''
            url = DESEC + '/domains/%s/rrsets/%s/TXT/' % (urllib.parse.quote(domain), urllib.parse.quote(sub or '@', safe=''))
            s, b = self.http('GET', url, None, self.desec_auth())
            old = []
            if s == 200:
                try: old = json.loads(b).get('records') or []
                except (ValueError, AttributeError): old = []
            new = old + ['"%s"' % v for v in values if '"%s"' % v not in old]
            self.json_call('PUT', DESEC + '/domains/%s/rrsets/' % urllib.parse.quote(domain),
                           [{'subname': sub, 'type': 'TXT', 'ttl': ttl, 'records': new}], self.desec_auth())
            return {'zone': domain, 'sub': sub, 'ttl': ttl, 'values': values}
        if k == 'azure':
            zone = self.az_zone(fqdn); rel = self.rel(fqdn, zone)
            etag, old, ttl = self.az_get(zone, rel)
            self.az_put(zone, rel, etag, old + [v for v in values if v not in old], ttl)
            return {'zone': zone, 'rel': rel, 'values': values}
        if k == 'rfc2136':
            need(fqdn == self.cfg['zone'] or fqdn.endswith('.' + self.cfg['zone']), '%s is not in the zone %s' % (fqdn, self.cfg['zone']))
            self.ddns([(fqdn, 1, 60, v) for v in values])
            return {'values': values}
        if k == 'route53':
            zone = self.r53_zone(fqdn)
            self.r53_change(zone, 'UPSERT', fqdn, values)
            return {'zone': zone, 'values': values}
        if k == 'acmedns':
            need(len(values) <= 2, 'acme-dns keeps two TXT values per account: add one acme-dns provider per name')
            for v in values:
                self.json_call('POST', self.cfg['url'] + '/update', {'subdomain': self.cfg['subdomain'], 'txt': v},
                               {'X-Api-User': self.cfg['username'], 'X-Api-Key': self.secret['password']})
            return {}
        raise Error('Unknown DNS provider')

    def clear(self, fqdn, handle):
        k = self.p['kind']
        try:
            if k == 'cloudflare':
                for rid in handle.get('ids', ()):
                    self.json_call('DELETE', CF + '/zones/%s/dns_records/%s' % (handle['zone'], rid), headers={'Authorization': 'Bearer ' + self.secret['token']})
            elif k == 'digitalocean':
                for rid in handle.get('ids', ()):
                    self.json_call('DELETE', DO + '/domains/%s/records/%s' % (urllib.parse.quote(handle['zone']), rid),
                                   headers={'Authorization': 'Bearer ' + self.secret['token']})
            elif k == 'hetzner' and handle.get('values'):
                url = self.hz_rrset(handle['zone'], handle['rel'])
                cur = self.json_call('GET', url, headers=self.hz_auth()).get('rrset') or {}
                mine = {'"%s"' % v for v in handle['values']}
                rest = [r for r in cur.get('records') or [] if r.get('value') not in mine]
                if rest:
                    self.json_call('POST', url + '/actions/remove_records', {'records': [{'value': v} for v in sorted(mine)]}, self.hz_auth())
                else:
                    self.json_call('DELETE', url, headers=self.hz_auth())
            elif k == 'desec' and handle.get('values'):
                d = urllib.parse.quote(handle['zone'])
                s, b = self.http('GET', DESEC + '/domains/%s/rrsets/%s/TXT/' % (d, urllib.parse.quote(handle['sub'] or '@', safe='')), None, self.desec_auth())
                cur = json.loads(b).get('records') or [] if s == 200 else []
                rest = [r for r in cur if r not in {'"%s"' % v for v in handle['values']}]
                self.json_call('PUT', DESEC + '/domains/%s/rrsets/' % d,
                               [{'subname': handle['sub'], 'type': 'TXT', 'ttl': handle['ttl'], 'records': rest}], self.desec_auth())
            elif k == 'azure' and handle.get('values'):
                etag, cur, ttl = self.az_get(handle['zone'], handle['rel'])
                if etag:
                    self.az_put(handle['zone'], handle['rel'], etag, [v for v in cur if v not in handle['values']], ttl)
            elif k == 'rfc2136' and handle.get('values'):
                self.ddns([(fqdn, 254, 0, v) for v in handle['values']])
            elif k == 'route53' and handle.get('values'):
                self.r53_change(handle['zone'], 'DELETE', fqdn, handle['values'])
        except Error:
            return False
        return True

    def test(self, name=None):
        """Check that the credentials work (and that a zone for name exists). Changes nothing."""
        k = self.p['kind']
        if k == 'manual':
            return 'Manual: nothing to test'
        probe = '_acme-challenge.' + (name or self.cfg.get('zone') or 'example.com')
        if k == 'cloudflare':
            if name or self.cfg.get('zone'):
                return 'Cloudflare zone %s found' % self.cf_zone(probe)[1]
            self.json_call('GET', CF + '/user/tokens/verify', headers={'Authorization': 'Bearer ' + self.secret['token']})
            return 'Cloudflare token is valid'
        if k == 'digitalocean':
            if name or self.cfg.get('zone'):
                return 'DigitalOcean domain %s found' % self.do_zone(probe)
            self.json_call('GET', DO + '/account', headers={'Authorization': 'Bearer ' + self.secret['token']})
            return 'DigitalOcean token is valid'
        if k == 'hetzner':
            if name or self.cfg.get('zone'):
                return 'Hetzner zone %s found' % self.hz_zone(probe)
            self.json_call('GET', HZ + '/zones?per_page=1', headers=self.hz_auth())
            return 'Hetzner token is valid'
        if k == 'desec':
            if name or self.cfg.get('zone'):
                return 'deSEC domain %s found' % self.desec_domain(probe)[0]
            self.json_call('GET', DESEC + '/domains/', headers=self.desec_auth())
            return 'deSEC token is valid'
        if k == 'azure':
            return 'Azure DNS zone %s found' % self.az_zone(probe)
        if k == 'rfc2136':
            self.ddns([])
            return 'The DNS server accepted the TSIG key for %s' % self.cfg['zone']
        if k == 'route53':
            if name or self.cfg.get('zone') or self.cfg.get('hosted_zone'):
                return 'Route 53 hosted zone %s found' % self.r53_zone(probe)
            self.r53('GET', '/2013-04-01/hostedzonecount')
            return 'AWS key is valid for Route 53'
        if k == 'acmedns':
            s, b = self.http('GET', self.cfg['url'] + '/health', None, {})
            need(s == 200, 'acme-dns answered %d' % s)
            return 'acme-dns is reachable; point _acme-challenge.<name> by CNAME to %s' % (self.cfg.get('fulldomain') or (self.cfg['subdomain'] + '.<acme-dns domain>'))
        raise Error('Unknown DNS provider')

    def where(self, fqdn):
        """The name the TXT record really lives at (acme-dns: the CNAME target)."""
        if self.p['kind'] == 'acmedns' and self.cfg.get('fulldomain'):
            return self.cfg['fulldomain']
        return fqdn


# ---------------------------------------------------------------- TXT lookup

def _qname(name):
    out = b''
    for label in name.rstrip('.').split('.'):
        b = label.encode('idna') if label else b''
        need(0 < len(b) < 64, 'Invalid DNS name')
        out += bytes([len(b)]) + b
    return out + b'\0'


def _skip_name(msg, i):
    while True:
        n = msg[i]
        if n == 0:
            return i + 1
        if n & 0xc0 == 0xc0:
            return i + 2
        i += n + 1


def txt_lookup(name, resolvers, timeout=3.0, port=53):
    """TXT strings at name from the first resolver that answers; None when no resolver answers."""
    for server in resolvers:
        try:
            fam = socket.AF_INET6 if ipaddress.ip_address(server).version == 6 else socket.AF_INET
        except ValueError:
            continue
        qid = random.randrange(65536)
        q = struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 0) + _qname(name) + struct.pack('>HH', 16, 1)
        s = socket.socket(fam, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(q, (server, port))
            msg, _ = s.recvfrom(4096)
        except OSError:
            continue
        finally:
            s.close()
        if len(msg) < 12 or struct.unpack('>H', msg[:2])[0] != qid:
            continue
        flags, qd, an = struct.unpack('>HHH', msg[2:8])
        if flags & 0x0f == 3:
            return []          # NXDOMAIN
        i = 12
        for _ in range(qd):
            i = _skip_name(msg, i) + 4
        out = []
        try:
            for _ in range(an):
                i = _skip_name(msg, i)
                rtype, _cls, _ttl, rdlen = struct.unpack('>HHIH', msg[i:i + 10])
                i += 10
                if rtype == 16:
                    j, end = i, i + rdlen
                    parts = []
                    while j < end:
                        n = msg[j]
                        parts.append(msg[j + 1:j + 1 + n].decode('utf-8', 'replace'))
                        j += 1 + n
                    out.append(''.join(parts))
                i += rdlen
        except (IndexError, struct.error):
            continue
        return out
    return None


def _tcp_exchange(server, port, msg, timeout=TIMEOUT):
    """One DNS message over TCP (RFC 1035 4.2.2: a two-byte length before each message)."""
    try:
        with socket.create_connection((server, port), timeout=timeout) as s:
            s.sendall(struct.pack('>H', len(msg)) + msg)
            want = b''
            while len(want) < 2:
                c = s.recv(2 - len(want))
                if not c: raise Error('The DNS server closed the connection')
                want += c
            n = struct.unpack('>H', want)[0]; out = b''
            while len(out) < n:
                c = s.recv(n - len(out))
                if not c: raise Error('The DNS server closed the connection')
                out += c
            return out
    except OSError as e:
        raise Error('The DNS server %s port %d cannot be reached (%s)' % (server, port, str(e)[:200])) from None


def _tsig_error(msg):
    """The error field of the TSIG record at the end of an answer, or 0."""
    try:
        qd, an, ns, ar = struct.unpack('>HHHH', msg[4:12]); i = 12
        for _ in range(qd):
            i = _skip_name(msg, i) + 4
        for _ in range(an + ns + ar):
            i = _skip_name(msg, i); typ, _, _, ln = struct.unpack('>HHIH', msg[i:i + 10]); i += 10
            if typ == 250:
                j = _skip_name(msg, i) + 8; mlen = struct.unpack('>H', msg[j:j + 2])[0]; j += 2 + mlen + 2
                return struct.unpack('>H', msg[j:j + 2])[0]
            i += ln
    except (struct.error, IndexError, TypeError):
        pass
    return 0


def wait_for(records, resolvers, seconds, sleep=time.sleep, lookup=txt_lookup):
    """Wait until every (name, value) is visible, up to seconds plus five minutes. Returns '' when all were seen, or
    a note when the resolvers could not be asked (then it waited the full time)."""
    if seconds:
        sleep(min(seconds, 30))
    end = time.monotonic() + seconds + 300
    while True:
        missing, unknown = [], False
        for name, value in records:
            got = lookup(name, resolvers) if resolvers else None
            if got is None:
                unknown = True
            elif value not in got:
                missing.append(name)
        if not missing:
            if unknown and seconds > 30:
                sleep(seconds - 30)
            return 'DNS could not be checked from this server; waited %d seconds' % seconds if unknown else ''
        if time.monotonic() > end:
            raise Error('The TXT record is still not visible: ' + ', '.join(sorted(set(missing))[:5]))
        sleep(10)
