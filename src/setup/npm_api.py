"""Small client for the Nginx Proxy Manager API on this server (http://127.0.0.1:81/api).

Used by the setup wizard to publish the HyperX RMM URL: its self-signed certificate and one proxy host
whose Advanced configuration carries every HyperX RMM location, rendered from packaging/npm/*.conf.tmpl.
"""
import json, pathlib, secrets, urllib.error, urllib.request

BASE = 'http://127.0.0.1:81/api'
# Order matters only for readability; nginx picks the longest matching prefix.
TEMPLATES = ('ops', 'identity', 'update-center', 'command', 'remote', 'agent-release', 'api', 'relay', 'portal')
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class NPMError(Exception):
    pass


def allow_lines(networks):
    """nginx allow lines for a list of networks, indented for a location block."""
    return '\n    '.join('allow ' + str(n) + ';' for n in networks)


def render(template_dir, ops_host, bind, admin_networks, agent_networks, portal_networks=None, tunnel=None):
    """The proxy host's Advanced configuration: every template with its placeholders filled. portal_networks: who may
    reach the client portal (/portal/); empty or None means the administrator networks (HX PORTAL 1.0). tunnel: the
    Cloudflare Tunnel placeholders (hxtunnel.nginx_values()); None reads the tunnel state of this server."""
    if tunnel is None:
        import hxtunnel
        tunnel = hxtunnel.nginx_values()
    values = {'{{OPS_HOST}}': ops_host, '{{BIND}}': bind,
              '{{ALLOW_ADMIN_NETWORKS}}': allow_lines(admin_networks),
              '{{ALLOW_AGENT_NETWORKS}}': allow_lines(agent_networks),
              '{{ALLOW_PORTAL_NETWORKS}}': allow_lines(portal_networks or admin_networks), **tunnel}
    parts = []
    for name in TEMPLATES:
        text = (pathlib.Path(template_dir) / (name + '.conf.tmpl')).read_text()
        for k, v in values.items():
            text = text.replace(k, v)
        if '{{' in text:
            raise NPMError('Unfilled placeholder in ' + name + '.conf.tmpl')
        parts.append(text.rstrip() + '\n')
    return '\n'.join(parts)


def proxy_host_payload(ops_host, certificate_id, advanced):
    return {
        'domain_names': [ops_host],
        'forward_scheme': 'http',
        'forward_host': '127.0.0.1',
        'forward_port': 61211,
        'access_list_id': 0,
        'certificate_id': certificate_id,
        'ssl_forced': True,
        'http2_support': True,
        'hsts_enabled': False,
        'hsts_subdomains': False,
        'block_exploits': False,
        'caching_enabled': False,
        'allow_websocket_upgrade': True,
        'advanced_config': advanced,
        'locations': [],
        'meta': {},
    }


def multipart(fields):
    """Encode {name: (filename, bytes)} as multipart/form-data."""
    boundary = 'hxrmm' + secrets.token_hex(12)
    body = b''
    for name, (filename, data) in fields.items():
        body += (f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'
                 'Content-Type: application/octet-stream\r\n\r\n').encode() + data + b'\r\n'
    body += f'--{boundary}--\r\n'.encode()
    return body, 'multipart/form-data; boundary=' + boundary


class Client:
    def __init__(self, base=BASE):
        self.base = base
        self.token = None

    def call(self, method, path, payload=None, raw=None, ctype='application/json', timeout=30):
        headers = {'Accept': 'application/json'}
        data = None
        if payload is not None:
            data = json.dumps(payload).encode()
            headers['Content-Type'] = 'application/json'
        elif raw is not None:
            data = raw
            headers['Content-Type'] = ctype
        if self.token:
            headers['Authorization'] = 'Bearer ' + self.token
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with OPENER.open(req, timeout=timeout) as r:
                body = r.read()
        except urllib.error.HTTPError as e:
            detail = e.read()[:500].decode('utf-8', 'replace')
            try:
                detail = json.loads(detail).get('error', {}).get('message', detail)
            except (ValueError, AttributeError):
                pass
            raise NPMError(f'Nginx Proxy Manager refused {method} {path}: {detail}') from None
        except OSError as e:
            raise NPMError(f'Nginx Proxy Manager is not reachable ({type(e).__name__})') from None
        return json.loads(body) if body else None

    def login(self, email, password):
        self.token = self.call('POST', '/tokens', {'identity': email, 'secret': password})['token']

    def upload(self, name, cert_pem, key_pem):
        r = self.call('POST', '/nginx/certificates', {'provider': 'other', 'nice_name': name})
        body, ctype = multipart({'certificate': ('cert.pem', cert_pem), 'certificate_key': ('key.pem', key_pem)})
        self.call('POST', f'/nginx/certificates/{r["id"]}/upload', raw=body, ctype=ctype)
        return r['id']

    def find_host(self, host):
        for h in self.call('GET', '/nginx/proxy-hosts') or []:
            if host in h.get('domain_names', []):
                return h
        return None

    def publish(self, host, certificate_id, advanced):
        """Create the Ops proxy host, or update it when it already exists. Returns the host as NPM reports it."""
        payload = proxy_host_payload(host, certificate_id, advanced)
        old = self.find_host(host)
        if old:
            r = self.call('PUT', f'/nginx/proxy-hosts/{old["id"]}', payload, timeout=60)
        else:
            r = self.call('POST', '/nginx/proxy-hosts', payload, timeout=60)
        return self.call('GET', f'/nginx/proxy-hosts/{r["id"]}')
