"""HyperX RMM settings: one place for everything that used to be hardcoded for one lab.

Every service reads /etc/hyperx-rmm/rmm.json (written by the setup wizard, root-owned, world-readable,
no secrets in it). The installer copies this module next to each service, the same way identity_session.py
is shipped. Values are read once at import; services are restarted after the settings change.

Keys
  ops_url          https URL people and agents use, chosen in setup (e.g. https://ops.example.com)
  bind             address the RMM services listen on (127.0.0.1: only Nginx Proxy Manager reaches them)
  proxy            address Nginx Proxy Manager connects from (127.0.0.1 with NPM in host network mode)
  admin_networks   networks administrators may sign in from (CIDR list)
  host_domain      DNS suffix agents are reached at when they report a short name only ('' = as reported)
  server_name      how the RMM server is named in messages
  server_address   DNS name or IP address agents use to reach this server directly over SSH (port 22) for their
                   signed command channel. Defaults to the Ops URL's host name.
  server_ip        IPv4 address this server connects to agents from (Linux terminal sessions). Set by the installer.
  protected_hosts  host names (fnmatch patterns) whose services, processes and patches Ops never changes:
                   hypervisors, domain controllers, backup servers. Replaces HyperX Ops' fixed list of lab infrastructure names.
  portal_networks  networks the client portal (/portal/) may be reached from (CIDR list, IPv4 or IPv6; 0.0.0.0/0 and
                   ::/0 mean anywhere). Empty: the administrator networks. Changed with hyperx-rmm-networks portal.
"""
import fnmatch, ipaddress, json, os, pathlib, urllib.parse

CONFIG = pathlib.Path(os.environ.get('HXRMM_CONFIG', '/etc/hyperx-rmm/rmm.json'))
DEFAULTS = {
    'ops_url': 'https://ops.invalid',
    'bind': '127.0.0.1',
    'proxy': '127.0.0.1',
    'admin_networks': ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'],
    'host_domain': '',
    'server_name': 'the HyperX RMM server',
    'protected_hosts': [],
    'server_address': '',
    'server_ip': '',
    'portal_networks': [],
}


def _load():
    try:
        raw = json.loads(CONFIG.read_text())
    except FileNotFoundError:
        raw = {}
    return normalize(raw)


def normalize(raw):
    """Validate settings and fill defaults. Raises ValueError on anything invalid (also used by the setup wizard)."""
    d = dict(DEFAULTS)
    if isinstance(raw, dict):
        d.update({k: v for k, v in raw.items() if k in DEFAULTS})
    u = urllib.parse.urlsplit(d['ops_url'])
    if u.scheme != 'https' or not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in ('', '/'):
        raise ValueError('ops_url must be a plain https URL such as https://ops.example.com')
    d['ops_url'] = 'https://' + u.netloc.lower()
    ipaddress.ip_address(d['bind']); ipaddress.ip_address(d['proxy'])
    if d['server_ip']: d['server_ip'] = str(ipaddress.IPv4Address(d['server_ip']))
    d['admin_networks'] = [str(ipaddress.ip_network(n, strict=True)) for n in d['admin_networks']]
    if not d['admin_networks'] or len(d['admin_networks']) > 32:
        raise ValueError('admin_networks needs 1 to 32 networks')
    dom = str(d['host_domain']).strip('.').lower()
    if dom and not all(p and len(p) <= 63 and p.replace('-', '').isalnum() for p in dom.split('.')):
        raise ValueError('host_domain is not a DNS name')
    d['host_domain'] = dom
    if not isinstance(d['protected_hosts'], list) or len(d['protected_hosts']) > 200 or not all(isinstance(x, str) and 0 < len(x) <= 64 for x in d['protected_hosts']):
        raise ValueError('protected_hosts must be a list of up to 200 host names or patterns')
    d['protected_hosts'] = [x.upper() for x in d['protected_hosts']]
    if not isinstance(d['portal_networks'], list) or len(d['portal_networks']) > 32:
        raise ValueError('portal_networks needs at most 32 networks')
    d['portal_networks'] = [str(ipaddress.ip_network(n, strict=True)) for n in d['portal_networks']]
    return d


S = _load()
OPS_URL = S['ops_url']                      # https://ops.example.com
OPS_HOST = urllib.parse.urlsplit(OPS_URL).netloc   # ops.example.com (with :port when not 443)
BIND = S['bind']
PROXY = S['proxy']
ADMIN_NETWORKS = tuple(ipaddress.ip_network(n) for n in S['admin_networks'])
PORTAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in S['portal_networks']) or ADMIN_NETWORKS   # HX PORTAL 1.0
SERVER_NAME = S['server_name']
SERVER_ADDRESS = (S['server_address'] or urllib.parse.urlsplit(OPS_URL).hostname).lower()
SERVER_IP = S['server_ip']
STATE = pathlib.Path('/var/lib/hyperx-rmm')
UPDATE_INHIBIT = STATE / 'update-inhibit'   # present while Update Center runs a package; Command pauses


def protected(host):
    """True for hosts an administrator marked as infrastructure in Settings."""
    h = str(host).upper()
    return any(fnmatch.fnmatchcase(h, p) for p in S['protected_hosts'])


def admin_network(address):
    """True when address is inside one of the administrator networks."""
    try:
        a = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(a in n for n in ADMIN_NETWORKS)


def portal_network(address):
    """True when address may reach the client portal (HX PORTAL 1.0)."""
    try:
        a = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in PORTAL_NETWORKS)


def host_address(host):
    """DNS name an agent host is reached at: its short name plus host_domain, when one is set."""
    h = str(host).lower()
    return h + '.' + S['host_domain'] if S['host_domain'] and '.' not in h else h
