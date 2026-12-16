"""HyperX RMM Application directory: the links on Administration > Application directory.

Edited in the web page (the editor saves through hxcommand, which runs as root) and read by the collector, which puts
the list in the dashboard snapshot. Stored in /etc/hyperx-rmm/integrations/app-directory.json (root only, 0600):

    {"schema": 1, "updated": 1765860000.0, "updated_by": "admin @ 192.0.2.10",
     "links": [{"name": "Proxmox VE", "href": "https://pve1.example.com:8006/", "group": "Infrastructure",
                "description": "Cluster", "icon": "proxmox"}]}

Before the first save, the list is the one in /etc/hyperx-rmm/ops/native-integrations.json ("links"), if any, so an
existing directory carries over into the editor.

A link is any ordinary web address: http or https, a host name or IP address, an optional port, path, query string
and fragment. Addresses with a user name or password in them are refused (they would be visible to every viewer), and
so is anything that is not http or https (javascript:, data:, file: ...).
"""
import json, os, pathlib, re, time, urllib.parse

DIR = pathlib.Path(os.environ.get('HX_INTEGRATIONS_DIR', '/etc/hyperx-rmm/integrations'))
PATH = DIR / 'app-directory.json'
LEGACY = pathlib.Path(os.environ.get('HX_OPS_NATIVE_CONFIG', '/etc/hyperx-rmm/ops/native-integrations.json'))
MAX_LINKS = 300
DEFAULT_GROUP = 'Applications'
ICON = re.compile(r'[a-z0-9][a-z0-9-]{0,39}\Z')


class Invalid(ValueError):
    pass


def _text(v, limit, what, required=False):
    if v is None: v = ''
    if not isinstance(v, str): raise Invalid(what + ': text expected')
    v = ' '.join(v.split())
    if required and not v: raise Invalid(what + ' is required')
    if len(v) > limit: raise Invalid(f'{what} is longer than {limit} characters')
    if any(ord(c) < 32 or c in '  ' for c in v): raise Invalid(what + ' contains control characters')
    return v


def clean_href(v):
    """Return the address to store, or raise Invalid with a message the editor shows as it is."""
    if not isinstance(v, str) or not v.strip(): raise Invalid('Enter the address, for example https://app.example.com')
    v = v.strip()
    if len(v) > 500: raise Invalid('The address is longer than 500 characters')
    if any(ord(c) < 33 or c == '\\' for c in v): raise Invalid('The address contains spaces or characters that are not allowed')
    if '://' not in v and re.match(r'[A-Za-z0-9.-]+(:\d+)?(/|\Z)', v): v = 'https://' + v
    try: u = urllib.parse.urlsplit(v); port = u.port
    except ValueError: raise Invalid('The address is not valid (check the port)')
    if u.scheme.lower() not in ('http', 'https'): raise Invalid('Only http:// and https:// addresses can be added')
    if not u.hostname: raise Invalid('The address needs a host name or IP address')
    if u.username is not None or u.password is not None or '@' in u.netloc:
        raise Invalid('Leave the user name and password out of the address: everyone who opens the directory would see them')
    if port == 0: raise Invalid('The address is not valid (check the port)')
    return urllib.parse.urlunsplit((u.scheme.lower(), u.netloc.lower(), u.path, u.query, u.fragment))


def clean_link(x):
    if not isinstance(x, dict): raise Invalid('Each application must be an object')
    name = _text(x.get('name'), 80, 'Name', True)
    try: href = clean_href(x.get('href'))
    except Invalid as e: raise Invalid(f'{name}: {e}')
    icon = x.get('icon') or ''
    if not isinstance(icon, str) or (icon and not ICON.fullmatch(icon)): raise Invalid(f'{name}: unknown icon')
    return dict(name=name, href=href, group=_text(x.get('group'), 60, 'Group') or DEFAULT_GROUP,
                description=_text(x.get('description'), 160, 'Description'), icon=icon)


def clean(links):
    if not isinstance(links, list): raise Invalid('A list of applications is expected')
    if len(links) > MAX_LINKS: raise Invalid(f'At most {MAX_LINKS} applications')
    return [clean_link(x) for x in links]


def _read(path):
    try:
        st = path.stat()
        if st.st_uid not in (0, os.getuid()): return None
        d = json.loads(path.read_text())
        return d if isinstance(d, dict) else None
    except (OSError, ValueError): return None


def _legacy():
    """Links from the older Ops configuration, keeping only those that are still valid."""
    d = _read(LEGACY) or {}
    out = []
    for x in d.get('links') or []:
        try: out.append(clean_link(x))
        except Invalid: pass
    return out[:MAX_LINKS]


def load():
    d = _read(PATH)
    if d is None: return dict(links=_legacy(), saved=False, updated=None, updated_by=None)
    links = []
    for x in d.get('links') or []:
        try: links.append(clean_link(x))
        except Invalid: pass
    return dict(links=links[:MAX_LINKS], saved=True, updated=d.get('updated'), updated_by=d.get('updated_by'))


def links():
    return load()['links']


def save(new, actor):
    links = clean(new)
    DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    d = dict(schema=1, updated=time.time(), updated_by=str(actor)[:120], links=links)
    tmp = PATH.with_name('.' + PATH.name + '.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(d, f, indent=1, ensure_ascii=False)
    os.chmod(tmp, 0o600); os.replace(tmp, PATH)
    return dict(links=links, saved=True, updated=d['updated'], updated_by=d['updated_by'])
