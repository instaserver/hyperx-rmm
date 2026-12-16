"""Extra TLS endpoints whose certificates the compliance page watches (besides Nginx Proxy Manager's own).

Stored in /etc/hyperx-rmm/compliance/endpoints.json as {"tls_endpoints": ["mail.example.com:443", ...]}. The Command
service writes it from the compliance page; the root collector reads it.
"""
import json, os, pathlib, re, tempfile

FILE = pathlib.Path('/etc/hyperx-rmm/compliance/endpoints.json')
MAX = 50
_NAME = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\Z')


def clean(items):
    """Normalise a list of "host" or "host:port" strings. Raises ValueError on anything else."""
    if not isinstance(items, list) or len(items) > MAX:
        raise ValueError(f'Give at most {MAX} endpoints')
    out = []
    for x in items:
        if not isinstance(x, str) or not x.strip():
            raise ValueError('Each endpoint is a host name or host:port')
        x = x.strip().lower()
        host, _, port = x.partition(':')
        port = port or '443'
        if len(host) > 253 or not _NAME.fullmatch(host) or not port.isdigit() or not 0 < int(port) < 65536:
            raise ValueError('Not a host name or host:port: ' + x[:80])
        x = host + ':' + str(int(port))
        if x not in out:
            out.append(x)
    return out


def load(path=FILE):
    """The saved list; [] when nothing is saved. Raises ValueError when the file is damaged."""
    try:
        d = json.loads(pathlib.Path(path).read_text())
    except FileNotFoundError:
        return []
    if not isinstance(d, dict):
        raise ValueError('Invalid endpoints file')
    return clean(d.get('tls_endpoints', []))


def save(items, path=FILE):
    items = clean(items)
    path = pathlib.Path(path)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.endpoints.')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump({'tls_endpoints': items}, f, indent=2)
            f.write('\n')
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return items
