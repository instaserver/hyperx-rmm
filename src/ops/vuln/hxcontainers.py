"""Container image scanning for Vulnerability Intelligence: the operating system packages inside the images that the
containers on each Docker host (Integrations > Docker hosts) use, checked with OSV.dev like any Linux device.

How an image is read: through the Script Library's audited path (root SSH with the managed trust, the same path as the
Docker host check), never through a Docker API port. The scan script lists the containers, then for each image not
read before it creates a stopped container from the image (`docker create`, never started, no network), copies out
/etc/os-release and the package database (`docker cp`) and removes the container again (`docker rm -v`). Nothing
inside a running container is touched and no image is pulled or changed. Image contents never change for one image
id, so each image is read once; a new image (after a pull or a rebuild) is read at the next scan.

Package databases read: dpkg (Debian, Ubuntu, distroless images), apk (Alpine). Images with an rpm database or no
package database are listed with the reason.
"""
import base64, gzip, json, re, socket, time

BROKER_SOCKET = '/run/hyperx-remote/actions.sock'
IMAGE_ID = re.compile(r'sha256:[0-9a-f]{64}')
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')
SCAN_EVERY = 6 * 3600
HOSTS_PER_RUN = 5
MAX_IMAGES = 400
OUTPUT_BUDGET = 6800  # the Script Library returns the last 8 KB of output to the caller

SCAN = r'''command -v docker >/dev/null 2>&1 || { echo 'HXERR Docker is not installed on this device (no docker command)'; exit 3; }
command -v python3 >/dev/null 2>&1 || { echo 'HXERR python3 is missing on this device'; exit 3; }
docker version --format '{{.Server.Version}}' >/dev/null 2>&1 || { echo 'HXERR The Docker engine does not answer'; exit 4; }
python3 - <<'HXPY'
import base64, gzip, io, json, re, subprocess, tarfile
KNOWN = set(json.loads('__KNOWN__')); BUDGET = __BUDGET__; MAX_NEW = 25
def dk(*a, t=120): return subprocess.run(('docker',) + a, capture_output=True, timeout=t)
def txt(v, n): return ''.join(c for c in str(v) if c.isprintable())[:n]
ids = dk('ps', '-aq', '--no-trunc').stdout.decode().split()[:200]
conts = []
if ids:
    for c in json.loads(dk('inspect', *ids).stdout or b'[]'):
        cfg = c.get('Config') or {}; lab = cfg.get('Labels') or {}
        conts.append([txt(c.get('Name', '').lstrip('/'), 128), txt(cfg.get('Image', ''), 200), txt(c.get('Image', ''), 80),
                      txt((c.get('State') or {}).get('Status', ''), 20), txt(lab.get('com.docker.compose.project', ''), 80)])
def read(cid, path):
    r = dk('cp', '-L', cid + ':' + path, '-', t=120)
    if r.returncode != 0 or len(r.stdout) > 96 * 1024 * 1024: return {}
    out = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(r.stdout)) as tf:
            for m in tf.getmembers():
                if m.isfile() and m.size < 64 * 1024 * 1024: out[m.name] = tf.extractfile(m).read().decode('utf-8', 'replace')
    except tarfile.TarError: return {}
    return out
def paragraphs(t):
    for block in t.split('\n\n'):
        d = {}; key = None
        for ln in block.splitlines():
            if ln[:1] in (' ', '\t') and key: continue
            k, s, v = ln.partition(':')
            if s: key = k.strip(); d[key] = v.strip()
        if d: yield d
def scan(image):
    r = dk('create', '--network', 'none', '--label', 'hyperx-rmm.scan=1', '--entrypoint', '/hyperx-rmm-scan-not-started', image, t=120)
    cid = r.stdout.decode().strip()
    if r.returncode != 0 or not re.fullmatch(r'[0-9a-f]{12,64}', cid): return dict(error=txt((r.stderr.decode('utf-8', 'replace').strip().splitlines() or ['docker create failed'])[-1], 160))
    try:
        osr = {}
        for p in ('/etc/os-release', '/usr/lib/os-release'):
            files = read(cid, p)
            if files:
                for ln in next(iter(files.values())).splitlines():
                    k, s, v = ln.partition('=')
                    if s and k in ('ID', 'VERSION_ID', 'PRETTY_NAME', 'VERSION_CODENAME'): osr[k.lower()] = txt(v.strip().strip('"\''), 80)
                break
        rows = {}; manager = 'none'
        files = read(cid, '/var/lib/dpkg/status')
        if not files: files = read(cid, '/var/lib/dpkg/status.d')
        if files:
            manager = 'dpkg'
            for t in files.values():
                for d in paragraphs(t):
                    if 'Package' not in d or 'Version' not in d: continue
                    if d.get('Status', 'install ok installed').split()[-1] != 'installed': continue
                    src, _, sv = d.get('Source', d['Package']).partition(' ')
                    sv = sv.strip('()') or d['Version']
                    rows.setdefault((txt(src, 80), txt(sv, 80)), []).append(txt(d['Package'], 80))
        else:
            files = read(cid, '/lib/apk/db/installed')
            if files:
                manager = 'apk'
                for d in paragraphs(next(iter(files.values()))):
                    if 'P' in d and 'V' in d: rows.setdefault((txt(d.get('o') or d['P'], 80), txt(d['V'], 80)), []).append(txt(d['P'], 80))
            elif osr.get('id') in ('rocky', 'almalinux', 'rhel', 'centos', 'fedora', 'amzn', 'ol', 'opensuse-leap', 'sles', 'mariner', 'azurelinux'): manager = 'rpm'
        return dict(os=osr, m=manager, p=[[s, v, sorted(b)[:12]] for (s, v), b in sorted(rows.items())][:3000])
    finally:
        dk('rm', '-f', '-v', cid, t=60)
def pack(d): return base64.b64encode(gzip.compress(json.dumps(d, separators=(',', ':')).encode(), 9)).decode()
out = dict(containers=conts, images={}, pending=[]); todo = []
for c in conts:
    if re.fullmatch(r'sha256:[0-9a-f]{64}', c[2]) and c[2] not in KNOWN and c[2] not in todo: todo.append(c[2])
for i, image in enumerate(todo):
    if i >= MAX_NEW: out['pending'] += todo[i:]; break
    out['images'][image] = scan(image)
    if len(pack(out)) > BUDGET:
        if len(out['images']) > 1: del out['images'][image]; out['pending'] += todo[i:]; break
        out['images'][image] = dict(error='The package list is too large to send back')
print('HXSCAN ' + pack(out))
HXPY
'''


def script(known):
    ids = sorted(x for x in known if IMAGE_ID.fullmatch(x))
    return SCAN.replace('__KNOWN__', json.dumps(ids)).replace('__BUDGET__', str(OUTPUT_BUDGET))


def _s(v, n):
    return ''.join(c for c in v if c.isprintable())[:n] if isinstance(v, str) else ''


def parse(output):
    """The scan script's output -> {containers, images, pending}. Raises ValueError with the reason."""
    err = next((ln[6:].strip() for ln in output.splitlines() if ln.startswith('HXERR ')), None)
    if err: raise ValueError(err[:200])
    line = next((ln[7:].strip() for ln in output.splitlines() if ln.startswith('HXSCAN ')), None)
    if not line: raise ValueError('The scan did not finish: ' + ((output.strip().splitlines() or ['no output'])[-1])[:200])
    raw = gzip.decompress(base64.b64decode(line, validate=True))
    if len(raw) > 8 * 1024 * 1024: raise ValueError('Scan result too large')
    d = json.loads(raw)
    if not isinstance(d, dict): raise ValueError('Invalid scan result')
    conts = []
    for c in d.get('containers') or []:
        if not (isinstance(c, list) and len(c) == 5 and all(isinstance(x, str) for x in c)): continue
        if not NAME.fullmatch(c[0]) or not IMAGE_ID.fullmatch(c[2]): continue
        conts.append(dict(name=c[0], image=_s(c[1], 200) or c[2][:19], image_id=c[2], state=_s(c[3], 20), project=c[4] if NAME.fullmatch(c[4] or '-') and c[4] else ''))
    images = {}
    for iid, im in (d.get('images') or {}).items() if isinstance(d.get('images'), dict) else ():
        if not IMAGE_ID.fullmatch(iid) or not isinstance(im, dict): continue
        if im.get('error'): images[iid] = dict(error=_s(im['error'], 200), os={}, manager='none', packages=[]); continue
        o = im.get('os') if isinstance(im.get('os'), dict) else {}
        pk = []
        for row in im.get('p') or []:
            if not (isinstance(row, list) and len(row) == 3 and isinstance(row[0], str) and isinstance(row[1], str) and isinstance(row[2], list)): continue
            bins = [_s(b, 80) for b in row[2] if isinstance(b, str)][:12]
            if row[0] and row[1]: pk.append([_s(row[0], 80), _s(row[1], 80), bins])
        images[iid] = dict(os={k: _s(o.get(k), 80) for k in ('id', 'version_id', 'pretty_name', 'version_codename') if isinstance(o.get(k), str)},
                           manager=im.get('m') if im.get('m') in ('dpkg', 'apk', 'rpm', 'none') else 'none', packages=pk[:3000])
    pending = [x for x in d.get('pending') or [] if isinstance(x, str) and IMAGE_ID.fullmatch(x)]
    return dict(containers=conts[:200], images=images, pending=pending)


def broker(req, timeout, path=None):
    """One request to the Remote broker's action socket (same protocol as Patch Center)."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout); s.connect(path or BROKER_SOCKET)
        s.sendall(json.dumps(req).encode() + b'\n'); buf = b''
        while not buf.endswith(b'\n'):
            b = s.recv(65536)
            if not b: raise RuntimeError('The Remote service closed the connection')
            buf += b
            if len(buf) > 1024 * 1024: raise RuntimeError('Invalid answer from the Remote service')
        d = json.loads(buf)
        if not isinstance(d, dict): raise RuntimeError('Invalid answer from the Remote service')
        if 'error' in d: raise RuntimeError(str(d['error'])[:300])
        return d
    except socket.timeout: raise RuntimeError('No answer from the Remote service in time') from None
    except (FileNotFoundError, ConnectionRefusedError): raise RuntimeError('The Remote service (hxremote-native) is not running') from None
    finally: s.close()


def scan_host(host, known, call=broker):
    d = call({'op': 'run', 'host': host, 'name': 'Vulnerability Intelligence: read container images', 'shell': 'bash', 'body': script(known),
              'timeout': 900, 'actor': 'Vulnerability Intelligence', 'target': 'Container image scan'}, 1000)
    if d.get('state') not in ('success', 'failed'): raise RuntimeError(d.get('message') or 'The scan did not run on ' + host)
    return parse(d.get('output') or '')


def os_record(image):
    """The image's os-release in the shape the agents report (id, version_id, pretty)."""
    o = image.get('os') or {}
    return dict(id=o.get('id', ''), version_id=o.get('version_id', ''), pretty=o.get('pretty_name', ''), version_codename=o.get('version_codename', ''))


def update(state, host, result, now):
    """Fold one host's scan into the stored state {hosts: {...}, images: {...}}."""
    images = state.setdefault('images', {})
    for iid, im in result['images'].items(): images[iid] = dict(im, scanned=now)
    state.setdefault('hosts', {})[host] = dict(scanned=now, error='', containers=result['containers'], pending=result['pending'])
    used = {c['image_id'] for h in state['hosts'].values() for c in h.get('containers') or []}
    for iid in [x for x in images if x not in used]: del images[iid]
    if len(images) > MAX_IMAGES:
        for iid in sorted(images, key=lambda x: images[x].get('scanned', 0))[:len(images) - MAX_IMAGES]: del images[iid]
    return state


def due(state, hosts, now, force=False):
    """Docker hosts to scan this run: never scanned, older than SCAN_EVERY, or with images still pending."""
    have = state.get('hosts') or {}
    out = [h for h in sorted(hosts) if force or h not in have or have[h].get('pending') or now - (have[h].get('scanned') or 0) >= SCAN_EVERY or have[h].get('error')
           and now - (have[h].get('scanned') or 0) >= 3600]
    return out[:HOSTS_PER_RUN]


def image_hosts(state):
    """Per Docker host and image: one pseudo-host per image (for OSV matching), with the containers that use it."""
    out = []
    for host, h in sorted((state.get('hosts') or {}).items()):
        by = {}
        for c in h.get('containers') or []: by.setdefault(c['image_id'], []).append(c)
        for iid, cs in sorted(by.items()):
            im = (state.get('images') or {}).get(iid)
            out.append((host, iid, cs, im))
    return out


def label(cs, iid):
    refs = sorted({c['image'] for c in cs if c['image'] and not c['image'].startswith('sha256:')})
    return refs[0] if refs else iid[7:19]


def checked_at():
    return time.time()
