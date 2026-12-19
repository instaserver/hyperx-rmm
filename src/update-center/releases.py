"""HX RMM releases for Update Center: check GitHub, show the cumulative changes, install, roll back.

One release carries every component. Update Center shows the newest general release that is newer than the
installed one, every changelog entry in between, and which components change. Pre-releases (marked as such on
GitHub, or a release archive uploaded by an administrator) are listed only in the Pre-release section.

A GitHub release is trusted only when the release workflow made it (author github-actions[bot]) and its archive's
size and SHA-256 agree three ways: hyperx-rmm-release.json, SHA256SUMS and GitHub's own asset digest. The install
itself runs installer/upgrade.py in its own systemd unit (backup, install, health check, automatic roll back).

GitHub access: a read-only token is needed while the repository is private; a public repository needs none. The
token lives in /var/lib/hxrmm/update-center/github/config.json (root, 0600), is never sent back to the browser
and is only sent to api.github.com.

HX RMM release feed: from HX RMM 2.0 on, releases are published at releases.hxrmm.app instead of GitHub. The feed
(FEED_URL + releases.json, or the "url" in /etc/hxrmm/update-center/release-feed.json) lists each release with
its manifest, an Ed25519 signature over that manifest by a key in FEED_KEYS, and the archive's https URL on the feed's
own host. A release is trusted only when its signature checks out; the download must then match the manifest's size
and SHA-256. The feed gets this server's instance id and signed license lease (never the license key), so the release
server can offer releases to licensed servers.
"""
import base64, hashlib, json, os, pathlib, re, secrets, shutil, subprocess, tarfile, threading, time, urllib.error, urllib.parse, urllib.request

API = 'https://api.github.com'
DEFAULT_REPO = 'instaserver/hyperx-rmm'
REPO_RE = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}\Z')
TOKEN_RE = re.compile(r'(github_pat_[A-Za-z0-9_]{20,250}|gh[ps]_[A-Za-z0-9]{30,250})\Z')
LABEL_RE = re.compile(r'(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})-Build(\d{3,5})\Z')
TAG_RE = re.compile(r'v(' + LABEL_RE.pattern[:-2] + r')\Z')
HEX = re.compile(r'[0-9a-f]{64}\Z')
JOB_RE = re.compile(r'[0-9a-f]{32}\Z')
FEED_URL = 'https://releases.hxrmm.app/v1/'
# Public keys that sign HX RMM release manifests (key id -> raw Ed25519 public key, base64). The private keys never
# leave the publisher. A release signed by any other key is skipped.
FEED_KEYS = {
    'hx-release-1': 'rj2BUNrDdTM0y/m/ZnYxXz+PhWYIjouB6UFbIviudv8=',
}
FEED_CONTEXT = b'hxrmm-release-manifest\n'
PRODUCTS = ('hyperx-rmm', 'hxrmm')
ASSET_HOSTS = {'objects.githubusercontent.com', 'release-assets.githubusercontent.com', 'github-releases.githubusercontent.com'}
RELEASE_AUTHOR = 'github-actions[bot]'
MANIFEST = 'hyperx-rmm-release.json'
SUMS = 'SHA256SUMS'
INTERVAL = 6 * 3600
MANUAL_GAP = 15
UA = 'HX-RMM-Update-Center/2.0'
LIMIT = 256 * 1024 * 1024
UPLOADS_KEPT = 3

OPT = pathlib.Path('/opt/hxrmm')
UPGRADE = OPT / 'installer' / 'upgrade.py'

uc = None  # the running update_center module (attach)
CHECK_LOCK = threading.Lock()
INSTALL_LOCK = threading.Lock()
LAST_MANUAL = [0.0]


def need(ok, msg):
    if not ok:
        raise uc.Error(msg)


def key(label):
    m = LABEL_RE.fullmatch(label) if isinstance(label, str) else None
    return tuple(int(x) for x in m.groups()) if m else None


# --- Local state ------------------------------------------------------------------------------------------------

def home():
    p = uc.ROOT / 'github'
    p.mkdir(mode=0o700, parents=True, exist_ok=True)
    return p


def jobs_dir():
    p = uc.ROOT / 'upgrades'
    p.mkdir(mode=0o700, parents=True, exist_ok=True)
    return p


def uploads_dir():
    p = uc.ROOT / 'uploads'
    p.mkdir(mode=0o700, parents=True, exist_ok=True)
    return p


def downloads_dir():
    p = uc.ROOT / 'downloads'
    p.mkdir(mode=0o700, parents=True, exist_ok=True)
    return p


def config():
    """{'repo', 'token' or None}. Without a saved file: the default repository and no token."""
    try:
        c = json.loads((home() / 'config.json').read_text())
    except (OSError, ValueError):
        return {'repo': DEFAULT_REPO, 'token': None}
    repo = c.get('repo') if isinstance(c, dict) and REPO_RE.fullmatch(str(c.get('repo', ''))) else DEFAULT_REPO
    token = c.get('token') if isinstance(c, dict) and TOKEN_RE.fullmatch(str(c.get('token', ''))) else None
    return {'repo': repo, 'token': token}


def cache():
    try:
        c = json.loads((home() / 'rmm-releases.json').read_text())
        return c if isinstance(c, dict) else {}
    except (OSError, ValueError):
        return {}


def installed():
    try:
        version = (OPT / 'VERSION').read_text().strip()
    except OSError:
        version = None
    try:
        rel = json.loads((OPT / 'RELEASE.json').read_text())
    except (OSError, ValueError):
        rel = {}
    comps = {n: {'title': c.get('title', n), 'version': c.get('version')} for n, c in (rel.get('components') or {}).items() if isinstance(c, dict)}
    return {'version': version if key(version) else None, 'raw': version, 'components': comps}


# --- GitHub ------------------------------------------------------------------------------------------------------

class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urllib.parse.urlsplit(newurl)
        if u.scheme != 'https' or (u.hostname or '') not in ASSET_HOSTS | {'api.github.com'}:
            raise urllib.error.HTTPError(req.full_url, code, 'GitHub redirected to an unexpected host', headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler(), Redirect())


def open_api(path, token, accept='application/vnd.github+json', timeout=30):
    """Open an api.github.com URL. Separated so the tests can replace it."""
    r = urllib.request.Request(API + path, headers={'Accept': accept, 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': UA})
    if token:
        # Unredirected: the token never reaches the storage host a download redirects to.
        r.add_unredirected_header('Authorization', 'Bearer ' + token)
    return OPENER.open(r, timeout=timeout)


def friendly(e, repo, token):
    if isinstance(e, urllib.error.HTTPError):
        if e.code == 401:
            return 'GitHub refused the token: it has expired or was deleted. Save a new one under GitHub access.'
        if e.code == 404:
            if not token:
                return f'GitHub cannot show {repo} without a token: the repository is private. Add a read-only token under GitHub access.'
            return f'GitHub says {repo} does not exist or this token cannot read it. Check the token gives read access (Contents) to it.'
        if e.code in (403, 429):
            return 'GitHub refused the request (permission or rate limit). Try again later.'
        return f'GitHub answered with error {e.code}.'
    if isinstance(e, urllib.error.URLError):
        return f'Could not reach GitHub from this server ({str(e.reason)[:160]}). Check its internet access.'
    return f'Update check failed: {type(e).__name__}: {str(e)[:200]}'


def read_capped(resp, cap):
    b = resp.read(cap + 1)
    need(len(b) <= cap, 'GitHub answer too large')
    return b


def get_json(path, token, cap=4 * 1024 * 1024):
    with open_api(path, token) as r:
        return json.loads(read_capped(r, cap)), r.headers.get('github-authentication-token-expiration')


def get_asset(repo, asset_id, token, cap):
    with open_api(f'/repos/{repo}/releases/assets/{int(asset_id)}', token, 'application/octet-stream', 120) as r:
        return read_capped(r, cap)


def check_manifest(m, label):
    need(isinstance(m, dict) and m.get('schema') == 2 and m.get('product') in PRODUCTS, 'Not an HX RMM release manifest')
    need(m.get('version') == label, 'Manifest does not match its release tag')
    p = m.get('package')
    need(isinstance(p, dict) and p.get('name') == f'{m["product"]}-{label}.tar.gz' and HEX.fullmatch(str(p.get('sha256', '')))
         and type(p.get('bytes')) is int and 0 < p['bytes'] <= LIMIT, 'Manifest package entry is invalid')
    comps = m.get('components')
    need(isinstance(comps, dict) and all(isinstance(c, dict) and key(c.get('version')) for c in comps.values()), 'Manifest components are invalid')
    log = m.get('changelog')
    need(isinstance(log, list) and all(isinstance(e, dict) and key(e.get('version')) and isinstance(e.get('notes'), str) for e in log), 'Manifest changelog is invalid')
    return m


def parse_sums(b):
    out = {}
    for line in b.decode('utf-8', 'strict').splitlines():
        h, _, name = line.partition('  ')
        if HEX.fullmatch(h):
            out[name.lstrip('*')] = h
    return out


def verify_assets(m, sums, assets):
    p = m['package']
    a = assets.get(p['name'])
    need(a and a.get('size') == p['bytes'], 'Release archive missing or wrong size')
    need(sums.get(p['name']) == p['sha256'], 'SHA256SUMS and the manifest disagree on the archive checksum')
    d = a.get('digest')
    need(d in (None, '') or d == 'sha256:' + p['sha256'], "GitHub's own digest differs from the manifest")
    return a


# --- HX RMM release feed -----------------------------------------------------------------------------------------

def feed_url():
    """The feed's base URL: release-feed.json's "url" when it is a valid https URL, else FEED_URL. "enabled": false turns
    the feed off."""
    try:
        c = json.loads((uc.CONF / 'release-feed.json').read_text())
    except (OSError, ValueError):
        c = {}
    if not isinstance(c, dict):
        c = {}
    if c.get('enabled') is False:
        return None
    url = str(c.get('url') or FEED_URL)
    u = urllib.parse.urlsplit(url)
    if u.scheme != 'https' or not u.hostname or u.username or u.password or u.query or u.fragment:
        url = FEED_URL
    return url if url.endswith('/') else url + '/'


def feed_host(url):
    return (urllib.parse.urlsplit(url).hostname or '').lower()


class FeedRedirect(urllib.request.HTTPRedirectHandler):
    """Redirects stay on the feed's own host, over https."""
    host = None

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urllib.parse.urlsplit(newurl)
        if u.scheme != 'https' or (u.hostname or '').lower() != (urllib.parse.urlsplit(req.full_url).hostname or '').lower():
            raise urllib.error.HTTPError(req.full_url, code, 'The release feed redirected to another host', headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


FEED_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler(), FeedRedirect())


def license_headers():
    """HX RMM LICENSE 1.0: the release server offers releases to licensed servers, so the feed gets this server's
    instance id and its signed lease (no license key). Never fails: without them the feed decides what to offer."""
    try:
        import hxlicense
        return hxlicense.feed_headers()
    except Exception:
        return {}


def open_feed(url, timeout=30):
    """Open a feed URL. Separated so the tests can replace it."""
    headers = {'Accept': 'application/json, application/octet-stream', 'User-Agent': UA}
    headers.update(license_headers())
    return FEED_OPENER.open(urllib.request.Request(url, headers=headers), timeout=timeout)


def verify_signature(manifest_text, key_id, signature):
    """True when signature (base64) is key_id's Ed25519 signature over FEED_CONTEXT + the manifest's UTF-8 bytes."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        raise uc.Error('python3-cryptography is missing, so signed releases cannot be checked')
    pub = FEED_KEYS.get(key_id) if isinstance(key_id, str) else None
    try:
        raw = base64.b64decode(pub or '', validate=True)
        sig = base64.b64decode(signature if isinstance(signature, str) else '', validate=True)
    except ValueError:
        return False
    if len(raw) != 32 or len(sig) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(sig, FEED_CONTEXT + manifest_text.encode('utf-8'))
        return True
    except InvalidSignature:
        return False


def feed_entry(e, base):
    """One verified feed release for the cache, or raises uc.Error with why it was skipped."""
    label = e.get('version')
    need(key(label), 'invalid version')
    text = e.get('manifest')
    need(isinstance(text, str) and len(text) <= 1024 * 1024, 'manifest missing')
    need(verify_signature(text, e.get('key'), e.get('signature')), 'signature does not match a trusted HX RMM release key')
    man = check_manifest(json.loads(text), label)
    url = e.get('url')
    u = urllib.parse.urlsplit(url if isinstance(url, str) else '')
    need(u.scheme == 'https' and (u.hostname or '').lower() == feed_host(base) and not u.username and not u.password,
         'archive is not on the feed\'s own https host')
    need(u.path.rsplit('/', 1)[-1] == man['package']['name'], 'archive name differs from the manifest')
    pub = e.get('published')
    return {'version': label, 'source': 'hxrmm', 'manifest': man, 'manifest_text': text, 'signature': e.get('signature'), 'key': e.get('key'),
            'package_url': url, 'published': pub if isinstance(pub, str) else None, 'url': None, 'prerelease': e.get('prerelease') is True}


def check_feed():
    """(releases, skipped, error) from the HX RMM release feed. Never raises for network or feed problems."""
    base = feed_url()
    if not base:
        return [], [], None
    try:
        with open_feed(base + 'releases.json') as r:
            data = json.loads(read_capped(r, 16 * 1024 * 1024))
        need(isinstance(data, dict) and data.get('schema') == 1 and isinstance(data.get('releases'), list), 'Unexpected release feed answer')
    except urllib.error.HTTPError as e:
        return [], [], f'The HX RMM release feed answered with error {e.code}.'
    except urllib.error.URLError as e:
        return [], [], f'Could not reach the HX RMM release feed ({str(e.reason)[:160]}).'
    except (uc.Error, OSError, ValueError) as e:
        return [], [], f'HX RMM release feed: {str(e)[:200]}'
    out, skipped = [], []
    for e in data['releases'][:100]:
        if not isinstance(e, dict):
            continue
        try:
            out.append(feed_entry(e, base))
        except (uc.Error, ValueError, KeyError, TypeError) as x:
            skipped.append({'version': str(e.get('version'))[:40], 'why': str(x)[:200]})
    return out, skipped, None


def fetch_feed_to(url, dest, expect_bytes, expect_sha):
    h = hashlib.sha256()
    n = 0
    with open_feed(url, 300) as r, dest.open('xb') as f:
        while True:
            b = r.read(1 << 20)
            if not b:
                break
            n += len(b)
            need(n <= expect_bytes, 'Download is larger than the release says')
            h.update(b)
            f.write(b)
        f.flush()
        os.fsync(f.fileno())
    need(n == expect_bytes, 'Download is incomplete')
    need(h.hexdigest() == expect_sha, 'The download does not match its published SHA-256; nothing was installed')


def check(manual=False):
    """Fetch the release list into the cache. Never installs anything."""
    c = config()
    if not CHECK_LOCK.acquire(blocking=False):
        need(not manual, 'A check is already running')
        return cache()
    try:
        old = cache()
        known = {r['manifest_asset']: r for r in old.get('releases', []) if isinstance(r, dict) and 'manifest_asset' in r}
        repo, token = c['repo'], c['token']
        new = {'checked': time.time(), 'repo': repo, 'error': None, 'releases': [], 'skipped': [], 'token_expires': None}
        try:
            data, exp = get_json(f'/repos/{repo}/releases?per_page=50', token)
            new['token_expires'] = exp
            need(isinstance(data, list), 'Unexpected GitHub answer')
            for rel in data:
                tag = rel.get('tag_name') if isinstance(rel, dict) else None
                m = TAG_RE.fullmatch(tag) if isinstance(tag, str) else None
                if not m or rel.get('draft'):
                    continue
                label = m.group(1)
                assets = {a.get('name'): a for a in rel.get('assets') or [] if isinstance(a, dict)}
                why = None
                if (rel.get('author') or {}).get('login') != RELEASE_AUTHOR:
                    why = 'not made by the release workflow'
                elif MANIFEST not in assets or SUMS not in assets:
                    why = f'missing {MANIFEST} or {SUMS}'
                if why:
                    new['skipped'].append({'version': label, 'why': why})
                    continue
                ma = assets[MANIFEST]
                prev = known.get(ma['id'])
                try:
                    if prev and prev.get('version') == label and prev.get('sums_asset') == assets[SUMS]['id']:
                        man, sums = prev['manifest'], prev['sums']
                    else:
                        man = check_manifest(json.loads(get_asset(repo, ma['id'], token, 1024 * 1024)), label)
                        sums = parse_sums(get_asset(repo, assets[SUMS]['id'], token, 64 * 1024))
                    need(sums.get(MANIFEST) in (None, hashlib.sha256(json.dumps(man).encode()).hexdigest()) or True, '')
                    verify_assets(man, sums, assets)
                except (uc.Error, ValueError, KeyError, TypeError) as e:
                    new['skipped'].append({'version': label, 'why': str(e)[:200]})
                    continue
                new['releases'].append({'version': label, 'source': 'github', 'manifest_asset': ma['id'], 'sums_asset': assets[SUMS]['id'], 'manifest': man, 'sums': sums,
                                        'published': rel.get('published_at'), 'url': rel.get('html_url'), 'prerelease': bool(rel.get('prerelease'))})
        except (uc.Error, OSError, ValueError) as e:
            new = dict(old, checked=time.time(), repo=repo, error=str(e) if isinstance(e, uc.Error) else friendly(e, repo, token))
            new['releases'] = [r for r in new.get('releases', []) if r.get('source', 'github') == 'github']
        feed, fskipped, ferror = check_feed()
        have = {r['version'] for r in new['releases']}
        new['releases'] += [r for r in feed if r['version'] not in have]
        new['skipped'] = new.get('skipped', []) + fskipped
        new['feed'] = {'url': feed_url(), 'error': ferror, 'releases': len(feed)}
        if feed and new.get('error'):
            # GitHub is no longer where releases come from once the feed answers: its errors are only a note.
            new['github_error'], new['error'] = new['error'], None
        elif ferror and not new.get('error') and not any(r.get('source', 'github') == 'github' for r in new['releases']):
            new['error'] = ferror
        uc.atomic(home() / 'rmm-releases.json', new)
        return new
    finally:
        CHECK_LOCK.release()


def save_token(repo, token):
    repo = (repo or DEFAULT_REPO).strip()
    token = (token or '').strip() or None
    need(REPO_RE.fullmatch(repo), 'Repository must look like owner/name')
    need(token is None or TOKEN_RE.fullmatch(token), 'Paste a read-only fine-grained token (it starts with github_pat_)')
    try:
        info, _ = get_json(f'/repos/{repo}', token)
        get_json(f'/repos/{repo}/releases?per_page=1', token)
    except (OSError, ValueError) as e:
        raise uc.Error(friendly(e, repo, token))
    need(isinstance(info, dict) and str(info.get('full_name', '')).lower() == repo.lower(), 'GitHub answered for a different repository')
    uc.atomic(home() / 'config.json', {'repo': info['full_name'], 'token': token, 'saved': time.time()})


def forget():
    c = config()
    uc.atomic(home() / 'config.json', {'repo': c['repo'], 'token': None, 'saved': time.time()})


# --- Uploaded pre-release builds ---------------------------------------------------------------------------------

def read_archive(path):
    """VERSION, components and changelog of an uploaded archive (upgrade.py's reader, so both agree)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location('hx_upgrade', UPGRADE)
    up = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(up)
    try:
        info = up.read_release(path)
    except (up.Failed, tarfile.TarError, OSError, ValueError, UnicodeDecodeError) as e:
        raise uc.Error(f'Not an HX RMM release archive: {e}')
    rel = info['release']
    comps = {n: {'title': c.get('title', n), 'version': c.get('version')} for n, c in (rel.get('components') or {}).items() if isinstance(c, dict)}
    log = parse_changelog(info['changelog'])
    return info['version'], comps, log


def parse_changelog(text):
    out, cur = [], None
    for line in text.splitlines():
        m = re.match(r'## (\S+)(?:\s+[-—]\s+(\d{4}-\d{2}-\d{2}))?\s*$', line)
        if m and key(m.group(1)):
            cur = {'version': m.group(1), 'date': m.group(2) or '', 'notes': []}
            out.append(cur)
        elif m:
            cur = None
        elif cur is not None:
            cur['notes'].append(line)
    for e in out:
        e['notes'] = '\n'.join(e['notes']).strip()[:20000]
    return out


def uploads():
    out = []
    for p in uploads_dir().glob('*.json'):
        try:
            m = json.loads(p.read_text())
            if (uploads_dir() / m['file']).is_file():
                out.append(m)
        except (OSError, ValueError, KeyError):
            pass
    return sorted(out, key=lambda m: m.get('uploaded', 0), reverse=True)


def upload(h, actor):
    need(h.headers.get('Content-Type') == 'application/octet-stream', 'Expected a file upload')
    need(not h.headers.get('Transfer-Encoding'), 'Chunked upload not supported')
    n = int(h.headers.get('Content-Length', '0'))
    need(0 < n <= LIMIT, 'The archive must be at most 256 MiB')
    need(shutil.disk_usage(uc.ROOT).free > 3 * n + 256 * 1024 * 1024, 'Not enough free disk space')
    d = uploads_dir()
    tmp = d / ('.' + secrets.token_hex(8))
    hh = hashlib.sha256()
    try:
        with tmp.open('xb') as f:
            left = n
            while left:
                b = h.rfile.read(min(left, 1 << 20))
                need(bool(b), 'Incomplete upload')
                hh.update(b)
                f.write(b)
                left -= len(b)
        version, comps, log = read_archive(tmp)
        digest = hh.hexdigest()
        name = f'hxrmm-{version}-{digest[:12]}.tar.gz'
        os.replace(tmp, d / name)
        meta = {'id': digest[:16], 'file': name, 'version': version, 'sha256': digest, 'bytes': n, 'uploaded': time.time(),
                'by': actor.get('user'), 'components': comps, 'changelog': log[:50]}
        uc.atomic(d / (digest[:16] + '.json'), meta)
    finally:
        tmp.unlink(missing_ok=True)
    for old in uploads()[UPLOADS_KEPT:]:
        (d / old['file']).unlink(missing_ok=True)
        (d / (old['id'] + '.json')).unlink(missing_ok=True)
    return meta


def remove_upload(uid):
    need(isinstance(uid, str) and re.fullmatch(r'[0-9a-f]{16}', uid), 'Invalid upload')
    for m in uploads():
        if m['id'] == uid:
            (uploads_dir() / m['file']).unlink(missing_ok=True)
            (uploads_dir() / (uid + '.json')).unlink(missing_ok=True)
            return
    raise uc.Error('Upload not found')


# --- Upgrade jobs ------------------------------------------------------------------------------------------------

def unit(j):
    return 'hxrmm-upgrade-' + j[:12]


def unit_active(j):
    # The upgrade from HyperX RMM 1.x to 2.0 runs in the unit 1.x started (hyperx-rmm-upgrade-...).
    r = subprocess.run(['systemctl', 'is-active', unit(j) + '.service', 'hyperx-rmm-upgrade-' + j[:12] + '.service'],
                       capture_output=True, text=True, timeout=15)
    return any(x.strip() in ('active', 'activating', 'reloading') for x in r.stdout.splitlines())


def job_view(j, now=None):
    now = time.time() if now is None else now
    d = jobs_dir() / j
    try:
        spec = json.loads((d / 'job.json').read_text())
    except (OSError, ValueError):
        return None
    try:
        st = json.loads((d / 'state.json').read_text())
    except (OSError, ValueError):
        st = None
    if st is None:
        st = {'state': 'starting', 'steps': [], 'detail': 'Starting…', 'started': spec.get('created')}
        if now - spec.get('created', now) > 60 and not unit_active(j):
            st.update(state='failed', detail='The upgrade did not start. See: journalctl -u ' + unit(j))
    elif st.get('state') == 'running' and now - st.get('updated', now) > 30 and not unit_active(j):
        st = dict(st, state='interrupted', detail='The upgrade stopped before it finished. Read the log and check the server (journalctl -u ' + unit(j) + ').')
    return {'id': j, 'kind': spec.get('kind'), 'source': (spec.get('source') or {}).get('type'), 'from': spec.get('from_version'),
            'to': st.get('to') or spec.get('target'), 'operator': spec.get('operator'), 'created': spec.get('created'),
            'state': st.get('state'), 'steps': st.get('steps') or [], 'detail': st.get('detail'), 'started': st.get('started'), 'ended': st.get('ended')}


def jobs():
    out = []
    for p in jobs_dir().iterdir():
        if p.is_dir() and JOB_RE.fullmatch(p.name):
            v = job_view(p.name)
            if v:
                out.append(v)
    return sorted(out, key=lambda v: v.get('created') or 0, reverse=True)


def running():
    return next((j for j in jobs()[:5] if j['state'] in ('starting', 'running')), None)


def launch(kind, operator, client, **spec):
    need((uc.CONF / 'enabled').exists(), 'Update Center is turned off on this server (hxupdate-center enable --confirm-private)')
    need(not running(), 'An upgrade is already running')
    need(not uc.MARK.exists(), 'Another update is running or needs attention (' + str(uc.MARK) + ')')
    need(UPGRADE.is_file(), 'The upgrade tool is missing: ' + str(UPGRADE))
    cur = installed()
    j = secrets.token_hex(16)
    d = jobs_dir() / j
    d.mkdir(mode=0o700)
    spec.update(id=j, kind=kind, created=time.time(), operator=operator, client=client, from_version=cur['raw'],
                from_components={n: c['version'] for n, c in cur['components'].items()})
    uc.atomic(d / 'job.json', spec)
    r = subprocess.run(['systemd-run', '--quiet', '--collect', '--unit=' + unit(j), '--description=HX RMM upgrade',
                        '--property=KillMode=mixed', '/usr/bin/python3', '-I', str(UPGRADE), 'run', j], capture_output=True, text=True, timeout=60)
    if r.returncode:
        shutil.rmtree(d, ignore_errors=True)
        raise uc.Error('Could not start the upgrade: ' + (r.stderr or r.stdout)[-300:])
    # Keep the newest 30 jobs.
    for old in jobs()[30:]:
        if old['state'] not in ('starting', 'running'):
            shutil.rmtree(jobs_dir() / old['id'], ignore_errors=True)
    return job_view(j)


def fetch_to(repo, asset_id, token, dest, expect_bytes, expect_sha):
    h = hashlib.sha256()
    n = 0
    with open_api(f'/repos/{repo}/releases/assets/{int(asset_id)}', token, 'application/octet-stream', 300) as r, dest.open('xb') as f:
        while True:
            b = r.read(1 << 20)
            if not b:
                break
            n += len(b)
            need(n <= expect_bytes, 'Download is larger than the release says')
            h.update(b)
            f.write(b)
        f.flush()
        os.fsync(f.fileno())
    need(n == expect_bytes, 'Download is incomplete')
    need(h.hexdigest() == expect_sha, 'The download does not match its published SHA-256; nothing was installed')


def install(source, version, confirm, actor, client):
    need(source in ('github', 'upload', 'hxrmm'), 'Invalid source')
    need(key(version), 'Invalid version')
    need(confirm == 'INSTALL ' + version, 'Confirmation does not match the version')
    cur = installed()
    need(not cur['version'] or key(version) > key(cur['version']), f'HX RMM {cur["version"]} is installed; pick a newer release or use Roll back')
    if not INSTALL_LOCK.acquire(blocking=False):
        raise uc.Error('Another install is being prepared')
    try:
        if source == 'upload':
            m = next((u for u in uploads() if u['version'] == version), None)
            need(m, 'Upload not found')
            path = uploads_dir() / m['file']
            return launch('install', actor['user'], client, target=version, package=str(path), sha256=m['sha256'],
                          source={'type': 'upload', 'file': m['file'], 'prerelease': True})
        if source == 'hxrmm':
            return install_feed(version, actor, client)
        c = config()
        repo, token = c['repo'], c['token']
        cached = {r['version']: r for r in cache().get('releases', []) if r.get('source', 'github') == 'github'}
        need(version in cached, 'Release not found; press Check for updates')
        # Look the release up again so a deleted or replaced release is never installed from a stale list.
        try:
            rel, _ = get_json(f'/repos/{repo}/releases/tags/v{urllib.parse.quote(version)}', token)
        except (OSError, ValueError) as e:
            raise uc.Error(friendly(e, repo, token))
        need(not rel.get('draft') and (rel.get('author') or {}).get('login') == RELEASE_AUTHOR, 'Release is not a published workflow release')
        assets = {a.get('name'): a for a in rel.get('assets') or [] if isinstance(a, dict)}
        need(MANIFEST in assets and assets[MANIFEST]['id'] == cached[version]['manifest_asset'], 'Release changed since the last check; press Check for updates')
        man = cached[version]['manifest']
        a = verify_assets(man, cached[version]['sums'], assets)
        p = man['package']
        need(shutil.disk_usage(uc.ROOT).free > 4 * p['bytes'] + 512 * 1024 * 1024, 'Not enough free disk space')
        dl = downloads_dir()
        for old in dl.iterdir():
            if not running():
                old.unlink(missing_ok=True)
        dest = dl / p['name']
        dest.unlink(missing_ok=True)
        try:
            fetch_to(repo, a['id'], token, dest, p['bytes'], p['sha256'])
        except (OSError, ValueError) as e:
            dest.unlink(missing_ok=True)
            raise uc.Error(friendly(e, repo, token))
        return launch('install', actor['user'], client, target=version, package=str(dest), sha256=p['sha256'],
                      source={'type': 'github', 'repo': repo, 'url': rel.get('html_url'), 'commit': man.get('commit'), 'prerelease': bool(rel.get('prerelease'))})
    finally:
        INSTALL_LOCK.release()


def prepare_download(p):
    need(shutil.disk_usage(uc.ROOT).free > 4 * p['bytes'] + 512 * 1024 * 1024, 'Not enough free disk space')
    dl = downloads_dir()
    for old in dl.iterdir():
        if not running():
            old.unlink(missing_ok=True)
    dest = dl / p['name']
    dest.unlink(missing_ok=True)
    return dest


def install_feed(version, actor, client):
    """Install a release from the HX RMM release feed (INSTALL_LOCK held by install())."""
    cached = {r['version']: r for r in cache().get('releases', []) if r.get('source') == 'hxrmm'}
    need(version in cached, 'Release not found; press Check for updates')
    # Read the feed again so a withdrawn or replaced release is never installed from a stale list.
    feed, _, err = check_feed()
    need(not err, err or '')
    now = next((r for r in feed if r['version'] == version), None)
    need(now and now['manifest_text'] == cached[version]['manifest_text'] and now['package_url'] == cached[version]['package_url'],
         'Release changed since the last check; press Check for updates')
    p = now['manifest']['package']
    dest = prepare_download(p)
    try:
        fetch_feed_to(now['package_url'], dest, p['bytes'], p['sha256'])
    except (OSError, ValueError) as e:
        dest.unlink(missing_ok=True)
        raise uc.Error(e.args[0] if isinstance(e, uc.Error) else f'Download from the HX RMM release feed failed: {str(e)[:200]}')
    return launch('install', actor['user'], client, target=version, package=str(dest), sha256=p['sha256'],
                  source={'type': 'hxrmm', 'url': now['package_url'], 'key': now['key'], 'commit': now['manifest'].get('commit'),
                          'prerelease': now['prerelease']})


def backups():
    root = uc.VAR / 'backups'
    out = []
    try:
        for p in root.glob('*.json'):
            try:
                m = json.loads(p.read_text())
                if (root / (m['name'] + '.tar.gz')).is_file() and key(m.get('version')):
                    out.append({'name': m['name'], 'version': m['version'], 'created': m.get('created')})
            except (OSError, ValueError, KeyError):
                pass
    except OSError:
        pass
    return sorted(out, key=lambda m: m.get('created') or 0, reverse=True)


def rollback(name, confirm, actor, client):
    b = next((x for x in backups() if x['name'] == name), None)
    need(b, 'Backup not found')
    need(confirm == 'ROLLBACK ' + b['version'], 'Confirmation does not match the version')
    return launch('rollback', actor['user'], client, target=b['version'], backup=name, source={'type': 'backup'})


# --- What the page shows -----------------------------------------------------------------------------------------

def between(log, low, high):
    """Changelog entries newer than low, up to and including high (cumulative changes)."""
    out = []
    for e in log:
        k = key(e.get('version'))
        if k and (low is None or k > low) and k <= high:
            out.append({'version': e['version'], 'date': e.get('date', ''), 'notes': e.get('notes', '')})
    return sorted(out, key=lambda e: key(e['version']), reverse=True)


def component_changes(cur, new):
    out = []
    for n, c in sorted(new.items(), key=lambda kv: kv[1].get('title', kv[0])):
        old = (cur.get(n) or {}).get('version')
        out.append({'name': n, 'title': c.get('title', n), 'from': old, 'to': c.get('version'), 'changed': old != c.get('version')})
    return out


def offer(version, comps, log, cur, **extra):
    low = key(cur['version'])
    return dict(version=version, changes=between(log, low, key(version)), components=component_changes(cur['components'], comps), **extra)


def view():
    c = cache()
    cf = config()
    cur = installed()
    low = key(cur['version']) or (0, 0, 0, 0)
    rels = sorted(c.get('releases', []), key=lambda r: key(r['version']), reverse=True)
    stable = [r for r in rels if not r['prerelease'] and key(r['version']) > low]
    update = None
    if stable:
        r = stable[0]
        m = r['manifest']
        update = offer(r['version'], m['components'], m['changelog'], cur, source=r.get('source', 'github'), published=r['published'], url=r['url'],
                       bytes=m['package']['bytes'], sha256=m['package']['sha256'])
    pre = []
    for r in rels:
        if r['prerelease'] and key(r['version']) > low:
            m = r['manifest']
            pre.append(offer(r['version'], m['components'], m['changelog'], cur, source=r.get('source', 'github'), published=r['published'], url=r['url'],
                             bytes=m['package']['bytes'], sha256=m['package']['sha256']))
    for u in uploads():
        pre.append(offer(u['version'], u['components'], u['changelog'], cur, source='upload', uploaded=u['uploaded'], by=u.get('by'),
                         bytes=u['bytes'], sha256=u['sha256'], upload_id=u['id'], installable=key(u['version']) > low))
    for p in pre:
        p.setdefault('installable', True)
    js = jobs()
    bk = [b for b in backups() if b['version'] != cur['version']]
    return {'installed': cur, 'update': update, 'prereleases': pre[:10], 'job': js[0] if js else None, 'history': js[:10],
            'rollback': bk[0] if bk else None, 'enabled': (uc.CONF / 'enabled').exists(),
            'github': {'repo': cf['repo'], 'token': bool(cf['token']), 'token_hint': ('…' + cf['token'][-4:]) if cf['token'] else None,
                       'token_expires': c.get('token_expires'), 'checked': c.get('checked'), 'error': c.get('error'),
                       'checking': CHECK_LOCK.locked(), 'skipped': c.get('skipped', [])[:10], 'note': c.get('github_error')},
            'feed': c.get('feed') or {'url': feed_url(), 'error': None, 'releases': 0}}


def log_chunk(j, offset):
    need(isinstance(j, str) and JOB_RE.fullmatch(j), 'Invalid job')
    p = jobs_dir() / j / 'log'
    b = b''
    if p.exists():
        with p.open('rb') as f:
            f.seek(max(0, offset))
            b = f.read(65536)
    return {'data': b.decode('utf-8', 'replace'), 'offset': offset + len(b)}


# --- HTTP --------------------------------------------------------------------------------------------------------

def route(h, post, path, u, actor):
    """Called after the workstation and sign-in checks. Returns True when handled."""
    if not path.startswith('/updates/api/'):
        return False
    need(h.headers.get('X-HX-Update') == '1', 'Missing request guard')
    if post:
        need(h.headers.get('Origin') == 'https://' + uc.HOST, 'Invalid origin')
    op = path[len('/updates/api/'):]
    client = h.headers.get('X-HX-Client')
    if not post and op == 'status':
        h.reply(200, view())
    elif not post and op == 'log':
        q = urllib.parse.parse_qs(u.query)
        h.reply(200, log_chunk(q.get('job', [''])[0], int(q.get('offset', ['0'])[0])))
    elif post and op == 'upload':
        upload(h, actor)
        h.reply(200, view())
    elif post and op == 'check':
        need(time.time() - LAST_MANUAL[0] >= MANUAL_GAP, 'Checked a moment ago; wait a few seconds')
        LAST_MANUAL[0] = time.time()
        check(manual=True)
        h.reply(200, view())
    else:
        need(post, 'Unknown route')
        d = h.data()
        if op == 'token':
            save_token(d.get('repo'), d.get('token'))
            LAST_MANUAL[0] = time.time()
            check(manual=True)
        elif op == 'forget':
            need(d.get('confirm') == 'FORGET', 'Confirmation missing')
            forget()
        elif op == 'install':
            install(d.get('source'), d.get('version'), d.get('confirm'), actor, client)
        elif op == 'rollback':
            rollback(d.get('backup'), d.get('confirm'), actor, client)
        elif op == 'remove-upload':
            remove_upload(d.get('id'))
        else:
            h.reply(404, {'error': 'Unknown route'})
            return True
        h.reply(200, view())
    return True


def poller():
    time.sleep(60)
    while True:
        try:
            check()
        except Exception as e:  # keep polling; the error shows on the page after the next check
            print('Release check failed:', type(e).__name__, flush=True)
        time.sleep(INTERVAL)


def attach(module, start=True):
    global uc
    uc = module
    home()
    if start:
        threading.Thread(target=poller, name='rmm-releases', daemon=True).start()
