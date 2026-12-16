"""Signed offline feed bundles for Vulnerability Intelligence on servers without internet access.

A bundle is an uncompressed tar file:

  manifest.json   {"format": "hyperx-rmm-vuln-bundle", "schema": 1, "created": epoch, "request": {...},
                   "attribution": [...], "files": {"osv/Debian_all.zip": {"sha256": "...", "size": n}, ...}}
  manifest.sig    Ed25519 signature of manifest.json (openssl pkeyutl -rawin)
  signing.pub     the signer's public key (for information only: the server checks against the key it trusts)
  files/...       the feed files, laid out like /var/lib/hyperx-rmm/vuln/feeds/

The offline server trusts one public key (`hyperx-rmm-vuln bundle trust`, kept in
/etc/hyperx-rmm/integrations/vulnerability-bundle.pub). An import checks the signature with that key, then the size and
SHA-256 of every file, refuses anything not listed in the manifest, links, absolute paths and "..", and refuses a bundle
older than the one already imported (unless --allow-older). Only then are the files copied into the feeds folder.
Signing and checking use the openssl command (Ed25519), as elsewhere in HyperX RMM. Standard library only.
"""
import hashlib, io, json, os, pathlib, re, shutil, subprocess, tarfile, tempfile, time

FORMAT = 'hyperx-rmm-vuln-bundle'
OPENSSL = os.environ.get('HX_OPENSSL', '/usr/bin/openssl')
TRUSTED = 'vulnerability-bundle.pub'
REL = re.compile(r'[A-Za-z0-9][A-Za-z0-9._ -]{0,120}(?:/[A-Za-z0-9][A-Za-z0-9._ -]{0,120}){0,3}')
MAX_FILES = 2000
MAX_FILE = 2 * 1024 ** 3
MAX_MANIFEST = 4 * 1024 * 1024


class BundleError(ValueError): pass


def need(ok, msg):
    if not ok: raise BundleError(msg)


def _openssl(*args, data=None):
    r = subprocess.run([OPENSSL, *args], input=data, capture_output=True, timeout=60)
    return r.returncode, r.stdout, r.stderr.decode('utf-8', 'replace').strip()[-300:]


def default_key():
    if os.geteuid() == 0 and pathlib.Path('/etc/hyperx-rmm').is_dir(): return pathlib.Path('/etc/hyperx-rmm/integrations/vulnerability-bundle-signing.key')
    return pathlib.Path.home() / '.config' / 'hyperx-rmm' / 'vulnerability-bundle-signing.key'


def public_pem(path, private=True):
    if not private:
        try: raw = pathlib.Path(path).read_bytes()[:64 * 1024]
        except OSError as e: raise BundleError('Cannot read the key: ' + e.strerror) from None
        # Newer openssl versions derive a public key from a private key file: refuse it outright, so the private
        # signing key is never copied onto the server by mistake.
        need(b'PRIVATE KEY' not in raw and raw.lstrip().startswith(b'-----BEGIN PUBLIC KEY-----'), 'Give the public key (signing.pub), not the private signing key')
    rc, out, err = _openssl('pkey', *(() if private else ('-pubin',)), '-in', str(path), '-pubout')
    need(rc == 0, 'Not a readable key: ' + err)
    rc, text, _ = _openssl('pkey', '-pubin', '-noout', '-text', data=out)
    need(rc == 0 and b'ED25519' in text.upper(), 'The key must be an Ed25519 key')
    return out


def fingerprint(pem):
    rc, der, err = _openssl('pkey', '-pubin', '-outform', 'DER', data=pem)
    need(rc == 0, 'Not a public key: ' + err)
    h = hashlib.sha256(der).hexdigest().upper()
    return ':'.join(h[i:i + 2] for i in range(0, 32, 2))  # the first 16 bytes, enough to compare by eye


def ensure_key(key):
    """Create an Ed25519 signing key (0600) and its .pub next to it when missing. Returns the public key PEM."""
    if not key.exists():
        key.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        old = os.umask(0o077)
        try:
            rc, _, err = _openssl('genpkey', '-algorithm', 'ed25519', '-out', str(key))
        finally: os.umask(old)
        need(rc == 0, 'Could not create the signing key: ' + err)
        os.chmod(key, 0o600)
    pem = public_pem(key)
    pub = key.with_suffix('.pub')
    if not pub.exists() or pub.read_bytes() != pem: pub.write_bytes(pem)
    return pem


def sign(key, data):
    with tempfile.TemporaryDirectory() as t:
        m = pathlib.Path(t) / 'm'; s = pathlib.Path(t) / 's'; m.write_bytes(data)
        rc, _, err = _openssl('pkeyutl', '-sign', '-inkey', str(key), '-rawin', '-in', str(m), '-out', str(s))
        need(rc == 0, 'Could not sign the bundle: ' + err)
        return s.read_bytes()


def verify(pem, data, sig):
    with tempfile.TemporaryDirectory() as t:
        k = pathlib.Path(t) / 'k'; m = pathlib.Path(t) / 'm'; s = pathlib.Path(t) / 's'
        k.write_bytes(pem); m.write_bytes(data); s.write_bytes(sig)
        rc, _, _ = _openssl('pkeyutl', '-verify', '-pubin', '-inkey', str(k), '-rawin', '-in', str(m), '-sigfile', str(s))
        return rc == 0


def _sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()


def create(stage, out, key, extra, now=None):
    """Sign every file under stage into the bundle at out."""
    now = now or time.time(); pem = ensure_key(key)
    files = {}
    for p in sorted(stage.rglob('*')):
        if not p.is_file() or p.is_symlink(): continue
        rel = p.relative_to(stage).as_posix(); need(REL.fullmatch(rel) and '..' not in rel.split('/'), 'Unexpected file name in the bundle: ' + rel)
        files[rel] = dict(sha256=_sha256(p), size=p.stat().st_size)
    need(files, 'Nothing was downloaded: the bundle would be empty')
    manifest = json.dumps(dict(format=FORMAT, schema=1, created=now, files=files, **extra), sort_keys=True, indent=1).encode()
    sig = sign(key, manifest)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name('.' + out.name + '.tmp')
    with tarfile.open(tmp, 'w', format=tarfile.PAX_FORMAT) as tf:
        for name, data in (('manifest.json', manifest), ('manifest.sig', sig), ('signing.pub', pem)):
            ti = tarfile.TarInfo(name); ti.size = len(data); ti.mtime = int(now); ti.mode = 0o644; tf.addfile(ti, io.BytesIO(data))
        for rel in files:
            ti = tf.gettarinfo(str(stage / rel), 'files/' + rel); ti.uid = ti.gid = 0; ti.uname = ti.gname = ''; ti.mode = 0o644
            with open(stage / rel, 'rb') as f: tf.addfile(ti, f)
    os.replace(tmp, out)
    return dict(files=len(files), bytes=sum(f['size'] for f in files.values()), fingerprint=fingerprint(pem), public_key=str(key.with_suffix('.pub')))


def trust(pub, integrations):
    """Trust one Ed25519 public key for imports. Replaces the previous one."""
    pem = public_pem(pub, private=False)
    integrations.mkdir(parents=True, exist_ok=True, mode=0o700)
    dest = integrations / TRUSTED; tmp = dest.with_name('.' + TRUSTED + '.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as f: f.write(pem)
    os.replace(tmp, dest)
    return fingerprint(pem)


def trusted_fingerprint(integrations):
    try: return fingerprint((integrations / TRUSTED).read_bytes())
    except (OSError, BundleError): return None


def imported(feeds):
    try:
        d = json.loads((feeds / 'bundle.json').read_text())
        return d if isinstance(d, dict) else None
    except (OSError, ValueError): return None


def install(bundle, integrations, feeds, allow_older=False, now=None):
    now = now or time.time()
    try: pem = (integrations / TRUSTED).read_bytes()
    except OSError: raise BundleError('No bundle signing key is trusted yet. Run: hyperx-rmm-vuln bundle trust signing.pub') from None
    need(bundle.is_file(), 'No such file: ' + str(bundle))
    try: tf = tarfile.open(bundle, 'r:')
    except tarfile.TarError: raise BundleError('Not a HyperX RMM feed bundle (not a tar file)') from None
    stage = pathlib.Path(tempfile.mkdtemp(prefix='.bundle-import-', dir=str(feeds.parent) if feeds.parent.is_dir() else None))
    try:
        with tf:
            members = {}
            for m in tf:
                need(m.isfile(), 'The bundle holds something other than plain files: ' + m.name[:120])
                need(m.name not in members, 'Duplicate file in the bundle: ' + m.name[:120])
                members[m.name] = m
                need(len(members) <= MAX_FILES + 3, 'Too many files in the bundle')
            for name in ('manifest.json', 'manifest.sig'):
                need(name in members and members[name].size <= MAX_MANIFEST, 'The bundle has no ' + name)
            data = tf.extractfile(members['manifest.json']).read(); sig = tf.extractfile(members['manifest.sig']).read()
            need(verify(pem, data, sig), 'The signature does not match the trusted key (%s). The bundle was changed, or signed with another key.' % fingerprint(pem))
            man = json.loads(data)
            need(isinstance(man, dict) and man.get('format') == FORMAT and man.get('schema') == 1, 'Unknown bundle format')
            need(isinstance(man.get('created'), (int, float)) and man['created'] <= now + 86400, 'The bundle has an invalid creation time')
            prev = imported(feeds)
            if prev and not allow_older: need(man['created'] >= (prev.get('created') or 0), 'This bundle is older than the one already imported (use --allow-older to go back)')
            files = man.get('files')
            need(isinstance(files, dict) and 0 < len(files) <= MAX_FILES, 'The bundle lists no files')
            extra = set(members) - {'manifest.json', 'manifest.sig', 'signing.pub'} - {'files/' + r for r in files}
            need(not extra, 'The bundle holds files its manifest does not list: ' + ', '.join(sorted(extra)[:3]))
            for rel, f in sorted(files.items()):
                need(isinstance(rel, str) and REL.fullmatch(rel) and '..' not in rel.split('/') and rel not in ('bundle.json', 'meta.json', 'status.json'), 'Unsafe file name in the bundle: ' + str(rel)[:120])
                need(isinstance(f, dict) and type(f.get('size')) is int and 0 <= f['size'] <= MAX_FILE and isinstance(f.get('sha256'), str), 'Invalid manifest entry: ' + rel)
                m = members.get('files/' + rel); need(m is not None and m.size == f['size'], 'Missing or wrong-sized file: ' + rel)
                dest = stage / rel; dest.parent.mkdir(parents=True, exist_ok=True); h = hashlib.sha256()
                with tf.extractfile(m) as src, open(dest, 'wb') as out:
                    for b in iter(lambda: src.read(1 << 20), b''): h.update(b); out.write(b)
                need(h.hexdigest() == f['sha256'], 'Checksum mismatch: ' + rel)
        feeds.mkdir(parents=True, exist_ok=True)
        for rel in files:
            (feeds / rel).parent.mkdir(parents=True, exist_ok=True); os.replace(stage / rel, feeds / rel); os.chmod(feeds / rel, 0o600)
        info = dict(created=man['created'], imported=now, files=len(files), bytes=sum(f['size'] for f in files.values()), fingerprint=fingerprint(pem),
                    request=man.get('request') if isinstance(man.get('request'), dict) else {}, tool=str(man.get('tool', ''))[:20])
        tmp = feeds / '.bundle.json.tmp'; tmp.write_text(json.dumps(info)); os.chmod(tmp, 0o600); os.replace(tmp, feeds / 'bundle.json')
        return info
    finally:
        shutil.rmtree(stage, ignore_errors=True)
