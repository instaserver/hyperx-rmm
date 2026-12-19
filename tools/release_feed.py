#!/usr/bin/env python3
"""Sign releases into the HX RMM release feed that Update Center reads (releases.hxrmm.app).

The feed is one JSON file, releases.json, next to the release archives:

  {"schema": 1, "releases": [{"version", "prerelease", "published", "manifest", "key", "signature", "url"}, ...]}

"manifest" is the release manifest (dist/hyperx-rmm-release.json, or hxrmm-release.json from HX RMM 2.0) as text,
exactly as signed. "signature" is the Ed25519 signature, base64, over b'hxrmm-release-manifest\\n' + that text in
UTF-8, made with the private key whose public half is FEED_KEYS[key] in src/update-center/releases.py. "url" is the
archive's https URL on the feed's own host. Update Center skips any entry that does not verify.

  python3 tools/release_feed.py sign --key release-signing.key --manifest dist/hyperx-rmm-release.json \\
      --base-url https://releases.hxrmm.app/v1/files/ --feed releases.json [--prerelease]
  python3 tools/release_feed.py verify --feed releases.json
  python3 tools/release_feed.py publish --key release-signing.key --version 2.0.0-Build001 --target hxdeploy@HOST [--prerelease]

publish is the usual way from HX RMM 2.0: the release workflow has uploaded hxrmm-<VERSION>.tar.gz and
hxrmm-<VERSION>-release.json to https://releases.hxrmm.app/v1/files/. publish downloads that manifest and the archive,
checks the archive against the manifest, signs the manifest into the live releases.json, verifies every entry, and
uploads the new releases.json over SSH (rsync to the hxdeploy account, whose root is /srv/hxrmm). Run it again without
--prerelease to promote a tested pre-release: the entry is replaced, its publish date kept.
  python3 tools/release_feed.py public-key --key release-signing.key

The private key (openssl genpkey -algorithm ed25519) stays with the publisher; never commit it.
"""
import argparse, base64, importlib.util, json, pathlib, sys, time, types

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONTEXT = b'hxrmm-release-manifest\n'


def releases_module():
    spec = importlib.util.spec_from_file_location('hx_releases_feed', ROOT / 'src' / 'update-center' / 'releases.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def load_key(path):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    k = load_pem_private_key(pathlib.Path(path).read_bytes(), password=None)
    if not isinstance(k, Ed25519PrivateKey):
        raise SystemExit('The key is not an Ed25519 private key (openssl genpkey -algorithm ed25519)')
    return k


def public_b64(k):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return base64.b64encode(k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


def key_id_for(k):
    pub = public_b64(k)
    ids = [i for i, p in releases_module().FEED_KEYS.items() if p == pub]
    if not ids:
        raise SystemExit('This key is not in FEED_KEYS (src/update-center/releases.py); servers would skip the release')
    return ids[0]


def read_feed(path):
    p = pathlib.Path(path)
    if not p.exists():
        return {'schema': 1, 'releases': []}
    f = json.loads(p.read_text())
    if not (isinstance(f, dict) and f.get('schema') == 1 and isinstance(f.get('releases'), list)):
        raise SystemExit(f'{p} is not a release feed')
    return f


def sign(args):
    k = load_key(args.key)
    kid = key_id_for(k)
    text = pathlib.Path(args.manifest).read_text(encoding='utf-8')
    m = json.loads(text)
    version, name = m['version'], m['package']['name']
    entry = {'version': version, 'prerelease': bool(args.prerelease), 'published': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
             'manifest': text, 'key': kid, 'signature': base64.b64encode(k.sign(CONTEXT + text.encode('utf-8'))).decode(),
             'url': args.base_url.rstrip('/') + '/' + name}
    feed = read_feed(args.feed)
    old = next((e for e in feed['releases'] if e.get('version') == version), None)
    if old and old.get('manifest') == text:
        entry['published'] = old.get('published', entry['published'])
    feed['releases'] = [entry] + [e for e in feed['releases'] if e.get('version') != version]
    feed['releases'].sort(key=lambda e: tuple(int(x) for x in releases_module().LABEL_RE.fullmatch(e['version']).groups()), reverse=True)
    pathlib.Path(args.feed).write_text(json.dumps(feed, indent=1) + '\n')
    print(f'Signed {version} with {kid} into {args.feed}')


def fetch(url, cap):
    import urllib.request
    req = urllib.request.Request(url, headers={'User-Agent': 'HX-RMM-release-feed/1.0', 'Cache-Control': 'no-cache'})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read(cap + 1)
    if len(data) > cap:
        raise SystemExit(f'{url} is larger than expected')
    return data


def publish(args):
    import hashlib, subprocess, tempfile, urllib.error
    base = args.base_url.rstrip('/') + '/'
    files = base + 'files/'
    with tempfile.TemporaryDirectory(prefix='hx-feed-') as td:
        d = pathlib.Path(td)
        manifest = d / f'hxrmm-{args.version}-release.json'
        manifest.write_bytes(fetch(files + manifest.name, 1024 * 1024))
        m = json.loads(manifest.read_text(encoding='utf-8'))
        if m.get('version') != args.version:
            raise SystemExit(f'{manifest.name} is for {m.get("version")}, not {args.version}')
        pkg = m['package']
        archive = fetch(files + pkg['name'], 512 * 1024 * 1024)
        if len(archive) != pkg['bytes'] or hashlib.sha256(archive).hexdigest() != pkg['sha256']:
            raise SystemExit(f'{pkg["name"]} on the release server does not match its manifest; not published')
        feed = d / 'releases.json'
        try:
            feed.write_bytes(fetch(base + 'releases.json', 16 * 1024 * 1024))
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
            print('No releases.json yet: starting the feed')
        sign(argparse.Namespace(key=args.key, manifest=str(manifest), base_url=files, feed=str(feed), prerelease=args.prerelease))
        if verify(argparse.Namespace(feed=str(feed), base=base)):
            raise SystemExit('The new feed does not verify; nothing uploaded')
        if args.dry_run:
            print(feed.read_text()[:2000]); return 0
        ssh = ['-e', 'ssh -o IdentitiesOnly=yes -i ' + args.identity] if args.identity else []
        # Upload into the directory: rsync 3.5's rrsync (--confine-root) cannot replace a file named as the destination.
        subprocess.run(['rsync', *ssh, '--chmod=F644', str(feed), args.target + ':releases/v1/'], check=True)
        print(f'Published {args.version}{" as a pre-release" if args.prerelease else ""}: servers see it at their next check')
    return 0


def verify(args):
    RL = releases_module()
    if RL.uc is None:
        RL.uc = types.SimpleNamespace(Error=type('Error', (Exception,), {}))
    base = RL.FEED_URL
    bad = 0
    for e in read_feed(args.feed)['releases']:
        try:
            r = RL.feed_entry(e, args.base or base)
            print(f'ok    {r["version"]}{" (pre-release)" if r["prerelease"] else ""}  key {r["key"]}')
        except (RL.uc.Error, ValueError, KeyError, TypeError) as x:
            bad += 1
            print(f'FAIL  {e.get("version")}: {x}')
    return 1 if bad else 0


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = ap.add_subparsers(dest='cmd', required=True)
    s = sub.add_parser('sign')
    s.add_argument('--key', required=True)
    s.add_argument('--manifest', required=True)
    s.add_argument('--base-url', required=True)
    s.add_argument('--feed', required=True)
    s.add_argument('--prerelease', action='store_true')
    v = sub.add_parser('verify')
    v.add_argument('--feed', required=True)
    v.add_argument('--base', help='feed base URL the archive URLs must be on (default: the built-in feed URL)')
    p = sub.add_parser('publish')
    p.add_argument('--key', required=True)
    p.add_argument('--version', required=True)
    p.add_argument('--target', required=True, help='user@host of the hxdeploy account (rrsync, rooted at /srv/hxrmm)')
    p.add_argument('--identity', help='SSH private key for the upload (default: your SSH configuration)')
    p.add_argument('--base-url', default='https://releases.hxrmm.app/v1/')
    p.add_argument('--prerelease', action='store_true')
    p.add_argument('--dry-run', action='store_true', help='sign and verify, print the feed, upload nothing')
    k = sub.add_parser('public-key')
    k.add_argument('--key', required=True)
    a = ap.parse_args(argv)
    if a.cmd == 'sign':
        sign(a)
        return 0
    if a.cmd == 'verify':
        return verify(a)
    if a.cmd == 'publish':
        return publish(a)
    print(public_b64(load_key(a.key)))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
