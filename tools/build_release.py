#!/usr/bin/env python3
"""Build the cumulative release: one archive with every component, its manifest and checksums.

  dist/hyperx-rmm-<VERSION>.tar.gz   unpacks to hyperx-rmm-<VERSION>/ (VERSION, RELEASE.json, CHANGELOG.md, README.md,
                                     installer/, src/, packaging/)
  dist/hyperx-rmm-release.json       what Update Center reads: version, component versions, the changelog, the
                                     archive's size and SHA-256
  dist/SHA256SUMS                    checksums of both

The archive is byte-for-byte reproducible from the same files (fixed owners, times and gzip header), so a build
tested as a pre-release is the build that is released.

New server:  tar xzf hyperx-rmm-<VERSION>.tar.gz && sudo ./hyperx-rmm-<VERSION>/installer/install.sh
Upgrade:     Update Center, or  sudo hyperx-rmm-upgrade install hyperx-rmm-<VERSION>.tar.gz
"""
import gzip, hashlib, json, os, pathlib, subprocess, sys, tarfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'tools'))
import release as R  # noqa: E402

INCLUDE = ('VERSION', 'RELEASE.json', 'CHANGELOG.md', 'README.md', 'LICENSE', 'installer', 'src', 'packaging')
MANIFEST = 'hyperx-rmm-release.json'


def files():
    """Tracked files only, so nothing local (keys, caches) can slip into a release."""
    out = subprocess.run(['git', 'ls-files', '--', *INCLUDE], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return sorted(f for f in out.splitlines() if f)


def commit():
    if os.environ.get('GITHUB_SHA'):
        return os.environ['GITHUB_SHA']
    r = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else None


def manifest(version, package, digest, size):
    m = R.load()
    return {
        'schema': 2, 'product': 'hyperx-rmm', 'version': version, 'build': R.parse(version)[3], 'commit': commit(),
        'components': {n: {'title': c['title'], 'version': c['version']} for n, c in m['components'].items()},
        'agent_update_number': m['components'].get('agent', {}).get('update_number'),
        'agent_labels': m.get('agent_labels', {}),
        'changelog': [{'version': v, 'date': d, 'notes': n[:20000]} for v, d, n in R.changelog()[:200]],
        'package': {'name': package, 'sha256': digest, 'bytes': size},
    }


def build(out_dir):
    version = (ROOT / 'VERSION').read_text().strip()
    R.parse(version)
    top = f'hyperx-rmm-{version}'
    out_dir = pathlib.Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / f'{top}.tar.gz'
    with open(target, 'wb') as raw, gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as gz, \
            tarfile.open(fileobj=gz, mode='w', format=tarfile.PAX_FORMAT) as tar:
        for rel in files():
            path = ROOT / rel
            info = tar.gettarinfo(str(path), arcname=f'{top}/{rel}')
            info.uid = info.gid = 0
            info.uname = info.gname = 'root'
            info.mtime = 0
            info.mode = 0o755 if path.stat().st_mode & 0o111 else 0o644
            info.pax_headers = {}
            with path.open('rb') as f:
                tar.addfile(info, f)
    data = target.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    m = manifest(version, target.name, digest, len(data))
    (out_dir / MANIFEST).write_text(json.dumps(m, indent=2) + '\n')
    sums = ''.join(f'{hashlib.sha256((out_dir / n).read_bytes()).hexdigest()}  {n}\n' for n in (target.name, MANIFEST))
    (out_dir / 'SHA256SUMS').write_text(sums)
    (out_dir / f'{top}.tar.gz.sha256').unlink(missing_ok=True)
    print(target)
    return target


if __name__ == '__main__':
    build(sys.argv[1] if len(sys.argv) > 1 else ROOT / 'dist')
