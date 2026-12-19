#!/bin/sh
# HX RMM one-line installer, served as https://releases.hxrmm.app/install.sh:
#
#   curl -fsSL https://releases.hxrmm.app/install.sh | sh
#
# Run as root on Debian 13. It reads the signed release feed (v1/releases.json), checks the Ed25519 signature of the
# newest general release against the public key below (the same FEED_KEYS as src/update-center/releases.py), downloads
# that archive, checks its size and SHA-256 against the signed manifest, unpacks it in /root and runs its installer.
#
#   ... | sh -s -- 2.0.3-Build019     install that release instead of the newest one
#   ... | sh -s -- --prerelease       the newest release, pre-releases included
#
# Everything runs inside main(), called on the last line, so a partial download runs nothing.
set -eu

main() {
  base=https://releases.hxrmm.app/v1
  want=${HXRMM_VERSION:-}
  pre=0
  for a in "$@"; do
    case $a in
      --prerelease) pre=1 ;;
      -*) echo "HX RMM install: unknown option $a" >&2; exit 2 ;;
      *) want=$a ;;
    esac
  done
  [ "$(id -u)" -eq 0 ] || { echo "HX RMM install: run as root (su -, then run the command again)" >&2; exit 1; }
  if ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import cryptography' >/dev/null 2>&1 \
      || ! command -v curl >/dev/null 2>&1; then
    command -v apt-get >/dev/null 2>&1 || { echo "HX RMM install: Debian 13 is required" >&2; exit 1; }
    echo "Installing python3, python3-cryptography and curl..."
    DEBIAN_FRONTEND=noninteractive apt-get update -q
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends python3 python3-cryptography curl ca-certificates
  fi
  work=$(mktemp -d /tmp/hxrmm-install.XXXXXX)
  trap 'rm -rf "$work"' EXIT
  curl -fsSL -H 'Cache-Control: no-cache' "$base/releases.json" -o "$work/releases.json"
  # Prints "<version> <archive url> <sha256> <bytes>" for the chosen, verified release.
  python3 -I - "$work/releases.json" "$want" "$pre" > "$work/pick" <<'EOF'
import base64, json, re, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
KEYS = {'hx-release-1': 'rj2BUNrDdTM0y/m/ZnYxXz+PhWYIjouB6UFbIviudv8='}
LABEL = re.compile(r'(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})-Build(\d{3,5})\Z')
URL = re.compile(r'https://releases\.hxrmm\.app/v1/files/hxrmm-[0-9A-Za-z.-]+\.tar\.gz\Z')
path, want, pre = sys.argv[1], sys.argv[2], sys.argv[3] == '1'
if want and not LABEL.match(want):
    sys.exit('HX RMM install: %s is not a release version (like 2.0.3-Build019)' % want)
feed = json.load(open(path))
best = None
for e in feed.get('releases', []) if isinstance(feed, dict) and feed.get('schema') == 1 else []:
    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(KEYS[e['key']], validate=True))
        key.verify(base64.b64decode(e['signature'], validate=True), b'hxrmm-release-manifest\n' + e['manifest'].encode('utf-8'))
        m = json.loads(e['manifest'])
        v, pkg = m['version'], m['package']
        ok = (v == e['version'] and LABEL.match(v) and URL.match(e['url']) and e['url'].endswith('/' + pkg['name'])
              and re.fullmatch(r'[0-9a-f]{64}', pkg['sha256']) and isinstance(pkg['bytes'], int))
    except (KeyError, TypeError, ValueError, InvalidSignature):
        ok = False
    if not ok:
        continue
    if want and v != want or not want and e.get('prerelease') and not pre:
        continue
    order = tuple(int(x) for x in LABEL.match(v).groups())
    if best is None or order > best[0]:
        best = (order, v, e['url'], pkg['sha256'], pkg['bytes'])
if best is None:
    sys.exit('HX RMM install: no signed release %sfound in the feed' % (want + ' ' if want else ''))
print(*best[1:])
EOF
  read -r version url sha bytes < "$work/pick"
  echo "Downloading HX RMM $version (signature checked)..."
  curl -fSL --progress-bar "$url" -o "$work/hxrmm.tar.gz"
  [ "$(wc -c < "$work/hxrmm.tar.gz" | tr -d ' ')" = "$bytes" ] || { echo "HX RMM install: the download has the wrong size" >&2; exit 1; }
  echo "$sha  $work/hxrmm.tar.gz" | sha256sum -c --quiet - || { echo "HX RMM install: the download does not match its signed SHA-256" >&2; exit 1; }
  echo "Archive checked: SHA-256 $sha"
  cd /root
  rm -rf "hxrmm-$version"
  tar xzf "$work/hxrmm.tar.gz"
  [ -x "hxrmm-$version/installer/install.sh" ] || { echo "HX RMM install: the archive has no installer" >&2; exit 1; }
  "./hxrmm-$version/installer/install.sh"
}

main "$@"
