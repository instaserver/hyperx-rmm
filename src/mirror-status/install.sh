#!/bin/sh
# HyperX mirror status service: install or update on a Proxmox Offline Mirror host. Run as root on the mirror host.
# Usually started from the HyperX RMM server with: sudo hxmirror install-status root@MIRROR-HOST
#
#   install.sh --allow 192.0.2.10 [--allow ADDRESS ...] [--port 61209] [--mirror-root DIR] [--require-mount]
#              [--sync-unit NAME.service] [--sync-timer NAME.timer] [--maintenance-unit NAME.service]
#
# Without --sync-unit/--sync-timer it uses proxmox-mirror-sync.service/.timer when they exist. Running it again keeps
# the settings and adds new --allow addresses. Replaces HyperX Ops' hyperx-pom-health service (same JSON, same port)
# and keeps its allowed addresses.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "Run as root." >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 is missing: apt-get install -y python3" >&2; exit 1; }
command -v proxmox-offline-mirror >/dev/null || echo "Note: proxmox-offline-mirror is not installed here; the status will show no repositories until it is." >&2
exec python3 -I - "$HERE" "$@" <<'PY'
import argparse, json, os, pathlib, re, shutil, subprocess, sys
here = pathlib.Path(sys.argv[1]); argv = sys.argv[2:]
ap = argparse.ArgumentParser(prog='install.sh')
ap.add_argument('--allow', action='append', default=[]); ap.add_argument('--port', type=int)
ap.add_argument('--mirror-root'); ap.add_argument('--require-mount', action='store_true')
ap.add_argument('--sync-unit'); ap.add_argument('--sync-timer'); ap.add_argument('--maintenance-unit')
o = ap.parse_args(argv)
import ipaddress
for a in o.allow: ipaddress.ip_address(a)
OPT = pathlib.Path('/opt/hyperx-mirror-status'); ETC = pathlib.Path('/etc/hyperx-mirror-status'); CONF = ETC / 'config.json'
UNITS = pathlib.Path('/etc/systemd/system')
def unit_exists(name): return bool(name) and subprocess.run(['systemctl', 'cat', name], capture_output=True).returncode == 0
cfg = json.loads(CONF.read_text()) if CONF.exists() else {}
allowed = set(cfg.get('allowed', []))
old = pathlib.Path('/opt/hyperx-pom-health/health.py')
if old.exists():  # HyperX Ops' original service: keep who could read it, then retire it (same port)
    m = re.search(r'^ALLOWED\s*=\s*\{([^}]*)\}', old.read_text(), re.M)
    if m: allowed |= {x for x in re.findall(r"'([^']+)'", m.group(1)) if x not in ('127.0.0.1', '::1')}
    for u in ('hyperx-pom-health-api.service', 'hyperx-pom-health-collect.timer'):
        subprocess.run(['systemctl', 'disable', '--now', u], capture_output=True)
    print('Replaced the old hyperx-pom-health service (files left in /opt/hyperx-pom-health).')
allowed |= set(o.allow)
if not allowed: sys.exit('Give the RMM server address: --allow ADDRESS')
cfg['allowed'] = sorted(allowed)
if o.port: cfg['port'] = o.port
if o.mirror_root: cfg['mirror_root'] = o.mirror_root
if o.require_mount: cfg['require_mount'] = True
for key, val, auto in (('sync_unit', o.sync_unit, 'proxmox-mirror-sync.service'), ('sync_timer', o.sync_timer, 'proxmox-mirror-sync.timer'),
                       ('maintenance_unit', o.maintenance_unit, 'proxmox-mirror-maintenance.service')):
    if val is not None: cfg[key] = val
    elif key not in cfg: cfg[key] = auto if unit_exists(auto) else ''
OPT.mkdir(parents=True, exist_ok=True); ETC.mkdir(parents=True, exist_ok=True)
shutil.copy2(here / 'hxmirror_status.py', OPT / 'hxmirror_status.py'); os.chmod(OPT / 'hxmirror_status.py', 0o755)
tmp = CONF.with_suffix('.tmp'); tmp.write_text(json.dumps(cfg, indent=1) + '\n'); tmp.chmod(0o644); tmp.replace(CONF)
for f in ('hyperx-mirror-status-api.service', 'hyperx-mirror-status-collect.service', 'hyperx-mirror-status-collect.timer'):
    shutil.copy2(here / f, UNITS / f); os.chmod(UNITS / f, 0o644)
pathlib.Path('/var/lib/hyperx-mirror-status').mkdir(mode=0o755, exist_ok=True)
run = lambda *a: subprocess.run(a, check=True)
run('systemctl', 'daemon-reload')
r = subprocess.run(['python3', '-I', str(OPT / 'hxmirror_status.py'), 'collect'], capture_output=True, text=True)
print('First collection: ' + (r.stdout.strip() or r.stderr.strip().splitlines()[-1] if (r.stdout or r.stderr) else 'no output'))
run('systemctl', 'enable', '--now', 'hyperx-mirror-status-collect.timer')
run('systemctl', 'enable', 'hyperx-mirror-status-api.service'); run('systemctl', 'restart', 'hyperx-mirror-status-api.service')
print(f"HyperX mirror status service is running on port {cfg.get('port', 61209)}. Allowed: {', '.join(cfg['allowed'])}.")
print(f"Sync service: {cfg['sync_unit'] or 'none'} · timer: {cfg['sync_timer'] or 'none'} · maintenance: {cfg['maintenance_unit'] or 'none'}")
print(f"Status address for HyperX RMM: http://{subprocess.run(['hostname', '-f'], capture_output=True, text=True).stdout.strip() or 'THIS-HOST'}:{cfg.get('port', 61209)}/api/v1/status")
PY
