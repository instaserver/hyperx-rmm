"""HX RMM 2.0 server layout: move a HyperX RMM 1.x server to the hxrmm names, and back for a roll back.

HyperX RMM 1.x kept its files in /opt/hyperx-rmm, /etc/hyperx-rmm and /var/lib/hyperx-rmm and named its units and
commands hyperx-rmm-*. HX RMM 2.0 uses /opt/hxrmm, /etc/hxrmm, /var/lib/hxrmm and hxrmm-*. migrate() runs at the start
of every install (provision.py) and does nothing on a server that already has the new layout:

  1. stops the 1.x services and timers, and Nginx Proxy Manager's hyperx-rmm-npm container;
  2. renames each folder (same file system, so nothing is copied) and leaves a link at the old path, so anything that
     still names an old path (scripts, notes, scheduled jobs a person added) keeps working;
  3. rewrites the old paths in the few files where an exact path is checked: the agents' and the standby's SSH
     authorized_keys (forced commands);
  4. disables and removes the hyperx-rmm-* unit files and commands. provision.py then installs the hxrmm ones, and
     links the old command names to the new ones.

unmigrate() undoes 1 to 4 for a roll back to a 1.x backup (upgrade.py). The links at the old paths stay until HX RMM 3.0.
"""
import os, pathlib, re, subprocess

FOLDERS = (
    ('/opt/hyperx-rmm', '/opt/hxrmm'),
    ('/etc/hyperx-rmm', '/etc/hxrmm'),
    ('/var/lib/hyperx-rmm', '/var/lib/hxrmm'),
    ('/usr/local/libexec/hyperx-rmm', '/usr/local/libexec/hxrmm'),
    ('/var/backups/hyperx-rmm', '/var/backups/hxrmm'),
    ('/etc/hyperx-rmm-standby', '/etc/hxrmm-standby'),
    ('/var/lib/hyperx-rmm-standby', '/var/lib/hxrmm-standby'),
)
# Files whose content names an exact program path that is compared, not just opened.
REWRITE = ('/var/lib/hxsentinel/.ssh/authorized_keys', '/var/lib/hxstandby/.ssh/authorized_keys')
UNITS = pathlib.Path('/etc/systemd/system')
SBIN = pathlib.Path('/usr/local/sbin')
OLD_PREFIX, NEW_PREFIX = 'hyperx-rmm-', 'hxrmm-'
OLD_NPM, NEW_NPM = ('hyperx-rmm', 'hyperx-rmm-npm'), ('hxrmm', 'hxrmm-npm')
OLD_PTH, NEW_PTH = 'hyperx_rmm.pth', 'hxrmm.pth'


def _run(*args, check=False):
    return subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=300, check=check)


def root_path(root, p):
    return pathlib.Path(root) / str(p).lstrip('/')


def legacy(root='/'):
    """True when this server still has the 1.x layout (a real /opt/hyperx-rmm or /etc/hyperx-rmm folder)."""
    return any(root_path(root, old).is_dir() and not root_path(root, old).is_symlink() for old, _ in FOLDERS[:2])


def new_name(name):
    return NEW_PREFIX + name[len(OLD_PREFIX):] if name.startswith(OLD_PREFIX) else name


def old_name(name):
    return OLD_PREFIX + name[len(NEW_PREFIX):] if name.startswith(NEW_PREFIX) else name


def rename_text(text, forward=True):
    pairs = FOLDERS if forward else tuple((b, a) for a, b in FOLDERS)
    for a, b in sorted(pairs, key=lambda x: -len(x[0])):
        text = re.sub(re.escape(a) + r'(?=[/\s"\']|$)', b, text, flags=re.M)
    return text


def _units(root, prefix):
    d = root_path(root, UNITS)
    return sorted(p.name for p in d.glob(prefix + '*') if p.suffix in ('.service', '.timer')) if d.is_dir() else []


def _stop(units, log):
    if units:
        log('Stopping: ' + ' '.join(units))
        _run('systemctl', 'stop', *units)


def _docker_rm(name, log):
    if _run('docker', 'inspect', name).returncode == 0:
        log(f'Removing the {name} container (Nginx Proxy Manager; its data stays)')
        _run('docker', 'rm', '-f', name)


def _rewrite(root, forward, log):
    for f in REWRITE:
        p = root_path(root, f)
        try:
            text = p.read_text()
        except OSError:
            continue
        new = rename_text(text, forward)
        if new != text:
            st = p.stat()
            tmp = p.with_name('.' + p.name + '.layout')
            tmp.write_text(new)
            os.chown(tmp, st.st_uid, st.st_gid)
            os.chmod(tmp, st.st_mode & 0o7777)
            os.replace(tmp, p)
            log(f'Updated the program paths in {f}')


def _move(root, a, b, log):
    pa, pb = root_path(root, a), root_path(root, b)
    if not pa.is_dir() or pa.is_symlink():
        return False
    if pb.is_symlink():
        pb.unlink()
    if pb.exists():
        raise RuntimeError(f'Both {a} and {b} exist; move one aside by hand, then run the install again')
    os.rename(pa, pb)
    os.symlink(b, pa)
    log(f'Moved {a} to {b} (a link stays at the old path)')
    return True


def migrate(root='/', services=(), log=print):
    """1.x layout -> 2.0 layout. services: the 1.x service and timer names (provision.SERVICES of 1.x, either naming).
    Returns the units that were active before, under their new names (to start again), or None when nothing was to do."""
    if not legacy(root):
        return None
    for a, b in FOLDERS:
        pa, pb = root_path(root, a), root_path(root, b)
        if pa.is_dir() and not pa.is_symlink() and pb.exists() and not pb.is_symlink():
            raise RuntimeError(f'Both {a} and {b} exist; move one aside by hand, then run the install again')
    log('Moving this server from the HyperX RMM 1.x layout to HX RMM 2.0')
    legacy_units = _units(root, OLD_PREFIX)
    known = [old_name(u) for u in services] + legacy_units
    was = [u for u in dict.fromkeys(known) if _run('systemctl', 'is-active', u).stdout.strip() == 'active']
    _stop(list(dict.fromkeys(known)), log)
    _docker_rm(OLD_NPM[1], log)
    for a, b in FOLDERS:
        _move(root, a, b, log)
    _rewrite(root, True, log)
    for u in legacy_units:
        _run('systemctl', 'disable', u)
        root_path(root, UNITS / u).unlink(missing_ok=True)
    sbin = root_path(root, SBIN)
    for p in sorted(sbin.glob(OLD_PREFIX + '*')) if sbin.is_dir() else []:
        if not p.is_symlink():
            p.unlink()
    import site
    pathlib.Path(site.getsitepackages()[0], OLD_PTH).unlink(missing_ok=True)
    _run('systemctl', 'daemon-reload')
    return [new_name(u) for u in was]


def link_old_commands(sbin=SBIN):
    """hyperx-rmm-<tool> -> hxrmm-<tool>, so commands people learned keep working through 2.x."""
    sbin = pathlib.Path(sbin)
    for p in sorted(sbin.glob(NEW_PREFIX + '*')):
        old = sbin / old_name(p.name)
        if old.is_symlink() or not old.exists():
            if old.is_symlink():
                old.unlink()
            old.symlink_to(p.name)


def unmigrate(root='/', services=(), log=print):
    """2.0 layout -> 1.x layout, before a 1.x backup is put back. services: the 2.0 service names."""
    if not any(root_path(root, a).is_symlink() for a, _ in FOLDERS[:2]):
        return False
    log('Moving this server back to the HyperX RMM 1.x layout')
    units = list(dict.fromkeys([*services, *_units(root, NEW_PREFIX)]))
    _stop(units, log)
    _docker_rm(NEW_NPM[1], log)
    for u in _units(root, NEW_PREFIX):
        _run('systemctl', 'disable', u)
        root_path(root, UNITS / u).unlink(missing_ok=True)
    sbin = root_path(root, SBIN)
    for p in sorted(sbin.glob(OLD_PREFIX + '*')) if sbin.is_dir() else []:
        if p.is_symlink():
            p.unlink()
    for p in sorted(sbin.glob(NEW_PREFIX + '*')) if sbin.is_dir() else []:
        p.unlink()
    import site
    pathlib.Path(site.getsitepackages()[0], NEW_PTH).unlink(missing_ok=True)
    for a, b in FOLDERS:
        pa, pb = root_path(root, a), root_path(root, b)
        if pa.is_symlink() and pb.is_dir() and not pb.is_symlink():
            pa.unlink()
            os.rename(pb, pa)
            log(f'Moved {b} back to {a}')
    _rewrite(root, False, log)
    _run('systemctl', 'daemon-reload')
    return True
