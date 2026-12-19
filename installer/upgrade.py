#!/usr/bin/env python3
"""HX RMM upgrades: install a cumulative release on a running server, with a backup and automatic roll back.

Update Center starts this in its own systemd unit (hxrmm-upgrade-<job>), so it keeps running when the install
restarts Update Center itself. It can also be run by hand as root:

  hxrmm-upgrade install hxrmm-<VERSION>.tar.gz   install a release archive (GitHub or pre-release build)
  hxrmm-upgrade rollback [BACKUP]                     put the newest (or the named) backup back
  hxrmm-upgrade backups                               list the backups
  hxrmm-upgrade publish-agents                        sign and publish the installed agents again
  hxrmm-upgrade status                                installed version and the last upgrade

An install goes through these steps, each written to the job's state.json for Update Center's progress bar:
  checks   the archive is an HX RMM release, newer than what is installed, and every Python file compiles
  backup   program files, units and commands that the install replaces are saved (the newest KEEP backups stay)
  install  installer/provision.py install from the new release: settings, keys, accounts and data are kept
  health   every service that ran before the install runs again
  agents   when the agent changed, the new agents are signed and published; agents pick them up on their own
If install or health fails, the backup is put back and the services restarted: the job ends "rolled back".
Rolling back never downgrades agents that already updated (agents refuse older versions); the server keeps working
with them because agent changes stay compatible with the server release before them.
"""
import fcntl, hashlib, importlib.util, json, os, pathlib, re, secrets, shutil, subprocess, sys, tarfile, tempfile, time


def _load_layout():
    spec = importlib.util.spec_from_file_location('hx_layout', pathlib.Path(__file__).resolve().with_name('layout.py'))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


layout = _load_layout()

OPT = pathlib.Path('/opt/hxrmm')
ETC = pathlib.Path('/etc/hxrmm')
VAR = pathlib.Path('/var/lib/hxrmm')
JOBS = VAR / 'update-center' / 'upgrades'
BACKUPS = VAR / 'backups'
WORK = VAR / 'upgrade-work'
INHIBIT = VAR / 'update-inhibit'          # hxsettings.UPDATE_INHIBIT: Command and Patch Center pause while it exists
LOCK = pathlib.Path('/run/hxrmm-upgrade.lock')
UNITS = pathlib.Path('/etc/systemd/system')
SBIN = pathlib.Path('/usr/local/sbin')
LIBEXEC = pathlib.Path('/usr/local/libexec/hxrmm')
KEEP = 3
LABEL = re.compile(r'(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})-Build(\d{3,5})\Z')
LIMIT = 256 * 1024 * 1024
HEALTH_WAIT = 120

INSTALL_STEPS = (('checks', 'Checks'), ('backup', 'Backup'), ('install', 'Installing'), ('health', 'Services running'),
                 ('agents', 'Agents published'), ('done', 'Installed'))
ROLLBACK_STEPS = (('checks', 'Checks'), ('restore', 'Restoring backup'), ('health', 'Services running'), ('done', 'Rolled back'))


class Failed(Exception):
    pass


def need(ok, msg):
    if not ok:
        raise Failed(msg)


def key(label):
    m = LABEL.fullmatch(label or '')
    return tuple(int(x) for x in m.groups()) if m else None


def installed():
    try:
        return (OPT / 'VERSION').read_text().strip()
    except OSError:
        return None


def installed_release():
    try:
        return json.loads((OPT / 'RELEASE.json').read_text())
    except (OSError, ValueError):
        return {}


def atomic(path, obj, mode=0o600):
    path = pathlib.Path(path)
    tmp = path.with_name('.' + path.name + '.' + secrets.token_hex(4))
    with open(tmp, 'w') as f:
        json.dump(obj, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


class Job:
    """One upgrade or roll back: job.json (what to do, written by Update Center), state.json and log (written here)."""

    def __init__(self, path, steps, resume=False):
        self.dir = pathlib.Path(path)
        self.spec = json.loads((self.dir / 'job.json').read_text())
        self.logf = open(self.dir / 'log', 'ab', buffering=0)
        if resume:   # a 1.x upgrade tool handed this job over (handoff): keep its steps and backup
            self.state = json.loads((self.dir / 'state.json').read_text())
            self.state.update(state='running', pid=os.getpid())
            self.save()
            return
        self.state = {'id': self.dir.name, 'kind': self.spec.get('kind'), 'state': 'running', 'from': installed(),
                      'to': self.spec.get('target'), 'started': time.time(), 'ended': None, 'detail': '', 'pid': os.getpid(),
                      'steps': [{'key': k, 'label': lb, 'state': 'pending'} for k, lb in steps]}
        self.save()

    def save(self):
        self.state['updated'] = time.time()
        atomic(self.dir / 'state.json', self.state)

    def log(self, *parts):
        line = ' '.join(str(p) for p in parts)
        self.logf.write((time.strftime('[%H:%M:%S] ') + line + '\n').encode())
        print(line, flush=True)

    def step(self, k, state='active', detail=None):
        for s in self.state['steps']:
            if s['key'] == k:
                s['state'] = state
                if detail is not None:
                    s['detail'] = detail[:300]
        if state == 'active':
            self.log(f'[hx-progress] {k}')
        if detail:
            self.state['detail'] = detail[:500]
        self.save()

    def finish(self, state, detail):
        for s in self.state['steps']:
            if s['state'] == 'active':
                s['state'] = 'failed' if state != 'succeeded' else 'done'
            elif s['state'] == 'pending' and state != 'succeeded':
                s['state'] = 'skipped'
        self.state.update(state=state, detail=detail[:500], ended=time.time())
        self.save()
        self.log(f'[hx-result] {state}: {detail}')

    def run(self, *args, timeout=1800, check=True):
        self.log('$', ' '.join(map(str, args)))
        p = subprocess.Popen([str(a) for a in args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                             env={'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/root',
                                  'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8', 'DEBIAN_FRONTEND': 'noninteractive', 'PYTHONUNBUFFERED': '1'})
        tail = []
        for line in p.stdout:
            self.logf.write(line)
            tail = (tail + [line.decode('utf-8', 'replace').rstrip()])[-5:]
        rc = p.wait(timeout=timeout)
        if check and rc:
            raise Failed(f'{pathlib.Path(str(args[0])).name} exited with {rc}: ' + ' | '.join(x for x in tail if x)[-300:])
        return rc


# --- Release archives ----------------------------------------------------------------------------------------

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def read_release(archive):
    """VERSION, RELEASE.json and CHANGELOG.md from an archive, without unpacking it. Raises Failed when it is not a
    HX RMM release."""
    with tarfile.open(archive, 'r:gz') as t:
        names = t.getnames()
        need(names, 'The archive is empty')
        top = names[0].split('/')[0]
        need(re.fullmatch(r'(?:hyperx-rmm|hxrmm)-' + LABEL.pattern[:-2], top), 'This is not an HX RMM release archive')
        out = {}
        for n in ('VERSION', 'RELEASE.json', 'CHANGELOG.md'):
            try:
                m = t.getmember(f'{top}/{n}')
            except KeyError:
                raise Failed(f'The release has no {n}')
            need(m.isfile() and m.size <= 2 * 1024 * 1024, f'{n} in the release is invalid')
            out[n] = t.extractfile(m).read().decode('utf-8')
    version = out['VERSION'].strip()
    need(top in ('hyperx-rmm-' + version, 'hxrmm-' + version) and key(version), 'The archive name and its VERSION differ')
    rel = json.loads(out['RELEASE.json'])
    need(rel.get('version') == version, 'RELEASE.json and VERSION differ')
    return {'version': version, 'top': top, 'release': rel, 'changelog': out['CHANGELOG.md']}


def unpack(archive, dest):
    info = read_release(archive)
    with tarfile.open(archive, 'r:gz') as t:
        total = 0
        for m in t.getmembers():
            need(m.name == info['top'] or m.name.startswith(info['top'] + '/'), 'Unexpected path in the archive: ' + m.name[:120])
            need(m.isfile() or m.isdir(), 'The archive holds links or special files')
            total += m.size
            need(total <= LIMIT * 4, 'The unpacked release is too large')
        t.extractall(dest, filter='data')
    return pathlib.Path(dest) / info['top'], info


# --- Backups ---------------------------------------------------------------------------------------------------

def targets(src):
    """Everything provision.py install replaces outside the data folders, for the given (new) release tree."""
    src = pathlib.Path(src)
    paths = [OPT, LIBEXEC, ETC / 'npm' / 'compose.yml', SBIN / 'hxrmm-setup-url', SBIN / 'hxrmm-upgrade']
    paths += [UNITS / p.name for p in sorted((src / 'packaging' / 'systemd').iterdir())]
    paths += [SBIN / p.name for p in sorted((src / 'packaging' / 'bin').iterdir()) if not p.name.endswith('-snapshot')]
    import site
    paths.append(pathlib.Path(site.getsitepackages()[0]) / 'hxrmm.pth')
    seen, out = set(), []
    for p in paths:
        if str(p) not in seen:
            seen.add(str(p))
            out.append(p)
    return out


def backup(job, src):
    BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    label = installed() or 'unknown'
    name = f'{label}-{time.strftime("%Y%m%d-%H%M%S")}'
    paths = targets(src)
    present = [str(p) for p in paths if p.exists()]
    absent = [str(p) for p in paths if not p.exists()]
    tmp = BACKUPS / ('.' + name + '.tar.gz')
    with tarfile.open(tmp, 'w:gz') as t:
        for p in present:
            t.add(p, arcname=p.lstrip('/'), filter=lambda i: None if i.name.endswith(('.pyc',)) or '/__pycache__' in i.name else i)
    os.chmod(tmp, 0o600)
    os.replace(tmp, BACKUPS / (name + '.tar.gz'))
    atomic(BACKUPS / (name + '.json'), {'name': name, 'version': label, 'created': time.time(), 'present': present, 'absent': absent,
                                        'for': job.spec.get('target'), 'release': installed_release().get('components')})
    job.log(f'Backup {name}: {len(present)} paths saved in {BACKUPS}')
    # Keep the newest KEEP backups.
    for old in backups()[KEEP:]:
        for ext in ('.tar.gz', '.json'):
            (BACKUPS / (old['name'] + ext)).unlink(missing_ok=True)
    return name


def backups():
    out = []
    if BACKUPS.is_dir():
        for p in BACKUPS.glob('*.json'):
            try:
                m = json.loads(p.read_text())
                if (BACKUPS / (m['name'] + '.tar.gz')).is_file():
                    out.append(m)
            except (OSError, ValueError, KeyError):
                pass
    return sorted(out, key=lambda m: m.get('created', 0), reverse=True)


def is_legacy(meta):
    top = layout.FOLDERS[0][0]
    return any(str(p) == top or str(p).startswith(top + '/') for p in meta.get('present', []))


def start_legacy(job, units):
    """After a 1.x backup is back: Nginx Proxy Manager from its 1.x compose file, then the 1.x units."""
    compose = pathlib.Path(layout.FOLDERS[1][0]) / 'npm' / 'compose.yml'
    if compose.is_file():
        base = ['docker', 'compose'] if subprocess.run(['docker', 'compose', 'version'], capture_output=True).returncode == 0 else ['docker-compose']
        job.run(*base, '-f', compose, '-p', layout.OLD_NPM[0], 'up', '-d', check=False, timeout=600)
    old = [layout.old_name(u) for u in units]
    if old:
        job.run('systemctl', 'enable', '--now', *old, check=False, timeout=300)
    return old


def restore(job, name):
    meta = json.loads((BACKUPS / (name + '.json')).read_text())
    archive = BACKUPS / (name + '.tar.gz')
    need(archive.is_file(), 'Backup archive missing: ' + name)
    job.log(f'Restoring backup {name} (HX RMM {meta.get("version")})')
    opt = OPT
    if is_legacy(meta):
        # A HyperX RMM 1.x backup: put the folders back under their 1.x names first.
        layout.unmigrate(services=services(), log=job.log)
        opt = pathlib.Path(layout.FOLDERS[0][0])
    if opt.exists() and not opt.is_symlink():
        aside = opt.with_name('.' + opt.name + '.restore-' + secrets.token_hex(3))
        opt.rename(aside)
    else:
        aside = None
    for p in [*meta.get('present', []), *meta.get('absent', [])]:
        p = pathlib.Path(p)
        if p == opt:
            continue
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p)
        else:
            p.unlink(missing_ok=True)
    with tarfile.open(archive, 'r:gz') as t:
        t.extractall('/', filter='tar')
    if aside is not None:
        shutil.rmtree(aside, ignore_errors=True)
    # Backups leave out compiled Python; compile the restored program again, as provision.py does on an install.
    import compileall
    mask = os.umask(0o022)
    try:
        compileall.compile_dir(str(opt), quiet=2, force=True)
    finally:
        os.umask(mask)
    subprocess.run(['systemctl', 'daemon-reload'], capture_output=True, timeout=60)
    return meta


# --- Services --------------------------------------------------------------------------------------------------

def services():
    """HX RMM services (provision.SERVICES of the installed release)."""
    try:
        text = (OPT / 'installer' / 'provision.py').read_text()
        m = re.search(r'^SERVICES = \(([^)]*)\)', text, re.M)
        return re.findall(r"'([\w.-]+\.(?:service|timer))'", m.group(1))
    except (OSError, AttributeError):
        return []


def active(units):
    out = []
    for u in units:
        r = subprocess.run(['systemctl', 'is-active', u], capture_output=True, text=True, timeout=30)
        if r.stdout.strip() == 'active':
            out.append(u)
    return out


def wait_running(job, units, wait=HEALTH_WAIT):
    deadline = time.time() + wait
    while True:
        down = [u for u in units if u not in active([u])]
        if not down:
            job.log('Running:', ', '.join(units) or '(none)')
            return
        if time.time() > deadline:
            raise Failed('Not running after the install: ' + ', '.join(down) + '. See journalctl -u ' + down[0])
        time.sleep(3)


def restart(job, units):
    if units:
        job.run('systemctl', 'restart', *units, check=False, timeout=300)


# --- Agents ----------------------------------------------------------------------------------------------------

def publish_agents(job):
    """Sign and publish the installed agent sources, as the setup wizard does."""
    with tempfile.TemporaryDirectory() as out:
        job.run('/usr/bin/python3', OPT / 'agent-release' / 'prepare_payload.py', out, VAR / 'command' / 'command.key',
                VAR / 'remote' / 'id_ed25519.pub', timeout=120)
        job.run('/usr/bin/python3', OPT / 'agent-release' / 'release.py', 'publish', out, timeout=300)


# --- Jobs --------------------------------------------------------------------------------------------------------

def run_install(job):
    spec = job.spec
    src = None
    changed = False
    before = []
    work = None
    try:
        job.step('checks')
        need(os.geteuid() == 0, 'Run as root')
        archive = pathlib.Path(spec['package'])
        need(archive.is_file(), 'The downloaded release is missing')
        need(sha256(archive) == spec['sha256'], 'The release archive does not match its SHA-256')
        info = read_release(archive)
        need(info['version'] == spec['target'], 'The archive holds a different version than expected')
        cur = installed()
        if cur and key(cur):
            need(key(info['version']) > key(cur), f'HX RMM {cur} is installed; {info["version"]} is not newer. Use Roll back to go back.')
        need(shutil.disk_usage(VAR).free > 4 * archive.stat().st_size + 512 * 1024 * 1024, 'Not enough free disk space in ' + str(VAR))
        WORK.mkdir(mode=0o700, parents=True, exist_ok=True)
        work = pathlib.Path(tempfile.mkdtemp(prefix='upgrade-', dir=WORK))
        src, info = unpack(archive, work)
        for p in (src / 'installer' / 'provision.py', src / 'src' / 'common' / 'hxsettings.py'):
            need(p.is_file(), 'The release is missing ' + str(p.relative_to(src)))
        bad = []
        for p in src.rglob('*.py'):
            try:
                compile(p.read_bytes(), str(p), 'exec')
            except (SyntaxError, ValueError):
                bad.append(str(p.relative_to(src)))
        need(not bad, 'Python files that do not compile: ' + ', '.join(bad[:5]))
        before = active(services())
        job.log(f'Installing HX RMM {info["version"]} over {cur or "an unversioned install"}')
        job.step('checks', 'done')

        job.step('backup')
        job.state['backup'] = backup(job, src)
        job.step('backup', 'done')

        if hands_over(info, src):
            return hand_over(job, src, archive)

        job.step('install')
        changed = True
        job.run('/usr/bin/python3', src / 'installer' / 'provision.py', 'install', src, timeout=1800)
        job.step('install', 'done')

        job.step('health')
        restart(job, [u for u in before if u not in active([u])])
        wait_running(job, before)
        job.step('health', 'done')
    except Exception as e:
        msg = str(e) if isinstance(e, Failed) else f'{type(e).__name__}: {e}'
        if changed:
            job.log('Install failed:', msg)
            try:
                restore(job, job.state['backup'])
                restart(job, before)
                wait_running(job, before)
                job.finish('rolled_back', f'The install failed and HX RMM {installed()} was put back. Reason: {msg}')
            except Exception as r:
                job.finish('failed', f'The install failed ({msg}) and putting the backup back failed too ({r}). '
                                     f'Restore it by hand: hxrmm-upgrade rollback {job.state.get("backup")}')
        else:
            job.finish('failed', 'Nothing was changed. ' + msg)
        return False
    finally:
        if work is not None:
            shutil.rmtree(work, ignore_errors=True)

    return finish_install(job, spec)


def finish_install(job, spec):
    """Agents, then done. Agents only when the agent component changed; a failure leaves the server on the new release."""
    job.step('agents')
    new = (installed_release().get('components') or {}).get('agent', {}).get('version')
    was = (spec.get('from_components') or {}).get('agent')
    if not (ETC / 'setup' / 'complete').exists():
        job.step('agents', 'skipped', 'Setup has not finished; the setup wizard publishes the agents')
    elif was and was == new:
        job.step('agents', 'skipped', f'Agent unchanged ({new})')
    else:
        try:
            publish_agents(job)
            job.step('agents', 'done', f'Agent {new} published; agents update on their next check')
        except Exception as e:
            job.finish('agents_failed', f'HX RMM {installed()} is installed, but publishing the agents failed: {e}. '
                                        'Try again with: hxrmm-upgrade publish-agents')
            return False
    job.step('done', 'done')
    job.finish('succeeded', f'HX RMM {installed()} is installed.')
    return True


def hands_over(info, src):
    """True when the new release installs itself: its RELEASE.json says "upgrade": {"handoff": 1} and it ships
    installer/upgrade.py. HX RMM 2.0 uses this to move /opt, /etc and /var/lib to their new names, which this
    version's install and restore steps know nothing about."""
    up = info['release'].get('upgrade')
    return isinstance(up, dict) and up.get('handoff') == 1 and (pathlib.Path(src) / 'installer' / 'upgrade.py').is_file()


def hand_over(job, src, archive):
    """Let the new release's own upgrade tool finish the job after checks and backup.

    Contract: python3 -I <src>/installer/upgrade.py handoff <job dir> <src> <archive> <backup name>, run as root while
    this process holds the upgrade lock and the update-inhibit marker. From then on the new tool owns state.json and
    the log: it installs, checks the services, publishes the agents, rolls back on failure, and finishes the job.
    """
    job.step('install', 'active', 'The new release installs itself')
    job.log('The new release moves this server to its own layout; its installer takes over from here.')
    job.save()
    try:
        rc = job.run('/usr/bin/python3', '-I', pathlib.Path(src) / 'installer' / 'upgrade.py', 'handoff', job.dir, src, archive,
                     job.state['backup'], timeout=3600, check=False)
    except Exception as e:
        rc = f'{type(e).__name__}: {e}'
    try:
        st = json.loads((job.dir / 'state.json').read_text())
    except (OSError, ValueError):
        st = job.state
    if st.get('state') in ('succeeded', 'failed', 'rolled_back', 'agents_failed'):
        return st['state'] == 'succeeded'
    job.state = st
    job.finish('failed', f'The new release\'s installer stopped without finishing ({rc}). Check the server and, if needed, '
                         f'put the backup back with: hxrmm-upgrade rollback {job.state.get("backup")}')
    return False


def legacy_services():
    """The 1.x services (from the 1.x provision.py), read before the move to the 2.0 layout."""
    try:
        text = (pathlib.Path(layout.FOLDERS[0][0]) / 'installer' / 'provision.py').read_text()
        m = re.search(r'^SERVICES = \(([^)]*)\)', text, re.M)
        return re.findall(r"'([\w.-]+\.(?:service|timer))'", m.group(1))
    except (OSError, AttributeError):
        return []


def run_handoff(job, src, archive, backup):
    """Install this release for a 1.x upgrade tool that handed the job over after its checks and backup."""
    before = [layout.new_name(u) for u in active(legacy_services())]
    try:
        job.step('install')
        job.log(f'HX RMM {read_release(archive)["version"]} installs itself and moves this server to the HX RMM layout')
        job.run('/usr/bin/python3', pathlib.Path(src) / 'installer' / 'provision.py', 'install', src, timeout=1800)
        job.step('install', 'done')
        job.step('health')
        restart(job, [u for u in before if u not in active([u])])
        wait_running(job, before)
        job.step('health', 'done')
    except Exception as e:
        msg = str(e) if isinstance(e, Failed) else f'{type(e).__name__}: {e}'
        job.log('Install failed:', msg)
        try:
            meta = restore(job, backup)
            units = start_legacy(job, before) if is_legacy(meta) else before
            restart(job, units)
            wait_running(job, units)
            job.finish('rolled_back', f'The install failed and HyperX RMM {meta.get("version")} was put back. Reason: {msg}')
        except Exception as r:
            job.finish('failed', f'The install failed ({msg}) and putting the backup back failed too ({r}). '
                                 f'Restore it by hand: hxrmm-upgrade rollback {backup}')
        return False
    return finish_install(job, job.spec)


def run_rollback(job):
    before = []
    try:
        job.step('checks')
        need(os.geteuid() == 0, 'Run as root')
        name = job.spec.get('backup') or (backups()[0]['name'] if backups() else None)
        need(name and (BACKUPS / (name + '.tar.gz')).is_file(), 'No backup to roll back to')
        before = active(services())
        job.state['backup'] = name
        job.step('checks', 'done')
        job.step('restore')
        meta = restore(job, name)
        job.state['to'] = meta.get('version')
        job.step('restore', 'done')
        job.step('health')
        if is_legacy(meta):
            before = start_legacy(job, before)
        restart(job, before)
        wait_running(job, before)
        job.step('health', 'done')
        job.step('done', 'done')
        job.finish('succeeded', f'HX RMM {installed()} is back.')
        return True
    except Exception as e:
        job.finish('failed', f'Roll back failed: {e}')
        return False


def execute(path):
    path = pathlib.Path(path)
    spec = json.loads((path / 'job.json').read_text())
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    with open(LOCK, 'a+') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit('Another upgrade is running')
        job = Job(path, ROLLBACK_STEPS if spec.get('kind') == 'rollback' else INSTALL_STEPS)
        try:
            fd = os.open(INHIBIT, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, (path.name + '\n').encode())
            os.close(fd)
        except FileExistsError:
            job.finish('failed', f'{INHIBIT} exists: another update is running or needs attention. Nothing was changed.')
            return False
        try:
            return run_rollback(job) if spec.get('kind') == 'rollback' else run_install(job)
        finally:
            INHIBIT.unlink(missing_ok=True)


def new_job(kind, **spec):
    JOBS.mkdir(mode=0o700, parents=True, exist_ok=True)
    j = secrets.token_hex(16)
    d = JOBS / j
    d.mkdir(mode=0o700)
    spec.update(id=j, kind=kind, created=time.time(), from_version=installed(),
                from_components={n: c.get('version') for n, c in (installed_release().get('components') or {}).items()})
    atomic(d / 'job.json', spec)
    return d


def main(argv):
    os.umask(0o077)
    cmd = argv[:1]
    if argv[:1] == ['run'] and len(argv) == 2 and re.fullmatch(r'[0-9a-f]{32}', argv[1]):
        return 0 if execute(JOBS / argv[1]) else 1
    if cmd == ['install'] and len(argv) == 2:
        need(os.geteuid() == 0, 'Run as root')
        archive = pathlib.Path(argv[1]).resolve()
        info = read_release(archive)
        d = new_job('install', target=info['version'], package=str(archive), sha256=sha256(archive), source={'type': 'cli'}, operator='root')
        return 0 if execute(d) else 1
    if cmd == ['rollback'] and len(argv) <= 2:
        need(os.geteuid() == 0, 'Run as root')
        d = new_job('rollback', backup=argv[1] if len(argv) == 2 else None, target=None, source={'type': 'cli'}, operator='root')
        return 0 if execute(d) else 1
    if cmd == ['backups']:
        for b in backups():
            print(f'{b["name"]}  HX RMM {b["version"]}  {time.strftime("%Y-%m-%d %H:%M", time.localtime(b["created"]))}')
        return 0
    if cmd == ['publish-agents']:
        need(os.geteuid() == 0, 'Run as root')
        d = new_job('publish', target=installed(), source={'type': 'cli'}, operator='root')
        job = Job(d, (('agents', 'Agents published'),))
        job.step('agents')
        publish_agents(job)
        job.finish('succeeded', 'Agents published')
        return 0
    if cmd == ['handoff'] and len(argv) == 5:
        # Called by a HyperX RMM 1.x upgrade tool (its hand_over), which holds the upgrade lock and the inhibit marker.
        need(os.geteuid() == 0, 'Run as root')
        job = Job(argv[1], INSTALL_STEPS, resume=True)
        return 0 if run_handoff(job, argv[2], argv[3], argv[4]) else 1
    if cmd == ['status']:
        print(json.dumps({'installed': installed(), 'components': {n: c.get('version') for n, c in (installed_release().get('components') or {}).items()},
                          'backups': [b['name'] for b in backups()]}, indent=2))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except Failed as e:
        print('hxrmm-upgrade:', e, file=sys.stderr)
        sys.exit(1)
