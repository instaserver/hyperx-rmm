# HX DEVICE TOOLS 1.0.0: the Linux side of the device page's Tools tab (files, services, processes, logs, timers).
# Sent by the Remote broker over the managed root SSH trust and run once with python3 (3.6 or later, standard library
# only). The broker puts one line in front of this file: HX_ARGS = '<Base64 JSON>', the operation and its arguments,
# which this program reads as data and never runs through a shell. The answer is one line, MARK + JSON, on stdout.
import base64, grp, json, os, pwd, re, shutil, signal, stat, subprocess, sys, time

MARK = '@@HXTOOL@@'
MAX_ENTRIES = 5000
MAX_DOWNLOAD = 10 * 1024 * 1024
MAX_LOG = 2000
UNIT = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.@:\\-]{0,254}\Z')
ENV = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'SYSTEMD_PAGER': '', 'SYSTEMD_COLORS': '0'}


class Refused(Exception):
    pass


def need(ok, message):
    if not ok:
        raise Refused(message)


def run(args, timeout=60):
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, env=ENV, timeout=timeout)
    except FileNotFoundError:
        raise Refused(args[0] + ' is not installed on this device')
    except subprocess.TimeoutExpired:
        raise Refused(args[0] + ' did not answer in time')
    return p.returncode, p.stdout.decode('utf-8', 'replace'), p.stderr.decode('utf-8', 'replace')


def checked(args, timeout=60):
    code, out, err = run(args, timeout)
    need(code == 0, (err.strip() or out.strip() or args[0] + ' failed (exit %d)' % code)[:400])
    return out


def owner(uid, gid):
    try:
        u = pwd.getpwuid(uid).pw_name
    except KeyError:
        u = str(uid)
    try:
        g = grp.getgrgid(gid).gr_name
    except KeyError:
        g = str(gid)
    return u, g


def absolute(p):
    need(isinstance(p, str) and p.startswith('/') and '\x00' not in p and len(p) <= 4096, 'Give a full path that starts with /')
    return os.path.normpath(p) if p != '/' else '/'


# The agent's own folders hold its SSH key and its signed code: never read, listed or changed from here.
# The 1.x paths are links to the new ones on a moved agent, and real folders on one not moved yet.
FENCED = ('/opt/hxagent', '/opt/hyperx-agent', '/etc/hxsentinel-agent', '/var/lib/hxhelp', '/var/lib/hyperx-help')


def unfenced(path, whole=False):
    """path, unless it is inside the agent's folders (or, with whole, contains them: delete and rename)."""
    real = os.path.realpath(path)
    inside = any(real == f or real.startswith(f + '/') for f in FENCED)
    above = whole and any(f.startswith(real.rstrip('/') + '/') for f in FENCED)
    need(not inside and not above, "The HX agent's own folder cannot be read or changed from here")
    return path


def leaf(name):
    need(isinstance(name, str) and 0 < len(name) <= 255 and '/' not in name and '\x00' not in name and name not in ('.', '..'), 'Invalid name')
    return name


# ------------------------------------------------------------------------------------------------------------ files
def files_list(a):
    path = unfenced(absolute(a.get('path') or '/'))
    need(os.path.isdir(path), 'Not a folder, or it does not exist')
    rows = []
    names = sorted(os.listdir(path), key=lambda n: n.lower())
    for n in names[:MAX_ENTRIES]:
        full = os.path.join(path, n)
        try:
            s = os.lstat(full)
        except OSError:
            continue
        kind = 'dir' if stat.S_ISDIR(s.st_mode) else 'link' if stat.S_ISLNK(s.st_mode) else 'file' if stat.S_ISREG(s.st_mode) else 'other'
        target = None
        if kind == 'link':
            try:
                target = os.readlink(full)[:1024]
                if os.path.isdir(full):
                    kind = 'dirlink'
            except OSError:
                pass
        u, g = owner(s.st_uid, s.st_gid)
        rows.append({'name': n, 'type': kind, 'size': s.st_size if kind == 'file' else None, 'modified': int(s.st_mtime),
                     'mode': stat.filemode(s.st_mode), 'owner': u, 'group': g, 'target': target})
    try:
        du = shutil.disk_usage(path)
        space = {'total': du.total, 'free': du.free}
    except OSError:
        space = None
    return {'path': path, 'parent': os.path.dirname(path) if path != '/' else None, 'entries': rows,
            'truncated': len(names) > MAX_ENTRIES, 'space': space, 'separator': '/'}


def files_download(a):
    path = unfenced(absolute(a.get('path')))
    need(os.path.isfile(path), 'Not a file, or it does not exist')
    size = os.path.getsize(path)
    need(size <= MAX_DOWNLOAD, 'The file is larger than %d MB; use a remote session to copy it' % (MAX_DOWNLOAD // 1048576))
    with open(path, 'rb') as f:
        data = f.read(MAX_DOWNLOAD + 1)
    return {'name': os.path.basename(path), 'size': len(data), 'data': base64.b64encode(data).decode()}


def files_upload(a):
    folder = unfenced(absolute(a.get('path')))
    need(os.path.isdir(folder), 'The target folder does not exist')
    full = unfenced(os.path.join(folder, leaf(a.get('name'))))
    data = base64.b64decode(a.get('data') or '', validate=True)
    need(a.get('overwrite') is True or not os.path.lexists(full), 'A file with that name exists; tick Replace to overwrite it')
    need(not os.path.isdir(full) and not os.path.islink(full), 'A folder or link with that name exists')
    tmp = full + '.hx-upload-%d' % os.getpid()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o640)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
        os.replace(tmp, full)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return {'ok': True, 'path': full, 'size': len(data)}


def files_mkdir(a):
    full = unfenced(os.path.join(unfenced(absolute(a.get('path'))), leaf(a.get('name'))))
    need(not os.path.lexists(full), 'Something with that name exists')
    os.mkdir(full, 0o755)
    return {'ok': True, 'path': full}


def files_rename(a):
    path = unfenced(absolute(a.get('path')), whole=True)
    need(path != '/' and os.path.lexists(path), 'Not found')
    new = unfenced(os.path.join(os.path.dirname(path), leaf(a.get('name'))), whole=True)
    need(not os.path.lexists(new), 'Something with the new name exists')
    os.rename(path, new)
    return {'ok': True, 'path': new}


PROTECTED = {'/', '/bin', '/boot', '/dev', '/etc', '/home', '/lib', '/lib32', '/lib64', '/opt', '/proc', '/root', '/run', '/sbin',
             '/srv', '/sys', '/tmp', '/usr', '/var', '/usr/bin', '/usr/lib', '/usr/sbin', '/var/lib', '/var/log'}


def files_delete(a):
    path = unfenced(absolute(a.get('path')), whole=True)
    need(path not in PROTECTED, 'This system folder cannot be deleted from here')
    need(os.path.lexists(path), 'Not found')
    if os.path.isdir(path) and not os.path.islink(path):
        if a.get('recursive') is True:
            shutil.rmtree(path)
        else:
            need(not os.listdir(path), 'The folder is not empty; tick "Delete everything in it" to remove it with its contents')
            os.rmdir(path)
    else:
        os.unlink(path)
    return {'ok': True}


# --------------------------------------------------------------------------------------------------------- services
def services_list(a):
    out = checked(['systemctl', 'list-units', '--type=service', '--all', '--no-legend', '--plain', '--no-pager'])
    enabled = {}
    code, files, _ = run(['systemctl', 'list-unit-files', '--type=service', '--no-legend', '--plain', '--no-pager'])
    for line in files.splitlines():
        p = line.split()
        if len(p) >= 2:
            enabled[p[0]] = p[1]
    rows, seen = [], set()
    for line in out.splitlines():
        p = line.split(None, 4)
        if len(p) < 4 or not p[0].endswith('.service'):
            continue
        seen.add(p[0])
        rows.append({'name': p[0], 'description': p[4] if len(p) > 4 else '', 'load': p[1], 'active': p[2], 'sub': p[3],
                     'startup': enabled.get(p[0], '')})
    for name, state in enabled.items():   # installed but never loaded (disabled, static units)
        if name not in seen and not name.endswith('@.service'):
            rows.append({'name': name, 'description': '', 'load': 'not-loaded', 'active': 'inactive', 'sub': 'dead', 'startup': state})
    rows.sort(key=lambda r: r['name'].lower())
    return {'services': rows, 'manager': 'systemd'}


def unit(a, suffix):
    name = a.get('name')
    need(isinstance(name, str) and UNIT.fullmatch(name) and name.endswith(suffix), 'Invalid unit name')
    return name


def services_action(a):
    name = unit(a, '.service')
    act = a.get('action')
    verbs = {'start': ['start'], 'stop': ['stop'], 'restart': ['restart'], 'enable': ['enable'], 'disable': ['disable']}
    need(act in verbs, 'Unknown service action')
    checked(['systemctl'] + verbs[act] + ['--no-ask-password', '--', name], 120)
    code, out, _ = run(['systemctl', 'show', '--property=ActiveState,SubState,UnitFileState', '--', name])
    state = dict(x.split('=', 1) for x in out.splitlines() if '=' in x)
    return {'ok': True, 'name': name, 'active': state.get('ActiveState'), 'sub': state.get('SubState'), 'startup': state.get('UnitFileState')}


# -------------------------------------------------------------------------------------------------------- processes
def proc_stat(pid):
    with open('/proc/%d/stat' % pid, 'rb') as f:
        raw = f.read().decode('utf-8', 'replace')
    name = raw[raw.index('(') + 1:raw.rindex(')')]
    rest = raw[raw.rindex(')') + 2:].split()
    return name, int(rest[1]), int(rest[11]) + int(rest[12]), int(rest[19])   # comm, ppid, utime+stime, starttime


def processes_list(a):
    tick = os.sysconf('SC_CLK_TCK'); cpus = os.cpu_count() or 1
    page = os.sysconf('SC_PAGE_SIZE')
    with open('/proc/uptime') as f:
        uptime = float(f.read().split()[0])
    boot = time.time() - uptime
    first = {}
    for d in os.listdir('/proc'):
        if d.isdigit():
            try:
                first[int(d)] = proc_stat(int(d))[2]
            except (OSError, ValueError, IndexError):
                pass
    t0 = time.monotonic(); time.sleep(0.5); span = time.monotonic() - t0
    rows = []
    for pid in sorted(first):
        try:
            name, ppid, cpu, start = proc_stat(pid)
            s = os.stat('/proc/%d' % pid)
            with open('/proc/%d/statm' % pid) as f:
                rss = int(f.read().split()[1]) * page
            with open('/proc/%d/cmdline' % pid, 'rb') as f:
                cmd = f.read(2048).replace(b'\x00', b' ').decode('utf-8', 'replace').strip()
        except (OSError, ValueError, IndexError):
            continue
        rows.append({'pid': pid, 'ppid': ppid, 'name': name, 'user': owner(s.st_uid, s.st_gid)[0],
                     'cpu': round(max(0, cpu - first[pid]) / tick / span / cpus * 100, 1), 'memory_mb': round(rss / 1048576, 1),
                     'started': int(boot + start / tick), 'command': cmd[:500]})
    try:
        with open('/proc/meminfo') as f:
            mem = {l.split(':')[0]: int(l.split()[1]) * 1024 for l in f if ':' in l}
        total = mem.get('MemTotal')
    except (OSError, ValueError):
        total = None
    return {'processes': rows, 'cpus': cpus, 'memory_total': total}


def processes_kill(a):
    pid = a.get('pid')
    need(type(pid) is int and pid > 1, 'Invalid process')
    need(pid != os.getpid() and pid != os.getppid(), 'Invalid process')
    try:
        name = proc_stat(pid)[0]
    except (OSError, ValueError, IndexError):
        raise Refused('The process has already ended')
    # The name must still match what the list showed, so a reused PID is never ended by mistake.
    need(name == a.get('name'), 'The process changed since the list was loaded; refresh and try again')
    sig = signal.SIGKILL if a.get('force') is True else signal.SIGTERM
    os.kill(pid, sig)
    for _ in range(20):
        time.sleep(0.1)
        if not os.path.exists('/proc/%d' % pid):
            return {'ok': True, 'ended': True}
    return {'ok': True, 'ended': False}


# ------------------------------------------------------------------------------------------------------------- logs
PRIORITY = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug']


def events_list(a):
    args = ['journalctl', '--no-pager', '-o', 'json', '--output-fields=MESSAGE,PRIORITY,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,_PID,_COMM']
    count = a.get('count') if type(a.get('count')) is int and 1 <= a.get('count') <= MAX_LOG else 200
    args += ['-n', str(count), '--reverse']
    level = a.get('level')
    if isinstance(level, int) and 0 <= level <= 7:
        args += ['-p', str(level)]
    hours = a.get('hours')
    if isinstance(hours, (int, float)) and 0 < hours <= 24 * 90:
        args += ['--since', '-%dmin' % int(hours * 60)]
    log = a.get('log') or ''
    if log == 'kernel':
        args += ['-k']
    elif log:
        need(isinstance(log, str) and UNIT.fullmatch(log), 'Invalid unit name')
        args += ['-u', log]
    text = a.get('text')
    if isinstance(text, str) and text:
        need(len(text) <= 200 and '\x00' not in text, 'Search text is too long')
        args += ['--grep', re.escape(text.lower())]   # an all-lowercase pattern matches without regard to case
    code, out, err = run(args, 90)
    if code != 0 and not out.strip():
        need(code == 1 and ('No entries' in err or not err.strip()), (err.strip() or 'journalctl failed')[:400])
    rows = []
    for line in out.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        msg = e.get('MESSAGE')
        if isinstance(msg, list):   # journal stores non-UTF-8 messages as byte arrays
            msg = bytes(x for x in msg if isinstance(x, int) and 0 <= x < 256).decode('utf-8', 'replace')
        try:
            p = int(e.get('PRIORITY', 6))
        except (TypeError, ValueError):
            p = 6
        rows.append({'time': int(e.get('__REALTIME_TIMESTAMP', '0')) / 1e6, 'level': PRIORITY[p] if 0 <= p <= 7 else str(p),
                     'source': e.get('_SYSTEMD_UNIT') or e.get('SYSLOG_IDENTIFIER') or e.get('_COMM') or '', 'pid': e.get('_PID'),
                     'message': (msg or '')[:4000]})
    return {'events': rows, 'logs': [{'name': '', 'label': 'All (system journal)'}, {'name': 'kernel', 'label': 'Kernel'}]}


# ---------------------------------------------------------------------------------------------------------- timers
def cron_entries():
    rows = []
    paths = ['/etc/crontab'] + sorted('/etc/cron.d/' + n for n in (os.listdir('/etc/cron.d') if os.path.isdir('/etc/cron.d') else []))
    for spool in ('/var/spool/cron/crontabs', '/var/spool/cron'):
        if os.path.isdir(spool):
            paths += sorted(os.path.join(spool, n) for n in os.listdir(spool) if os.path.isfile(os.path.join(spool, n)))
    for p in paths:
        try:
            with open(p, errors='replace') as f:
                lines = f.read(262144).splitlines()
        except OSError:
            continue
        system = not p.startswith('/var/spool/')
        for line in lines:
            s = line.strip()
            if not s or s.startswith('#') or re.match(r'[A-Za-z_][A-Za-z0-9_]*\s*=', s):
                continue
            parts = s.split(None, 1 if s.startswith('@') else 5)
            if s.startswith('@'):
                when, rest = parts[0], parts[1] if len(parts) > 1 else ''
            else:
                if len(parts) < 6:
                    continue
                when, rest = ' '.join(parts[:5]), parts[5]
            user = os.path.basename(p)
            if system:
                bits = rest.split(None, 1)
                user, rest = (bits[0], bits[1] if len(bits) > 1 else '')
            rows.append({'file': p, 'schedule': when, 'user': user, 'command': rest[:500]})
    return rows


def tasks_list(a):
    timers = []
    code, out, _ = run(['systemctl', 'list-timers', '--all', '--no-legend', '--no-pager', '--output=json'])
    data = None
    if code == 0 and out.strip().startswith('['):
        try:
            data = json.loads(out)
        except ValueError:
            data = None
    if data is not None:
        for t in data:
            timers.append({'name': t.get('unit'), 'activates': t.get('activates'),
                           'next': (t.get('next') or 0) / 1e6 or None, 'last': (t.get('last') or 0) / 1e6 or None})
    else:   # systemd before 250 has no JSON here: read each timer's properties
        code, out, _ = run(['systemctl', 'list-units', '--type=timer', '--all', '--no-legend', '--plain', '--no-pager'])
        for line in out.splitlines():
            name = line.split(None, 1)[0] if line.strip() else ''
            if not name.endswith('.timer'):
                continue
            c, props, _ = run(['systemctl', 'show', '--timestamp=unix', '--property=Unit,NextElapseUSecRealtime,LastTriggerUSec', '--', name])
            d = dict(x.split('=', 1) for x in props.splitlines() if '=' in x)
            stamp = lambda v: float(v[1:]) if v and v.startswith('@') else None
            timers.append({'name': name, 'activates': d.get('Unit'), 'next': stamp(d.get('NextElapseUSecRealtime')), 'last': stamp(d.get('LastTriggerUSec'))})
    for t in timers:
        c, props, _ = run(['systemctl', 'show', '--property=ActiveState,UnitFileState,Description', '--', t['name']])
        d = dict(x.split('=', 1) for x in props.splitlines() if '=' in x)
        t.update(active=d.get('ActiveState'), startup=d.get('UnitFileState'), description=d.get('Description', ''))
        if t['activates']:
            c, props, _ = run(['systemctl', 'show', '--property=Result,ExecMainStatus', '--', t['activates']])
            d = dict(x.split('=', 1) for x in props.splitlines() if '=' in x)
            t.update(result=d.get('Result'), exit_code=d.get('ExecMainStatus'))
    timers.sort(key=lambda t: (t['name'] or '').lower())
    return {'timers': timers, 'cron': cron_entries()}


def tasks_action(a):
    name = unit(a, '.timer')
    act = a.get('action')
    if act == 'run':   # run the job now: start the unit the timer activates
        c, props, _ = run(['systemctl', 'show', '--property=Unit', '--', name])
        target = props.strip().partition('=')[2]
        need(UNIT.fullmatch(target or ''), 'This timer does not name a unit to run')
        checked(['systemctl', 'start', '--no-block', '--no-ask-password', '--', target], 60)
        return {'ok': True, 'started': target}
    verbs = {'enable': ['enable', '--now'], 'disable': ['disable', '--now'], 'stop': ['stop'], 'start': ['start']}
    need(act in verbs, 'Unknown timer action')
    checked(['systemctl'] + verbs[act] + ['--no-ask-password', '--', name], 120)
    return {'ok': True}


OPS = {('files', 'list'): files_list, ('files', 'download'): files_download, ('files', 'upload'): files_upload,
       ('files', 'mkdir'): files_mkdir, ('files', 'rename'): files_rename, ('files', 'delete'): files_delete,
       ('services', 'list'): services_list, ('services', 'start'): services_action, ('services', 'stop'): services_action,
       ('services', 'restart'): services_action, ('services', 'enable'): services_action, ('services', 'disable'): services_action,
       ('processes', 'list'): processes_list, ('processes', 'kill'): processes_kill,
       ('events', 'list'): events_list,
       ('tasks', 'list'): tasks_list, ('tasks', 'run'): tasks_action, ('tasks', 'enable'): tasks_action, ('tasks', 'disable'): tasks_action,
       ('tasks', 'start'): tasks_action, ('tasks', 'stop'): tasks_action}


def main():
    try:
        a = json.loads(base64.b64decode(HX_ARGS).decode())  # noqa: F821 (the broker defines HX_ARGS above this file)
        fn = OPS.get((a.get('tool'), a.get('action')))
        need(fn, 'This tool is not available on Linux')
        answer = fn(a)
    except Refused as e:
        answer = {'error': str(e)}
    except PermissionError as e:
        answer = {'error': 'Access denied: ' + (e.filename or str(e))[:300]}
    except FileNotFoundError as e:
        answer = {'error': 'Not found: ' + (e.filename or str(e))[:300]}
    except OSError as e:
        answer = {'error': (e.strerror or type(e).__name__) + (': ' + str(e.filename)[:300] if e.filename else '')}
    except Exception as e:   # never a traceback with paths or data in it: the type is enough to report
        answer = {'error': 'Unexpected error on the device: ' + type(e).__name__}
    sys.stdout.write('\n' + MARK + json.dumps(answer, separators=(',', ':')) + '\n')
    sys.stdout.flush()


main()
