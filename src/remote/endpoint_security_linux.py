# HX ENDPOINT SECURITY 1.0.0: the Linux side of the device page's "Antivirus & encryption" card. Sent by the Remote
# broker over the managed root SSH trust and run once with python3 (3.6 or later, standard library only). The broker
# puts one line in front of this file: HX_ARGS = '<Base64 JSON>', the operation, which this program reads as data and
# never runs through a shell. The answer is one line, MARK + JSON, on stdout.
#
# Antivirus: ClamAV (clamscan, freshclam, clamav-daemon) and Microsoft Defender for Endpoint (mdatp). Scans run as a
# transient systemd unit (hxav-scan; hyperx-av-scan before HX RMM 2.0), so they keep running after this program ends, and write a short log that
# the next status reads. Encryption: LUKS volumes from lsblk; their passphrases cannot be read back, so recovery keys
# for LUKS are typed in on the server.
import base64, json, os, re, shutil, subprocess, sys, time

MARK = '@@HXTOOL@@'
ENV = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'SYSTEMD_PAGER': '', 'SYSTEMD_COLORS': '0'}
UNIT = 'hxav-scan'
LOG = '/var/log/hxav-scan.log'
LEGACY_UNIT = 'hyperx-av-scan'   # a scan an earlier release started may still be running
QUICK = ('/home', '/root', '/tmp', '/var/tmp', '/srv', '/opt')
# Never scanned: kernel and device file systems, and the agent's own folders.
SKIP = ('^/proc/', '^/sys/', '^/dev/', '^/run/', '^/opt/hxagent/', '^/opt/hyperx-agent/', '^/etc/hxsentinel-agent/', '^/var/lib/hxhelp/',
        '^/var/lib/hyperx-help/')


class Refused(Exception):
    pass


def need(ok, message):
    if not ok:
        raise Refused(message)


def which(name):
    return shutil.which(name, path=ENV['PATH'])


def run(args, timeout=60):
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, env=ENV, timeout=timeout)
    except FileNotFoundError:
        raise Refused(args[0] + ' is not installed on this device')
    except subprocess.TimeoutExpired:
        raise Refused(args[0] + ' did not answer in time')
    return p.returncode, p.stdout.decode('utf-8', 'replace'), p.stderr.decode('utf-8', 'replace')


def text(v, n):
    return re.sub(r'[\x00-\x1f\x7f]', ' ', str(v or '')).strip()[:n]


def active(unit):
    if not which('systemctl'):
        return None
    try:
        return run(['systemctl', 'is-active', unit], 15)[1].strip() == 'active'
    except Refused:
        return None


def scanning():
    return active(UNIT) is True or active(LEGACY_UNIT) is True


def last_scan():
    try:
        with open(LOG, 'rb') as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 65536))
            lines = f.read().decode('utf-8', 'replace').splitlines()
    except OSError:
        return None
    out = {'infected': [], 'summary': {}}
    for line in lines:
        if line.startswith('HXSCAN '):   # the header this program writes when it starts a scan
            out = {'infected': [], 'summary': {}}
            for kv in line[7:].split():
                k, _, v = kv.partition('=')
                out[k] = int(v) if v.isdigit() else v
        elif line.endswith(' FOUND') and len(out['infected']) < 50:
            out['infected'].append(text(line[:-6], 300))
        elif ':' in line and line.split(':', 1)[0] in ('Scanned files', 'Infected files', 'Time', 'Start Date', 'End Date', 'Data scanned'):
            k, v = line.split(':', 1)
            out['summary'][k] = text(v, 80)
    try:
        out['finished'] = int(os.stat(LOG).st_mtime) if not scanning() else None
    except OSError:
        pass
    return out


def clamav():
    if not (which('clamscan') or which('clamdscan')):
        return None
    d = {'installed': True, 'daemon': active('clamav-daemon'), 'updater': active('clamav-freshclam')}
    code, out, _ = run([which('clamscan') or 'clamdscan', '--version'], 30)
    # ClamAV 1.0.7/27480/Tue Dec 16 09:31:02 2026
    m = re.match(r'ClamAV ([^/\s]+)(?:/(\d+)/(.+))?', out.strip())
    if m:
        d['version'] = text(m.group(1), 40)
        d['signature_version'] = text(m.group(2), 20)
        if m.group(3):
            try:
                d['signature_updated'] = int(time.mktime(time.strptime(m.group(3).strip(), '%a %b %d %H:%M:%S %Y')))
            except ValueError:
                d['signature_text'] = text(m.group(3), 60)
    return d


def mdatp():
    if not which('mdatp'):
        return None
    code, out, err = run(['mdatp', 'health'], 60)
    fields = {}
    for line in out.splitlines():
        k, sep, v = line.partition(':')
        if sep:
            fields[k.strip()] = v.strip().strip('"')
    yes = lambda k: fields.get(k, '').lower() == 'true'
    d = {'installed': True, 'healthy': yes('healthy'), 'realtime': yes('real_time_protection_enabled'), 'licensed': yes('licensed'),
         'version': text(fields.get('app_version'), 40), 'signature_version': text(fields.get('definitions_version'), 40),
         'signature_status': text(fields.get('definitions_status'), 60), 'mode': text(fields.get('passive_mode_enabled') == 'true' and 'Passive' or 'Active', 20)}
    m = re.search(r'(\d{9,})', fields.get('definitions_updated', ''))
    if m:
        t = int(m.group(1))
        d['signature_updated'] = t // 1000 if t > 10 ** 11 else t
    if code != 0 and not fields:
        d['error'] = text(err or out, 200)
    return d


def luks():
    if not which('lsblk'):
        return {'available': False, 'volumes': []}
    code, out, _ = run(['lsblk', '-J', '-p', '-o', 'NAME,TYPE,FSTYPE,MOUNTPOINT,SIZE,UUID'], 30)
    try:
        tree = json.loads(out).get('blockdevices') or []
    except ValueError:
        return {'available': False, 'volumes': []}
    vols = []

    def walk(nodes):
        for n in nodes:
            if n.get('fstype') == 'crypto_LUKS' and len(vols) < 32:
                mounts = []

                def under(kids):
                    for k in kids or ():
                        if k.get('mountpoint'):
                            mounts.append(k['mountpoint'])
                        under(k.get('children'))
                under(n.get('children'))
                vols.append({'device': text(n.get('name'), 120), 'uuid': text(n.get('uuid'), 60), 'size': text(n.get('size'), 20),
                             'open': bool(n.get('children')), 'mounts': [text(m, 200) for m in mounts[:8]]})
            walk(n.get('children') or ())
    walk(tree)
    return {'available': True, 'volumes': vols}


def status(a):
    return {'platform': 'linux', 'clamav': clamav(), 'mdatp': mdatp(), 'luks': luks(), 'scanning': scanning(), 'last_scan': last_scan()}


def start_scan(a, full):
    need(which('systemd-run'), 'systemd-run is needed to start a scan')
    need(not scanning(), 'A scan started from HX RMM is already running on this device')
    m = mdatp()
    paths = ['/'] if full else [p for p in QUICK if os.path.isdir(p)]
    if m and not which('clamscan'):
        engine = 'mdatp'
        cmd = ['mdatp', 'scan', 'full' if full else 'quick']
    else:
        clam = which('clamdscan') if active('clamav-daemon') else None
        clam = clam or which('clamscan')
        need(clam, 'No antivirus to scan with: install ClamAV (apt install clamav clamav-daemon) or Microsoft Defender for Endpoint')
        engine = os.path.basename(clam)
        cmd = [clam, '--infected', '--stdout']
        if engine == 'clamscan':
            cmd += ['--recursive'] + ['--exclude-dir=' + x for x in SKIP]
        else:
            cmd += ['--multiscan', '--fdpass']
        cmd += paths
    with open(LOG, 'w') as f:
        os.chmod(LOG, 0o600)
        f.write('HXSCAN engine=%s kind=%s started=%d paths=%s\n' % (engine, 'full' if full else 'quick', int(time.time()), ','.join(paths)))
    # The unit appends its output to the log; it runs at low priority so the device stays usable.
    sh = 'exec "$@" >>%s 2>&1' % LOG
    code, out, err = run(['systemd-run', '--unit=' + UNIT, '--collect', '--quiet', '--nice=10', '-p', 'IOSchedulingClass=idle',
                          '/bin/sh', '-c', sh, 'hx-scan'] + cmd, 30)
    need(code == 0, text(err or out, 300) or 'The scan could not be started')
    return {'ok': True, 'started': 'full' if full else 'quick', 'engine': engine,
            'message': ('Full' if full else 'Quick') + ' scan started with ' + engine + '. The result shows here when it ends.'}


def update_signatures(a):
    m, c = mdatp(), clamav()
    need(m or c, 'No antivirus to update: install ClamAV (apt install clamav clamav-daemon) or Microsoft Defender for Endpoint')
    done = []
    if m:
        code, out, err = run(['mdatp', 'definitions', 'update'], 280)
        need(code == 0, text(err or out, 300) or 'mdatp could not update its definitions')
        done.append('Microsoft Defender for Endpoint')
    if c:
        if c.get('updater'):   # the freshclam service holds the lock: a restart makes it check now
            code, out, err = run(['systemctl', 'restart', 'clamav-freshclam'], 60)
            need(code == 0, text(err or out, 300) or 'clamav-freshclam could not be restarted')
            time.sleep(20)
        else:
            code, out, err = run(['freshclam', '--quiet'], 280)
            need(code == 0, text(err or out, 300) or 'freshclam failed (exit %d)' % code)
        done.append('ClamAV')
    after = clamav() or {}
    return {'ok': True, 'message': 'Signatures updated: ' + ', '.join(done) + (' (ClamAV ' + after['signature_version'] + ')' if after.get('signature_version') else '')}


def realtime_on(a):
    m = mdatp()
    if m:
        if m.get('realtime'):
            return {'ok': True, 'message': 'Real-time protection was already on'}
        code, out, err = run(['mdatp', 'config', 'real-time-protection', '--value', 'enabled'], 60)
        need(code == 0, text(err or out, 300) or 'mdatp could not turn real-time protection on (a managed setting may turn it off)')
        return {'ok': True, 'message': 'Real-time protection is on'}
    c = clamav()
    need(c, 'No antivirus with real-time protection is installed')
    need(which('systemctl'), 'systemd is needed')
    code, out, err = run(['systemctl', 'enable', '--now', 'clamav-daemon', 'clamav-freshclam'], 120)
    need(code == 0, text(err or out, 300) or 'The ClamAV services could not be started')
    return {'ok': True, 'message': 'ClamAV daemon and signature updates are running. ClamAV scans on request; for on-access scanning set up clamonacc.'}


OPS = {'status': status, 'scan_quick': lambda a: start_scan(a, False), 'scan_full': lambda a: start_scan(a, True),
       'update_signatures': update_signatures, 'realtime_on': realtime_on}


def main():
    try:
        a = json.loads(base64.b64decode(HX_ARGS).decode())  # noqa: F821 (the broker defines HX_ARGS above this file)
        fn = OPS.get(a.get('action')) if a.get('tool') == 'security' else None
        need(fn, 'This action is not available on Linux')
        answer = fn(a)
    except Refused as e:
        answer = {'error': str(e)}
    except PermissionError as e:
        answer = {'error': 'Access denied: ' + (e.filename or str(e))[:300]}
    except OSError as e:
        answer = {'error': (e.strerror or type(e).__name__) + (': ' + str(e.filename)[:300] if e.filename else '')}
    except Exception as e:   # never a traceback with paths or data in it: the type is enough to report
        answer = {'error': 'Unexpected error on the device: ' + type(e).__name__}
    sys.stdout.write('\n' + MARK + json.dumps(answer, separators=(',', ':')) + '\n')
    sys.stdout.flush()


main()
