# HX LOCAL ADMIN PASSWORDS 1.0.0: the Linux side of local admin password rotation. Sent by the Remote broker over the
# managed root SSH trust and run once with python3 (3.6 or later, standard library only). The broker puts one line in
# front of this file: HX_ARGS = '<Base64 JSON>', the operation and its arguments, which this program reads as data and
# never runs through a shell. The answer is one line, MARK + JSON, on stdout.
#
# The password is set with chpasswd, which hashes it the way the system is configured to (PAM, yescrypt or SHA-512),
# reading "name:password" from its standard input: it never appears on a command line, in a file or in a log.
import base64, grp, json, os, pwd, subprocess, sys, time

MARK = '@@HXTOOL@@'
ENV = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
SHADOW = '/etc/shadow'
ADMIN_GROUPS = ('sudo', 'wheel', 'admin')


class Refused(Exception):
    pass


def need(ok, message):
    if not ok:
        raise Refused(message)


def run(args, data=None, timeout=60):
    try:
        p = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           stdin=None if data is not None else subprocess.DEVNULL, env=ENV, timeout=timeout)
    except FileNotFoundError:
        raise Refused(args[0] + ' is not installed on this device')
    except subprocess.TimeoutExpired:
        raise Refused(args[0] + ' did not answer in time')
    return p.returncode, p.stdout.decode('utf-8', 'replace'), p.stderr.decode('utf-8', 'replace')


def text(v, n):
    v = ' '.join(str(v or '').split())
    return v[:n]


def shadow(name):
    """(last change in seconds since 1970 or None, locked or None) from /etc/shadow."""
    try:
        with open(SHADOW) as f:
            for line in f:
                a = line.rstrip('\n').split(':')
                if len(a) >= 3 and a[0] == name:
                    last = int(a[2]) * 86400 if a[2].isdigit() else None
                    return last, a[1].startswith('!') or a[1] in ('*', '')
    except OSError:
        pass
    return None, None


def groups_of(name, gid):
    out = set()
    for g in grp.getgrall():
        if name in g.gr_mem or g.gr_gid == gid:
            out.add(g.gr_name)
    return out


def describe(name):
    try:
        p = pwd.getpwnam(name)
    except KeyError:
        return {'exists': False, 'name': name}
    last, locked = shadow(name)
    groups = groups_of(name, p.pw_gid)
    return {'exists': True, 'name': name, 'uid': p.pw_uid, 'shell': p.pw_shell, 'last_set': last, 'locked': locked,
            'administrator': p.pw_uid == 0 or bool(groups & set(ADMIN_GROUPS)), 'enabled': not locked}


def status(a):
    return {'platform': 'linux', 'domain_controller': False, 'account': describe(a.get('account') or 'root')}


def admin_group():
    for g in ADMIN_GROUPS[:2]:
        try:
            grp.getgrnam(g)
            return g
        except KeyError:
            continue
    raise Refused('Neither a sudo nor a wheel group exists on this device')


def set_password(a):
    name, pw, create = a.get('account') or 'root', a.get('password'), a.get('create') is True
    need(isinstance(pw, str) and 14 <= len(pw) <= 64 and ':' not in pw and '\n' not in pw, 'Invalid password')
    made = False
    try:
        pwd.getpwnam(name)
    except KeyError:
        need(create, 'There is no account named %s on this device. Create it, or turn on "Create the account when it is missing".' % name)
        group = admin_group()
        code, out, err = run(['useradd', '--create-home', '--shell', '/bin/bash', '--comment', 'Local administrator managed by HyperX RMM',
                              '--groups', group, name])
        need(code == 0, text(err or out, 300) or 'useradd failed')
        made = True
    else:
        if create and name != 'root' and not describe(name)['administrator']:
            code, out, err = run(['usermod', '--append', '--groups', admin_group(), name])
            need(code == 0, text(err or out, 300) or 'usermod failed')
    code, out, err = run(['chpasswd'], ('%s:%s\n' % (name, pw)).encode())
    need(code == 0, text(err or out, 300) or 'chpasswd failed')
    try:   # the password is changed now: reading it back must not turn this into a failure
        d = describe(name)
    except Exception:
        d = {}
    today = int(time.time() // 86400) * 86400
    if d.get('last_set') is not None and d['last_set'] < today - 86400:
        return {'set': None, 'reason': 'chpasswd finished, but /etc/shadow does not show a new password'}
    return {'set': True, 'created': made, 'account': name, 'enabled': d.get('enabled'), 'administrator': d.get('administrator')}


OPS = {'status': status, 'set': set_password}


def main():
    a, op = {}, ''
    try:
        a = json.loads(base64.b64decode(HX_ARGS).decode())  # noqa: F821 (the broker defines HX_ARGS above this file)
        op = a.get('action') if a.get('tool') == 'laps' else ''
        fn = OPS.get(op)
        need(fn, 'This action is not available on Linux')
        answer = fn(a)
    except Exception as e:   # never a traceback with paths or data in it
        why = str(e) if isinstance(e, Refused) else 'Access denied' if isinstance(e, PermissionError) else 'Unexpected error on the device: ' + type(e).__name__
        # A failed change says so as an answer, not as an error: the server then knows the old password is still in use.
        answer = {'set': False, 'reason': why} if op == 'set' else {'error': why}
    sys.stdout.write('\n' + MARK + json.dumps(answer, separators=(',', ':')) + '\n')
    sys.stdout.flush()


main()
