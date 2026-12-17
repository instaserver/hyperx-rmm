#!/usr/bin/python3
"""HyperX Help for Linux desktops: send a help request to IT and read the answers. HX HELP 1.0.0

Installed by the HyperX RMM agent as /opt/hyperx-help/hyperx-help with a "Request IT help" entry in the application
menu, only while an administrator has turned the app on. It runs as the person who opens it and needs no rights:
it writes the request to /var/lib/hyperx-help/outbox (a drop folder everyone may add to but nobody may list or read),
and the agent, which runs as root, sends it to HyperX RMM within a minute, naming the account that owns the file.
Answers come back to /var/lib/hyperx-help/status/<uid>.json, readable only by that account.

It uses zenity (GNOME and most desktops) or, without it, questions in the terminal (hyperx-help --text).
"""
import json, os, pathlib, secrets, shutil, subprocess, sys, tempfile, time

ROOT = pathlib.Path('/var/lib/hyperx-help')
OUTBOX = ROOT / 'outbox'
URGENCY = (('normal', 'Normal'), ('low', 'Low: whenever you have time'), ('high', 'High: I cannot work'))
SHOT_MAX = 700 * 1024


def settings():
    try:
        d = json.loads((ROOT / 'settings.json').read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def status():
    try:
        d = json.loads((ROOT / 'status' / ('%d.json' % os.getuid())).read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def title(cfg):
    return ((cfg.get('company') or '').strip() + ' IT support').strip()


def drop(obj, prefix=''):
    """Write a file for the agent: written under a temporary name, then renamed, so it is never read half-written."""
    data = json.dumps(obj).encode()
    fd, tmp = tempfile.mkstemp(dir=OUTBOX, prefix='.new-')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
        os.chmod(tmp, 0o600)
        name = prefix + secrets.token_hex(16) + '.json'
        os.rename(tmp, OUTBOX / name)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def refresh():
    try:
        drop({'refresh': True}, 'refresh-')
    except OSError:
        pass


def screenshot():
    """A PNG of the screen from the first tool found, or None."""
    path = pathlib.Path(tempfile.mkdtemp()) / 'screen.png'
    tools = []
    if os.environ.get('WAYLAND_DISPLAY'):
        tools += [['grim', str(path)]]
    tools += [['gnome-screenshot', '-f', str(path)], ['spectacle', '-b', '-n', '-f', '-o', str(path)], ['scrot', '-o', str(path)],
              ['import', '-window', 'root', str(path)]]
    try:
        for t in tools:
            if shutil.which(t[0]):
                try:
                    subprocess.run(t, timeout=20, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                except (OSError, subprocess.TimeoutExpired):
                    continue
                if path.is_file() and 0 < path.stat().st_size:
                    raw = path.read_bytes()
                    return raw if raw.startswith(b'\x89PNG\r\n\x1a\n') else None
        return None
    finally:
        shutil.rmtree(path.parent, ignore_errors=True)


def request_body(subject, message, urgency, phone, email, shot):
    import base64
    d = {'subject': subject.strip()[:120], 'message': message.strip()[:4000], 'urgency': urgency,
         'contact': {k: v.strip() for k, v in (('phone', phone[:40]), ('email', email[:120])) if v.strip()},
         'session': os.environ.get('XDG_SESSION_TYPE', '')[:20], 'created': int(time.time())}
    if shot:
        d['screenshot'] = {'type': 'png', 'data': base64.b64encode(shot).decode()}
    return d


def requests_text(st):
    rows = st.get('requests') or []
    if not rows:
        return 'You have not sent a help request from this computer yet.'
    out = []
    for r in rows:
        out.append('%s  [%s]  %s' % (time.strftime('%Y-%m-%d %H:%M', time.localtime(r.get('created', 0))), r.get('state_label', ''), r.get('subject', '')))
        for m in r.get('replies') or []:
            out.append('    %s, %s:' % (m.get('by', ''), time.strftime('%Y-%m-%d %H:%M', time.localtime(m.get('at', 0)))))
            out += ['      ' + x for x in str(m.get('text', '')).splitlines()]
        out.append('')
    return '\n'.join(out)


def contact_text(cfg):
    lines = [x for x in (cfg.get('welcome'), ('Phone: ' + cfg['phone']) if cfg.get('phone') else '', ('E-mail: ' + cfg['email']) if cfg.get('email') else '',
                         ('Web: ' + cfg['url']) if cfg.get('url') else '', ('Hours: ' + cfg['hours']) if cfg.get('hours') else '') if x]
    return '\n'.join(lines)


# ---------------------------------------------------------------- zenity

def zenity(*args, text_in=None):
    r = subprocess.run(['zenity', *args], input=text_in, capture_output=True, text=True)
    return r.returncode, r.stdout.rstrip('\n')


def gui(cfg):
    name = title(cfg)
    while True:
        code, choice = zenity('--list', '--title=' + name, '--text=' + (cfg.get('welcome') or 'How can we help?'), '--column=Choose',
                              'Request help', 'My requests and answers', 'Contact IT support', '--hide-header', '--width=420', '--height=300')
        if code != 0 or not choice:
            return
        if choice.startswith('Request'):
            gui_request(cfg, name)
        elif choice.startswith('My'):
            refresh()
            zenity('--text-info', '--title=' + name + ': my requests', '--width=640', '--height=480', text_in=requests_text(status()) +
                   '\n\n(Answers arrive within a few minutes. Open this window again to see new ones.)')
        else:
            zenity('--info', '--title=' + name, '--text=' + (contact_text(cfg) or 'Use Request help to reach IT support.'), '--no-markup')


def gui_request(cfg, name):
    code, out = zenity('--forms', '--title=' + name, '--text=Request help', '--separator=\x1f', '--add-entry=What is wrong? (short)',
                       '--add-combo=How urgent?', '--combo-values=' + '|'.join(x[1] for x in URGENCY),
                       '--add-entry=Phone (optional)', '--add-entry=E-mail (optional)')
    if code != 0:
        return
    parts = (out.split('\x1f') + ['', '', '', ''])[:4]
    subject = parts[0].strip()
    if not subject:
        zenity('--error', '--title=' + name, '--text=Please say in a few words what is wrong.', '--no-markup')
        return
    urgency = next((k for k, label in URGENCY if label == parts[1]), 'normal')
    code, message = zenity('--text-info', '--editable', '--title=' + name + ': describe the problem', '--width=560', '--height=360',
                           text_in='')
    if code != 0:
        return
    shot = None
    if cfg.get('screenshots', True) and zenity('--question', '--title=' + name, '--no-markup',
                                               '--text=Include a picture of your screen? It helps IT see the problem. Close anything private first.')[0] == 0:
        time.sleep(1)
        shot = screenshot()
        if shot is None or len(shot) > SHOT_MAX:
            zenity('--warning', '--title=' + name, '--no-markup', '--text=The screenshot could not be added. Your request will be sent without it.')
            shot = None
    try:
        drop(request_body(subject, message, urgency, parts[2], parts[3], shot))
    except OSError:
        zenity('--error', '--title=' + name, '--no-markup', '--text=The request could not be saved. Please call IT support.\n\n' + contact_text(cfg))
        return
    zenity('--info', '--title=' + name, '--no-markup', '--text=Thank you. Your request is on its way to IT support. You can follow it under "My requests and answers".')


# ---------------------------------------------------------------- terminal

def text_mode(cfg):
    print(title(cfg))
    if cfg.get('welcome'):
        print(cfg['welcome'])
    if '--list' in sys.argv:
        refresh()
        print(requests_text(status()))
        return
    subject = input('What is wrong? (short) ').strip()
    if not subject:
        print('Nothing sent.')
        return
    print('Describe the problem. Finish with an empty line.')
    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if not line:
            break
        lines.append(line)
    urgent = input('Can you still work? [Y/n] ').strip().lower().startswith('n')
    phone = input('Phone (optional): ')
    drop(request_body(subject, '\n'.join(lines), 'high' if urgent else 'normal', phone, '', None))
    print('Sent. Your IT team will see it within a minute. Run "hyperx-help --text --list" to read the answers.')


def main():
    if os.geteuid() == 0:
        raise SystemExit('Run HyperX Help as yourself, not as root.')
    cfg = settings()
    if cfg.get('enabled') is not True or not OUTBOX.is_dir():
        raise SystemExit('HyperX Help is turned off on this computer.')
    if '--text' in sys.argv or not (shutil.which('zenity') and (os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY'))):
        text_mode(cfg)
    else:
        gui(cfg)


if __name__ == '__main__':
    main()
