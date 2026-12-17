"""HX REMOTE EXTRAS 1.0.0: session recording and end-user consent for remote sessions.

Both are off on a new installation and are turned on by root with `hxremote-session` (never from the browser):

    /etc/hyperx-rmm/remote/sessions.json   (root-owned, 0644)
    {
      "recording": {"enabled": false, "desktop": true, "terminal": true,
                    "retention_days": 30, "max_session_mb": 2048, "max_total_gb": 50},
      "consent":   {"windows_desktop": false, "linux_terminal": false, "windows_terminal": false,
                    "timeout": 30, "unattended": "allow"}
    }

recording  Windows remote desktop pictures and terminal output (Linux SSH, Windows PowerShell) are written to
           /var/lib/hyperx-rmm/remote/recordings and deleted after retention_days, oldest first when the total
           passes max_total_gb. Keystrokes, clipboard text and file contents are never recorded.
consent    The person signed in on the device must click Allow before the session starts. "unattended" decides
           what happens when nobody is signed in (or the screen is locked): "allow" starts the session, "deny"
           refuses it. No answer within "timeout" seconds refuses it. windows_terminal (HX HELP 1.0.0) asks through
           the HyperX Help app, which must be turned on (Help requests > Settings): the prompt appears in the session
           of the person signed in at the console. A device where the app is not running counts as "cannot show a
           prompt", which "unattended" decides like a Linux desktop without zenity.

A missing file means both are off. A file that exists but is unsafe or invalid turns recording off and asks for
consent everywhere, so a broken policy never records silently and never skips a prompt that was asked for.
"""
import json, pathlib, stat

CONF = pathlib.Path('/etc/hyperx-rmm/remote')
POLICY = CONF / 'sessions.json'
RECORDING = {'enabled': False, 'desktop': True, 'terminal': True, 'retention_days': 30, 'max_session_mb': 2048, 'max_total_gb': 50}
CONSENT = {'windows_desktop': False, 'linux_terminal': False, 'windows_terminal': False, 'timeout': 30, 'unattended': 'allow'}
LIMITS = {'retention_days': (1, 3650), 'max_session_mb': (10, 65536), 'max_total_gb': (1, 10240), 'timeout': (10, 90)}
UNATTENDED = ('allow', 'deny')


def defaults():
    return {'recording': dict(RECORDING), 'consent': dict(CONSENT)}


def validate(d):
    """Return a complete policy from a parsed file; raise ValueError for anything unexpected."""
    if not isinstance(d, dict) or not set(d) <= {'recording', 'consent'}:
        raise ValueError('Invalid session policy')
    out = defaults()
    for section, base in (('recording', RECORDING), ('consent', CONSENT)):
        part = d.get(section, {})
        if not isinstance(part, dict) or not set(part) <= set(base):
            raise ValueError('Invalid ' + section + ' settings')
        for k, v in part.items():
            if isinstance(base[k], bool):
                if type(v) is not bool:
                    raise ValueError(section + '.' + k + ' must be true or false')
            elif k == 'unattended':
                if v not in UNATTENDED:
                    raise ValueError('consent.unattended must be "allow" or "deny"')
            else:
                lo, hi = LIMITS[k]
                if type(v) is not int or not lo <= v <= hi:
                    raise ValueError(f'{section}.{k} must be a whole number from {lo} to {hi}')
            out[section][k] = v
    return out


def load(policy=None):
    p = POLICY if policy is None else policy
    try:
        s = p.lstat()
    except FileNotFoundError:
        return defaults()
    if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_nlink != 1 or s.st_mode & 0o022 or s.st_size > 65536:
        raise ValueError('Unsafe session policy file')
    return validate(json.loads(p.read_bytes()))


def safe(policy=None):
    """The policy the broker applies. Never raises."""
    try:
        return load(policy)
    except (OSError, ValueError, TypeError, AttributeError):
        d = defaults()
        d['consent'].update(windows_desktop=True, linux_terminal=True, windows_terminal=True, unattended='deny')
        return d


def recording(kind, policy=None):
    """True when a new session of this kind ('desktop' or 'terminal') must be recorded."""
    r = safe(policy)['recording']
    return r['enabled'] is True and r.get(kind) is True


def consent(kind, policy=None):
    """None when no consent is needed, else {'timeout': seconds, 'unattended': 'allow'|'deny'}."""
    c = safe(policy)['consent']
    if c.get(kind) is not True:
        return None
    return {'timeout': c['timeout'], 'unattended': c['unattended']}


def summary(policy=None):
    """What the audit page shows (no paths)."""
    try:
        d = load(policy)
        d['valid'] = True
    except (OSError, ValueError, TypeError, AttributeError) as e:
        d = safe(policy)
        d['valid'] = False
        d['error'] = str(e)[:200]
    return d
