"""HX SCRIPT LIBRARY 1.1.0: typed script parameters.

A script declares up to 20 parameters. Each one has a name, a type and optional label, help text, default, choices
(choice) and limits (integer):

    string    one line, up to 1024 characters
    text      several lines, up to 8 KB
    integer   a whole number, optionally between min and max
    boolean   true or false
    choice    one of a fixed list

When the script runs, every value is checked against its definition, then set as a variable in front of the script
as written (the same way vault secrets are handed over, see hxvault.prepare):

    PowerShell   $Name = 'value' (strings and text travel Base64-encoded), [int]$Count = 5, $Force = $true
    Bash         Name='value'    (single-quoted, so nothing in a value is ever run), Force=true / false

A value is data, never code: there is no way for a value to change what the script does other than through the
variable it lands in. Parameters are never secrets: a secret belongs in the vault (HX_SECRET_<NAME>), and a value
that names one is refused so that a run can never be used to reach a secret the script itself does not read.
"""
import base64, json, re

TYPES = ('string', 'text', 'integer', 'boolean', 'choice')
NAME = re.compile(r'[A-Za-z][A-Za-z0-9]{0,31}\Z')
MAX_PARAMS = 20; MAX_STRING = 1024; MAX_TEXT = 8192; MAX_CHOICES = 30; MAX_CHOICE = 100
INT_MIN = -2**31; INT_MAX = 2**31 - 1
# Names that would clash with PowerShell automatic or preference variables, or the runner's own variables (hx...).
# PowerShell variable names ignore case, so this check does too.
RESERVED = {n.lower() for n in (
    'args', 'ConsoleFileName', 'Error', 'Event', 'EventArgs', 'EventSubscriber', 'ExecutionContext', 'false', 'foreach',
    'HOME', 'Host', 'input', 'IsCoreCLR', 'IsLinux', 'IsMacOS', 'IsWindows', 'LastExitCode', 'Matches', 'MyInvocation',
    'NestedPromptLevel', 'null', 'PID', 'PROFILE', 'PSBoundParameters', 'PSCmdlet', 'PSCommandPath', 'PSCulture',
    'PSDebugContext', 'PSEdition', 'PSHOME', 'PSItem', 'PSScriptRoot', 'PSSenderInfo', 'PSUICulture', 'PSVersionTable',
    'PWD', 'Sender', 'ShellId', 'StackTrace', 'switch', 'this', 'true', 'OFS', 'ConfirmPreference', 'DebugPreference',
    'ErrorActionPreference', 'ErrorView', 'FormatEnumerationLimit', 'InformationPreference', 'LogCommandHealthEvent',
    'MaximumHistoryCount', 'OutputEncoding', 'ProgressPreference', 'VerbosePreference', 'WarningPreference', 'WhatIfPreference')}
# Bash's own variables (Bash names are case-sensitive, so LogName is fine but LOGNAME is not).
BASH_RESERVED = {
    'PATH', 'IFS', 'PS1', 'PS2', 'PS3', 'PS4', 'OLDPWD', 'SHELL', 'USER', 'LANG', 'UID', 'EUID', 'PPID', 'RANDOM', 'SECONDS',
    'LINENO', 'HOSTNAME', 'OPTIND', 'OPTARG', 'TMPDIR', 'TERM', 'REPLY', 'GROUPS', 'FUNCNAME', 'PIPESTATUS', 'SHLVL',
    'BASHPID', 'BASHOPTS', 'SHELLOPTS', 'HISTFILE', 'CDPATH', 'ENV', 'MAIL', 'LOGNAME', 'HOME', 'PWD'}


class Invalid(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise Invalid(message)


def _line(v, hi, what, multiline=False):
    need(isinstance(v, str) and len(v) <= hi, f'{what} must be text of at most {hi} characters')
    need(not any((ord(ch) < 32 and not (multiline and ch in '\t\n')) or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF
                 for ch in v.replace('\r\n', '\n')), f'{what} contains characters that are not allowed')
    return v.replace('\r\n', '\n') if multiline else v


def _int(v, what):
    need(type(v) is int and INT_MIN <= v <= INT_MAX, f'{what} must be a whole number')
    return v


def value(p, v, what=None):
    """v checked against the definition p; the cleaned value."""
    what = what or p.get('label') or p['name']
    t = p['type']
    if t == 'integer':
        if isinstance(v, str) and re.fullmatch(r'-?\d{1,10}', v.strip()):
            v = int(v.strip())
        v = _int(v, what)
        need(p.get('min') is None or v >= p['min'], f'{what} must be at least {p.get("min")}')
        need(p.get('max') is None or v <= p['max'], f'{what} must be at most {p.get("max")}')
    elif t == 'boolean':
        if v in ('true', 'false'):
            v = v == 'true'
        need(type(v) is bool, f'{what} must be true or false')
    elif t == 'choice':
        need(isinstance(v, str) and v in p['choices'], f'{what} must be one of: ' + ', '.join(p['choices'][:10]))
    else:
        v = _line(v, MAX_TEXT if t == 'text' else MAX_STRING, what, multiline=t == 'text')
    if isinstance(v, str):
        need('HX_SECRET_' not in v.upper(), f'{what} may not name a vault secret (HX_SECRET_...)')
    return v


def definitions(v):
    """A clean list of parameter definitions (raises Invalid)."""
    if v is None:
        return []
    need(isinstance(v, list) and len(v) <= MAX_PARAMS, f'At most {MAX_PARAMS} parameters')
    out, seen = [], set()
    for i, d in enumerate(v, 1):
        need(isinstance(d, dict) and set(d) <= {'name', 'label', 'type', 'required', 'default', 'description', 'choices', 'min', 'max'},
             f'Parameter {i} is not valid')
        name = d.get('name')
        need(isinstance(name, str) and NAME.fullmatch(name), f'Parameter {i}: a name starts with a letter and uses only letters and digits (up to 32)')
        need(name.lower() not in RESERVED and name not in BASH_RESERVED and not name.lower().startswith('hx'), f'Parameter {i}: {name} is a reserved name; choose another')
        need(name.lower() not in seen, f'Parameter {name} is listed twice')
        seen.add(name.lower())
        t = d.get('type', 'string')
        need(t in TYPES, f'Parameter {name}: unknown type')
        p = {'name': name, 'label': _line(d.get('label') or '', 60, f'Parameter {name} label').strip(), 'type': t,
             'required': d.get('required', False), 'description': _line(d.get('description') or '', 200, f'Parameter {name} help').strip()}
        need(type(p['required']) is bool, f'Parameter {name}: required is true or false')
        if t == 'choice':
            ch = d.get('choices')
            need(isinstance(ch, list) and 1 <= len(ch) <= MAX_CHOICES, f'Parameter {name}: give 1 to {MAX_CHOICES} choices')
            ch = [_line(c, MAX_CHOICE, f'Parameter {name} choice').strip() for c in ch]
            need(all(ch) and len(set(ch)) == len(ch), f'Parameter {name}: choices must be filled in and different')
            p['choices'] = ch
        if t == 'integer':
            for k in ('min', 'max'):
                p[k] = None if d.get(k) in (None, '') else _int(d.get(k), f'Parameter {name} {k}')
            need(p['min'] is None or p['max'] is None or p['min'] <= p['max'], f'Parameter {name}: min is above max')
        default = d.get('default')
        if default is None or default == '':
            p['default'] = None
        else:
            p['default'] = value(p, default, f'Parameter {name} default')
        out.append(p)
    return out


def load(text):
    """Stored definitions (JSON) -> list."""
    try:
        v = json.loads(text or '[]')
    except ValueError:
        return []
    return v if isinstance(v, list) else []


def resolve(defs, given):
    """{name: value} for a run: given values checked, defaults filled in, required ones present."""
    given = {} if given is None else given
    need(isinstance(given, dict), 'Invalid parameters')
    names = {p['name'] for p in defs}
    extra = [k for k in given if k not in names]
    need(not extra, 'Unknown parameter: ' + ', '.join(str(k)[:32] for k in extra[:3]))
    out = {}
    for p in defs:
        v = given.get(p['name'])
        if v is None or (v == '' and p['type'] not in ('string', 'text')) or (v == '' and p['required']):
            v = p.get('default')
        if v is None:
            need(not p['required'], (p.get('label') or p['name']) + ' is required')
            out[p['name']] = None
            continue
        out[p['name']] = value(p, v)
    return out


def missing(defs):
    """Names of required parameters without a default: a run with no values given cannot start."""
    return [p['name'] for p in defs if p['required'] and p.get('default') is None]


def _bash(v):
    if v is None:
        return "''"
    if isinstance(v, bool):
        return 'true' if v else 'false'
    if isinstance(v, int):
        return str(v)
    return "'" + v.replace("'", "'\\''") + "'"


def _ps(p, v):
    if v is None:
        return '$null'
    if isinstance(v, bool):
        return '$true' if v else '$false'
    if isinstance(v, int):
        return str(v)
    return "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s'))" % base64.b64encode(v.encode()).decode()


def prelude(shell, defs, values):
    """The lines that set the values, for the script's language."""
    if not defs:
        return ''
    if shell == 'bash':
        return ''.join('%s=%s\n' % (p['name'], _bash(values.get(p['name']))) for p in defs)
    return ''.join(('[int]' if p['type'] == 'integer' and values.get(p['name']) is not None else '') + '$%s = %s\r\n' % (p['name'], _ps(p, values.get(p['name'])))
                   for p in defs)


def ps_header_end(body):
    """Index after leading blank lines, comments and #Requires lines of a PowerShell script."""
    i, n = 0, len(body)
    while i < n:
        rest = body[i:]
        stripped = rest.lstrip()
        if not stripped:
            return n
        i += len(rest) - len(stripped)
        if stripped.startswith('<#'):
            end = body.find('#>', i)
            i = n if end < 0 else end + 2
        elif stripped.startswith('#'):
            end = body.find('\n', i)
            i = n if end < 0 else end + 1
        else:
            return i
    return n


def apply(shell, body, defs, values):
    """The script with its parameter values in front. A PowerShell script that starts with param(...) runs as a
    script block after the variables, so its param block stays first (as hxvault.prepare does for secrets)."""
    pre = prelude(shell, defs, values)
    if not pre:
        return body
    if shell == 'bash':
        return pre + body
    if re.match(r'(\[CmdletBinding[^\]]*\]\s*)?param\s*\(', body[ps_header_end(body):], re.I):
        return pre + '& {\r\n' + body + '\r\n}\r\nexit $LASTEXITCODE\r\n'
    return pre + body


def describe(values):
    """Short text for logs and the run list: Name=value, ... (long values cut)."""
    parts = []
    for k, v in values.items():
        s = '' if v is None else str(v).lower() if isinstance(v, bool) else str(v)
        s = s.replace('\n', ' ')
        parts.append(f'{k}={s[:40]}' + ('…' if len(s) > 40 else ''))
    return ', '.join(parts)
