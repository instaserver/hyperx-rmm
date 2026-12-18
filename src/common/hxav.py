#!/usr/bin/env python3
"""HyperX Anti-Virus: malware protection built into the HyperX RMM agent (Windows and Linux).

The agent itself is the anti-virus. Nothing else is installed on a device and no third-party product is needed. When an
administrator turns HyperX Anti-Virus on (Security > HyperX Anti-Virus > Policy), every Windows and Linux agent in the
policy's scope starts its protection engine ("agent.py av" as hxagent-av.service on Linux, "agent.ps1 -Mode av" as the
scheduled task "HyperX Anti-Virus" on Windows). The engine:

  * scans files when they are written (real-time protection) and on demand or on a schedule (quick and full scans),
    against SHA-256 hashes of known malware and content rules (byte and text patterns, like a small YARA);
  * refuses to start a known-bad program on Linux (fanotify execution permission events) and ends one on Windows as
    soon as it starts;
  * watches new processes for attacker behaviour (behaviour rules on the command line: shadow copies deleted, credential
    dumping, reverse shells, download cradles, coin miners, programs started from temporary folders...);
  * plants ransomware canaries (decoy files) and raises a critical detection when one is changed or deleted;
  * moves detected files to an encoded quarantine on the device (they cannot run there), from where they can be restored or deleted;
  * can isolate the device from the network (network containment): only this server, its fallback servers and DNS stay
    reachable, until someone releases it.

Detections reach the server over the agent's enrolled SSH identity (Sentinel receiver, mode "av"); the receiver keeps
them in /var/lib/hxsentinel/inbox/av. hyperx-rmm-av.timer (root, every 30 seconds) runs "hxav.py sync", which:

  1. takes new reports into the store (one SQLite file in /var/lib/hyperx-rmm/av): device protection state, detections;
  2. sends notices (hxnotify) and queues the "av.detection" webhook event;
  3. refreshes the optional hash feeds when they are due (settings in /etc/hyperx-rmm/av/feeds.json, root 0600);
  4. writes what the agents fetch (mode "av_status"): /var/lib/hxsentinel/av/signatures.json (one bundle for every
     device) and /var/lib/hxsentinel/av/<DEVICE>.json (whether protection is on for it, and its policy).

Response actions on a device (scan now, quarantine, restore, delete a file, end a process, isolate and release) are
signed HyperX Command tickets (src/command/antivirus.py); the browser names a detection or a device, never a path.

Command line (root):

    hxav.py sync                 take reports, notify, refresh feeds, publish (run by the timer)
    hxav.py status               policy, signature counts and devices
    hxav.py detections           open detections
    hxav.py feeds                refresh the hash feeds now
"""
from contextlib import contextmanager
import hashlib, json, os, pathlib, re, sqlite3, sys, time

DB = pathlib.Path(os.environ.get('HX_AV_DB', '/var/lib/hyperx-rmm/av/av.sqlite3'))
SENTINEL = pathlib.Path(os.environ.get('HX_AV_SENTINEL', '/var/lib/hxsentinel'))
INBOX = SENTINEL / 'inbox' / 'av'
OUT = SENTINEL / 'av'
AUTH = SENTINEL / '.ssh' / 'authorized_keys'
FEEDS = pathlib.Path(os.environ.get('HX_AV_FEEDS', '/etc/hyperx-rmm/av/feeds.json'))

HOST = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
ID = re.compile(r'[0-9a-f]{32}\Z')
SHA = re.compile(r'[0-9a-f]{64}\Z')
RULE_ID = re.compile(r'[a-z0-9][a-z0-9_.-]{1,47}\Z')
PLATFORMS = ('windows', 'linux')
SEVERITIES = ('low', 'medium', 'high', 'critical')
SEVERITY_LABEL = {'low': 'Low', 'medium': 'Medium', 'high': 'High', 'critical': 'Critical'}
NOTIFY_SEVERITY = {'low': 'info', 'medium': 'warning', 'high': 'critical', 'critical': 'critical'}
STATES = ('new', 'in_progress', 'resolved', 'false_positive')
STATE_LABEL = {'new': 'New', 'in_progress': 'In progress', 'resolved': 'Resolved', 'false_positive': 'False positive'}
TYPES = ('file', 'process', 'behavior', 'canary', 'exec')
TYPE_LABEL = {'file': 'Malicious file', 'process': 'Malicious program running', 'behavior': 'Suspicious behaviour',
              'canary': 'Ransomware canary', 'exec': 'Program blocked'}
ACTIONS = ('quarantined', 'blocked', 'killed', 'alerted', 'deleted', 'failed', 'isolated')
NOTIFY_PER_HOUR = 20       # notices per device per hour; more detections are kept but summarised
INGEST_PER_RUN = 300
MAX_CUSTOM_HASHES = 20000
MAX_RULES = 300
MAX_ALLOW = 5000
BUNDLE_MAX = 8 * 1024 * 1024   # the signature bundle every agent downloads when it changes

# The test file every anti-virus product detects (https://www.eicar.org): 68 bytes, harmless.
EICAR = r'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
EICAR_SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'

DEFAULTS = {
    'enabled': False,                 # nothing changes on any device until an administrator turns it on
    'platforms': ['windows', 'linux'],
    'groups': [],                     # device group ids; empty: every device of those platforms
    'realtime': True,                 # scan files when they are written in the watched folders
    'block_exec': True,               # Linux: refuse to start a program whose hash is known-bad (fanotify)
    'behavior': True,                 # behaviour rules on new processes
    'behavior_kill': True,            # end the process when a rule says so (otherwise only alert)
    'auto_quarantine': True,          # move detected files to quarantine at once (otherwise only alert)
    'canaries': True,                 # decoy files that ransomware changes first
    'ransomware_isolate': False,      # isolate the device when several canaries change within two minutes
    'schedule': 'weekly',             # off | daily | weekly
    'schedule_day': 6,                # 0 Monday ... 6 Sunday (weekly)
    'schedule_hour': 2,               # local time on the device
    'schedule_type': 'quick',         # quick | full
    'max_file_mb': 64,                # larger files are not hashed or scanned
    'exclude_paths': [],              # folders or files never scanned (prefixes; case-insensitive on Windows)
    'exclude_processes': [],          # program names never checked by behaviour rules (for example backup.exe)
    'watch_linux': ['/home', '/root', '/tmp', '/var/tmp', '/dev/shm', '/srv', '/var/www', '/opt', '/usr/local/bin',
                    '/usr/local/sbin', '/etc/cron.d', '/etc/systemd/system'],
    'watch_windows': ['C:\\Users', 'C:\\ProgramData', 'C:\\Windows\\Temp'],
    'isolation_allow': [],            # extra IPv4/IPv6 addresses or networks reachable while a device is isolated
    'isolation_failsafe_minutes': 240, # an isolated device that cannot reach this server that long releases itself; 0: never
    'notify': 'medium',               # lowest severity that sends a notice
    'retention_days': 180,            # resolved detections are deleted this long after their last change
    'feed_max': 50000,                # most hashes taken from feeds (every agent downloads the bundle when it changes)
}
SCHEDULES = ('off', 'daily', 'weekly')
SCAN_TYPES = ('quick', 'full')

# ---- built-in detection content ------------------------------------------------------------------------------------
# Content rules: a file matches when at least "min" of its strings are found (text, optionally also as UTF-16LE "wide",
# optionally case-insensitive; or hex bytes). "ext" limits a rule to file name endings; "max_kb" to small files.
BUILTIN_RULES = [
    {'id': 'eicar-test', 'name': 'EICAR anti-virus test file', 'severity': 'medium', 'platforms': ['windows', 'linux'],
     'strings': [{'t': EICAR}], 'min': 1, 'max_kb': 1},
    {'id': 'webshell-php', 'name': 'PHP web shell', 'severity': 'high', 'platforms': ['windows', 'linux'],
     'ext': ['.php', '.phtml', '.php5', '.php7', '.inc', '.phar'], 'max_kb': 2048, 'min': 1,
     'strings': [{'t': 'eval(base64_decode($_POST', 'i': True}, {'t': 'eval($_POST[', 'i': True}, {'t': 'eval($_REQUEST[', 'i': True},
                 {'t': 'assert($_POST[', 'i': True}, {'t': 'assert($_REQUEST[', 'i': True}, {'t': 'system($_GET[', 'i': True},
                 {'t': 'passthru($_REQUEST[', 'i': True}, {'t': 'shell_exec($_POST[', 'i': True}, {'t': 'eval(gzinflate(base64_decode(', 'i': True},
                 {'t': 'preg_replace("/.*/e",', 'i': True}]},
    {'id': 'webshell-jsp-aspx', 'name': 'JSP or ASP.NET web shell', 'severity': 'high', 'platforms': ['windows', 'linux'],
     'ext': ['.jsp', '.jspx', '.aspx', '.ashx', '.asmx', '.asp'], 'max_kb': 2048, 'min': 1,
     'strings': [{'t': 'Runtime.getRuntime().exec(request.getParameter(', 'i': True},
                 {'t': 'Process.Start(Request', 'i': True}, {'t': 'eval(Request.Item[', 'i': True}, {'t': 'eval(Request.Form[', 'i': True}]},
    {'id': 'mimikatz', 'name': 'Mimikatz credential theft tool', 'severity': 'critical', 'platforms': ['windows', 'linux'],
     'min': 2, 'strings': [{'t': 'sekurlsa::logonpasswords', 'w': True, 'i': True}, {'t': 'gentilkiwi', 'w': True, 'i': True},
                           {'t': 'mimikatz', 'w': True, 'i': True}, {'t': 'lsadump::sam', 'w': True, 'i': True},
                           {'t': 'kerberos::golden', 'w': True, 'i': True}]},
    {'id': 'coinminer-xmrig', 'name': 'XMRig coin miner', 'severity': 'high', 'platforms': ['windows', 'linux'],
     'min': 2, 'strings': [{'t': 'xmrig', 'i': True}, {'t': 'stratum+tcp://', 'i': True}, {'t': 'donate-level', 'i': True},
                           {'t': 'randomx', 'i': True}, {'t': 'cryptonight', 'i': True}]},
    {'id': 'meterpreter', 'name': 'Meterpreter or reflective DLL payload', 'severity': 'high', 'platforms': ['windows', 'linux'],
     'min': 2, 'strings': [{'t': 'metsrv.dll'}, {'t': 'ReflectiveLoader'}, {'t': 'stdapi_sys_process_execute'}, {'t': 'ext_server_stdapi'}]},
    {'id': 'ransom-note', 'name': 'Ransomware note', 'severity': 'high', 'platforms': ['windows', 'linux'],
     'ext': ['.txt', '.html', '.htm', '.hta', '.rtf', '.url'], 'max_kb': 128, 'min': 2,
     'strings': [{'t': 'your files have been encrypted', 'i': True, 'w': True}, {'t': 'files are encrypted', 'i': True, 'w': True},
                 {'t': 'bitcoin', 'i': True, 'w': True}, {'t': '.onion', 'i': True, 'w': True}, {'t': 'tor browser', 'i': True, 'w': True},
                 {'t': 'decryption key', 'i': True, 'w': True}]},
    {'id': 'reverse-shell-script', 'name': 'Reverse shell in a script', 'severity': 'high', 'platforms': ['linux'],
     'max_kb': 1024, 'min': 1, 'strings': [{'t': 'bash -i >& /dev/tcp/'}, {'t': 'sh -i >& /dev/tcp/'}, {'t': '0<&196;exec 196<>/dev/tcp/'},
                                           {'t': 'nc -e /bin/sh'}, {'t': 'nc -e /bin/bash'}]},
    {'id': 'ps-download-cradle', 'name': 'PowerShell download-and-run script', 'severity': 'high', 'platforms': ['windows'],
     'ext': ['.ps1', '.psm1', '.bat', '.cmd', '.vbs', '.js', '.jse', '.wsf', '.hta', '.lnk'], 'max_kb': 2048, 'min': 1,
     'strings': [{'t': 'IEX (New-Object Net.WebClient).DownloadString(', 'i': True, 'w': True},
                 {'t': 'IEX(New-Object Net.WebClient).DownloadString(', 'i': True, 'w': True},
                 {'t': 'Invoke-Expression (New-Object System.Net.WebClient).DownloadString(', 'i': True, 'w': True},
                 {'t': 'IEX (iwr ', 'i': True, 'w': True}]},
    {'id': 'linux-ldpreload-rootkit', 'name': 'LD_PRELOAD rootkit installer', 'severity': 'high', 'platforms': ['linux'],
     'max_kb': 4096, 'min': 2, 'strings': [{'t': '/etc/ld.so.preload'}, {'t': 'readdir'}, {'t': 'hide_pid', 'i': True}, {'t': 'magic_gid', 'i': True}]},
]

# Behaviour rules: a regular expression on a new process's command line (lower case, spaces normalised). "kill": end
# the process when the policy allows it. "technique": MITRE ATT&CK technique shown with the detection.
BUILTIN_BEHAVIORS = [
    # Windows
    {'id': 'shadow-delete', 'name': 'Shadow copies deleted (ransomware preparation)', 'severity': 'critical', 'platform': 'windows', 'kill': True, 'technique': 'T1490',
     'pattern': r'vssadmin(?:\.exe)?"?\s+delete\s+shadows|wmic(?:\.exe)?"?.*shadowcopy.*delete|win32_shadowcopy.*(?:delete|remove-ciminstance|\.delete\(\))'},
    {'id': 'recovery-off', 'name': 'Windows recovery turned off', 'severity': 'critical', 'platform': 'windows', 'kill': True, 'technique': 'T1490',
     'pattern': r'bcdedit(?:\.exe)?"?.*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)|wbadmin(?:\.exe)?"?\s+delete\s+(?:catalog|systemstatebackup|backup)'},
    {'id': 'lsass-dump', 'name': 'Credential dump of LSASS', 'severity': 'critical', 'platform': 'windows', 'kill': True, 'technique': 'T1003.001',
     'pattern': r'procdump(?:64)?(?:\.exe)?"?.*\slsass|comsvcs(?:\.dll)?[",\s]+#?(?:24|minidump)|sekurlsa::|lsadump::|privilege::debug'},
    {'id': 'log-cleared', 'name': 'Event logs cleared', 'severity': 'high', 'platform': 'windows', 'kill': False, 'technique': 'T1070.001',
     'pattern': r'wevtutil(?:\.exe)?"?\s+(?:cl|clear-log)\s|clear-eventlog\s'},
    {'id': 'ps-cradle', 'name': 'PowerShell downloads and runs code', 'severity': 'high', 'platform': 'windows', 'kill': True, 'technique': 'T1059.001',
     'pattern': r'(?:iex|invoke-expression)\s*\(?\s*\(?\s*(?:new-object\s+(?:system\.)?net\.webclient|\[system\.net\.webclient\]|iwr|invoke-webrequest|irm|invoke-restmethod)'
                r'|(?:downloadstring|downloadfile)\(.{0,200}\)\s*[;|]\s*(?:iex|invoke-expression)'},
    {'id': 'ps-encoded', 'name': 'PowerShell runs a long encoded command', 'severity': 'medium', 'platform': 'windows', 'kill': False, 'technique': 'T1027',
     'pattern': r'(?:powershell|pwsh)(?:\.exe)?"?.*\s[-/]e(?:c|nc|ncodedcommand|ncodedc\w*)?\s+[a-z0-9+/=]{120,}'},
    {'id': 'lolbin-download', 'name': 'System tool used to download a file', 'severity': 'high', 'platform': 'windows', 'kill': True, 'technique': 'T1105',
     'pattern': r'certutil(?:\.exe)?"?.*-urlcache.*(?:https?|ftp)://|bitsadmin(?:\.exe)?"?.*/transfer.*https?://'},
    {'id': 'lolbin-proxy', 'name': 'Script run through a signed Windows binary', 'severity': 'high', 'platform': 'windows', 'kill': True, 'technique': 'T1218',
     'pattern': r'mshta(?:\.exe)?"?\s+"?(?:https?|javascript|vbscript):|regsvr32(?:\.exe)?"?.*/i:\s*"?https?:.*scrobj|rundll32(?:\.exe)?"?.*javascript:'},
    {'id': 'defender-off', 'name': 'Microsoft Defender protection turned off', 'severity': 'high', 'platform': 'windows', 'kill': False, 'technique': 'T1562.001',
     'pattern': r'set-mppreference.*-disable(?:realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning)\s+(?:\$true|1)|add-mppreference.*-exclusionpath\s+"?[a-z]:\\\\?"?\s*$'},
    {'id': 'firewall-off', 'name': 'Windows Firewall turned off', 'severity': 'medium', 'platform': 'windows', 'kill': False, 'technique': 'T1562.004',
     'pattern': r'netsh(?:\.exe)?"?\s+(?:advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+(?:mode=)?disable)'},
    {'id': 'wipe-free-space', 'name': 'Free disk space wiped', 'severity': 'medium', 'platform': 'windows', 'kill': False, 'technique': 'T1485',
     'pattern': r'cipher(?:\.exe)?"?\s+/w:'},
    # Linux
    {'id': 'reverse-shell', 'name': 'Reverse shell', 'severity': 'critical', 'platform': 'linux', 'kill': True, 'technique': 'T1059.004',
     'pattern': r'\b(?:ba|z|da)?sh\s+-i\s*[<>&0-9 ]*/dev/(?:tcp|udp)/|\bnc(?:at)?\b.*\s-[a-z]*e\s*/bin/(?:ba|z|da)?sh|socat\b.*exec:.*(?:sh|bash)'
                r'|python[0-9.]*\s+-c\s+.*socket.*(?:subprocess|pty\.spawn|os\.dup2)|perl\s+-e\s+.*socket.*exec|php\s+-r\s+.*fsockopen.*(?:exec|proc_open)'},
    {'id': 'dev-tcp', 'name': 'Shell redirected to a network connection', 'severity': 'high', 'platform': 'linux', 'kill': False, 'technique': 'T1059.004',
     'pattern': r'/dev/tcp/[0-9a-z.-]+/[0-9]+'},
    {'id': 'coinminer', 'name': 'Coin miner', 'severity': 'high', 'platform': 'linux', 'kill': True, 'technique': 'T1496',
     'pattern': r'stratum\+(?:tcp|ssl|tls)://|\bxmrig\b|--donate-level|\bminerd\b|cpuminer'},
    {'id': 'pipe-to-shell-b64', 'name': 'Encoded script piped to a shell', 'severity': 'high', 'platform': 'linux', 'kill': False, 'technique': 'T1027',
     'pattern': r'base64\s+(?:-d|--decode)\b.*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b'},
    {'id': 'download-to-shell', 'name': 'Download piped straight to a shell', 'severity': 'medium', 'platform': 'linux', 'kill': False, 'technique': 'T1105',
     'pattern': r'\b(?:curl|wget)\b[^|;]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b'},
    {'id': 'history-wipe', 'name': 'Shell history or logs wiped', 'severity': 'medium', 'platform': 'linux', 'kill': False, 'technique': 'T1070',
     'pattern': r'history\s+-c\b|unset\s+histfile|(?:^|\s)>\s*/var/log/(?:auth\.log|secure|syslog|wtmp|btmp|lastlog)\b|shred\b.*/var/log/'},
    {'id': 'immutable-auth', 'name': 'Account files made immutable', 'severity': 'high', 'platform': 'linux', 'kill': False, 'technique': 'T1222.002',
     'pattern': r'chattr\s+\+[ai]+\s+/etc/(?:passwd|shadow|sudoers|ld\.so\.preload)|chattr\s+\+[ai]+\s+/root/\.ssh/authorized_keys'},
]
# Not rules but checks the engine always makes on a new process (shown with the same names):
PROCESS_CHECKS = {'temp-exec': ('Program started from a temporary folder', 'medium', 'T1204.002'),
                  'deleted-exec': ('Program running after its file was deleted', 'high', 'T1070.004'),
                  'known-bad': ('Known malware running', 'critical', 'T1204'),
                  'canary': ('Ransomware canary changed', 'high', 'T1486'),
                  'canary-burst': ('Several ransomware canaries changed (ransomware likely)', 'critical', 'T1486')}


class Error(ValueError):
    """A request that cannot be saved; the message is safe to show to the person."""


def need(ok, message):
    if not ok:
        raise Error(message)


def host(v):
    need(isinstance(v, str) and HOST.fullmatch(v), 'Invalid device name')
    return v


def sha(v):
    v = v.strip().lower() if isinstance(v, str) else v
    need(isinstance(v, str) and SHA.fullmatch(v), 'A SHA-256 hash is 64 hexadecimal characters')
    return v


def line(v, limit, what, empty=True):
    need(isinstance(v, str), 'Invalid ' + what)
    v = ' '.join(v.split())
    need(len(v) <= limit and (empty or v), (what[0].upper() + what[1:] + ' is missing') if not v else 'Invalid ' + what)
    need(all(ord(c) >= 32 and ord(c) != 127 and not 0xD800 <= ord(c) <= 0xDFFF for c in v), 'Invalid ' + what)
    return v


# ---- store ---------------------------------------------------------------------------------------------------------

SCHEMA = '''
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS hashes(sha256 TEXT PRIMARY KEY, name TEXT NOT NULL, severity TEXT NOT NULL, source TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '', by TEXT NOT NULL DEFAULT '', at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS hashes_source ON hashes(source);
CREATE TABLE IF NOT EXISTS allow(sha256 TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', by TEXT NOT NULL DEFAULT '', at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS rules(id TEXT PRIMARY KEY, kind TEXT NOT NULL, body TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
  by TEXT NOT NULL DEFAULT '', at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS devices(host TEXT PRIMARY KEY, kind TEXT NOT NULL, version TEXT NOT NULL DEFAULT '', sampled REAL, received REAL,
  state TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS detections(host TEXT NOT NULL, id TEXT NOT NULL, kind TEXT NOT NULL, at REAL NOT NULL, received REAL NOT NULL,
  type TEXT NOT NULL, severity TEXT NOT NULL, rule TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL DEFAULT '', size INTEGER, pid INTEGER, process TEXT NOT NULL DEFAULT '', cmdline TEXT NOT NULL DEFAULT '',
  user TEXT NOT NULL DEFAULT '', action TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '', technique TEXT NOT NULL DEFAULT '',
  quarantined INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL DEFAULT 'new', updated REAL NOT NULL, notified INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(host, id));
CREATE INDEX IF NOT EXISTS detections_state ON detections(state, at);
CREATE TABLE IF NOT EXISTS history(n INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL, det TEXT NOT NULL DEFAULT '', at REAL NOT NULL,
  by TEXT NOT NULL, text TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS history_det ON history(host, det);
'''


@contextmanager
def db(write=False):
    if not write and not DB.exists():
        c = sqlite3.connect(':memory:')
    else:
        DB.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        c = sqlite3.connect(DB, timeout=10)
        try:
            os.chmod(DB, 0o600)
        except OSError:
            pass
    c.row_factory = sqlite3.Row
    try:
        c.executescript(SCHEMA)
        yield c
        c.commit()
    finally:
        c.close()


def _get(c, k, default=None):
    r = c.execute('SELECT v FROM settings WHERE k=?', (k,)).fetchone()
    return json.loads(r['v']) if r else default


def _put(c, k, v):
    c.execute('INSERT OR REPLACE INTO settings(k, v) VALUES(?, ?)', (k, json.dumps(v, sort_keys=True)))


def _event(c, h, det, by, text, now=None):
    c.execute('INSERT INTO history(host, det, at, by, text) VALUES(?,?,?,?,?)', (h, det or '', time.time() if now is None else now, by[:120], text[:500]))


# ---- policy --------------------------------------------------------------------------------------------------------

def _path_list(v, what, windows):
    need(isinstance(v, list) and len(v) <= 100, 'Invalid ' + what)
    out = []
    for p in v:
        p = line(p, 260, what)
        if not p:
            continue
        if windows:
            need(re.fullmatch(r'(?:[A-Za-z]:\\|\\\\)[^<>"|?*\x00-\x1f]*', p), what[0].upper() + what[1:] + ': use full Windows paths such as C:\\Data')
        else:
            need(p.startswith('/') and '\x00' not in p, what[0].upper() + what[1:] + ': use full paths such as /srv/data')
        out.append(p)
    return sorted(set(out))


def _addresses(v):
    import ipaddress
    need(isinstance(v, list) and len(v) <= 50, 'Invalid isolation allow list')
    out = []
    for a in v:
        a = line(a, 64, 'address')
        if not a:
            continue
        try:
            out.append(str(ipaddress.ip_network(a, strict=False)))
        except ValueError:
            raise Error('Not an IPv4 or IPv6 address or network: ' + a)
    return sorted(set(out))


def clean_policy(d, old=None):
    """A complete, valid policy from d (keys left out keep the old value)."""
    old = dict(DEFAULTS, **(old or {}))
    need(isinstance(d, dict), 'Invalid policy')
    out = dict(old)
    for k in d:
        need(k in DEFAULTS, 'Unknown policy setting: ' + str(k)[:40])
    for k in ('enabled', 'realtime', 'block_exec', 'behavior', 'behavior_kill', 'auto_quarantine', 'canaries', 'ransomware_isolate'):
        if k in d:
            need(type(d[k]) is bool, 'Invalid ' + k)
            out[k] = d[k]
    if 'platforms' in d:
        need(isinstance(d['platforms'], list) and d['platforms'] and set(d['platforms']) <= set(PLATFORMS), 'Choose Windows, Linux or both')
        out['platforms'] = sorted(set(d['platforms']), key=PLATFORMS.index)
    if 'groups' in d:
        need(isinstance(d['groups'], list) and len(d['groups']) <= 50 and all(type(g) is int and g > 0 for g in d['groups']), 'Invalid device groups')
        out['groups'] = sorted(set(d['groups']))
    if 'schedule' in d:
        need(d['schedule'] in SCHEDULES, 'Invalid schedule')
        out['schedule'] = d['schedule']
    if 'schedule_type' in d:
        need(d['schedule_type'] in SCAN_TYPES, 'Invalid scan type')
        out['schedule_type'] = d['schedule_type']
    for k, lo, hi in (('schedule_day', 0, 6), ('schedule_hour', 0, 23), ('max_file_mb', 1, 1024), ('isolation_failsafe_minutes', 0, 10080),
                      ('retention_days', 7, 3650), ('feed_max', 0, 200000)):
        if k in d:
            need(type(d[k]) is int and lo <= d[k] <= hi, '%s must be a whole number from %d to %d' % (k.replace('_', ' ').capitalize(), lo, hi))
            out[k] = d[k]
    if 'notify' in d:
        need(d['notify'] in SEVERITIES + ('off',), 'Invalid notification level')
        out['notify'] = d['notify']
    if 'exclude_paths' in d:
        need(isinstance(d['exclude_paths'], list) and len(d['exclude_paths']) <= 100, 'Invalid exclusions')
        out['exclude_paths'] = sorted({line(p, 260, 'exclusion') for p in d['exclude_paths']} - {''})
        need(all(p.startswith('/') or re.match(r'(?:[A-Za-z]:\\|\\\\)', p) for p in out['exclude_paths']), 'Exclusions are full paths (/srv/data or C:\\Data)')
    if 'exclude_processes' in d:
        need(isinstance(d['exclude_processes'], list) and len(d['exclude_processes']) <= 100, 'Invalid process exclusions')
        names = {line(p, 80, 'program name').lower() for p in d['exclude_processes']} - {''}
        need(all(re.fullmatch(r'[a-z0-9][a-z0-9_.+ -]{0,79}', n) for n in names), 'Process exclusions are program names such as backup.exe')
        out['exclude_processes'] = sorted(names)
    if 'watch_linux' in d:
        out['watch_linux'] = _path_list(d['watch_linux'], 'watched Linux folder', False)
    if 'watch_windows' in d:
        out['watch_windows'] = _path_list(d['watch_windows'], 'watched Windows folder', True)
    if 'isolation_allow' in d:
        out['isolation_allow'] = _addresses(d['isolation_allow'])
    return out


def policy(c=None):
    if c is None:
        with db() as c:
            return policy(c)
    return dict(DEFAULTS, **(_get(c, 'policy') or {}))


def device_policy(p):
    """What an agent receives: everything it acts on, nothing about the server."""
    keys = ('realtime', 'block_exec', 'behavior', 'behavior_kill', 'auto_quarantine', 'canaries', 'ransomware_isolate', 'schedule',
            'schedule_day', 'schedule_hour', 'schedule_type', 'max_file_mb', 'exclude_paths', 'exclude_processes', 'watch_linux',
            'watch_windows', 'isolation_allow', 'isolation_failsafe_minutes')
    return {k: p[k] for k in keys}


# ---- signatures ----------------------------------------------------------------------------------------------------

# A behaviour rule runs on every new process of every covered device: it must not match everyday command lines, and a
# pattern with nested repetition could stall the engine on a long one.
NESTED = re.compile(r'\((?:[^()\\]|\\.)*[+*}](?:[^()\\]|\\.)*\)\s*[+*{]')
BENIGN = {
    'linux': ('/usr/bin/python3 -i /opt/hyperx-agent/agent.py heartbeat', '/usr/sbin/sshd -d', 'sshd: admin [priv]', '/sbin/init', '/lib/systemd/systemd --user',
              '-bash', 'bash', '/bin/sh -c run-parts --report /etc/cron.daily', 'ls -la /home', 'cat /etc/hostname', 'systemctl status nginx',
              'apt-get update', 'dpkg --configure -a', '/usr/sbin/cron -f', 'sudo -i', 'vim /etc/hosts', 'ps aux', 'top', 'ssh admin@fs01.example.com',
              'nginx: worker process', 'python3 manage.py runserver', 'node server.js', 'git pull'),
    'windows': ('c:\\windows\\system32\\svchost.exe -k netsvcs -p -s schedule', 'c:\\windows\\explorer.exe', '"c:\\windows\\system32\\cmd.exe"',
                'powershell.exe -noprofile -noninteractive -executionpolicy remotesigned -file "c:\\programdata\\hyperxagent\\agent.ps1" -mode heartbeat',
                'c:\\windows\\system32\\conhost.exe 0xffffffff -forcev1', 'c:\\windows\\system32\\taskhostw.exe', 'notepad.exe c:\\users\\alice\\notes.txt',
                '"c:\\program files\\google\\chrome\\application\\chrome.exe" --type=renderer', 'c:\\windows\\system32\\wbem\\wmiprvse.exe -embedding',
                'msiexec.exe /i c:\\temp\\setup.msi /qn', 'c:\\windows\\system32\\sc.exe query', 'ipconfig /all', 'whoami', 'tasklist',
                '"c:\\windows\\system32\\openssh\\sshd.exe"', 'c:\\windows\\system32\\rundll32.exe shell32.dll,control_rundll desk.cpl'),
}
# A content rule must not match ordinary files: a Windows program, a shell script, a PHP page, a text file.
BENIGN_FILES = (b'MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00' + b'\x00' * 48 + b'This program cannot be run in DOS mode.\r\r\n$' + b'\x00' * 64 + b'PE\x00\x00.text .rdata .data .rsrc kernel32.dll KERNEL32.dll user32.dll',
                b'\x7fELF\x02\x01\x01\x00' + b'\x00' * 8 + b'/lib64/ld-linux-x86-64.so.2 libc.so.6 GLIBC_2.34 .text .data .bss __libc_start_main',
                b'#!/bin/sh\nset -e\nif [ -f /etc/default/app ]; then . /etc/default/app; fi\nexec /usr/bin/app "$@"\n',
                b'<?php\nrequire __DIR__ . "/vendor/autoload.php";\n$app = new App();\necho htmlspecialchars($app->title());\n?>\n<html><head><title>Home</title></head><body></body></html>',
                b'Meeting notes\r\nThe quick brown fox jumps over the lazy dog.\r\n')


def _content_hits(out, data):
    low = data.lower(); n = 0
    for x in out['strings']:
        if 'h' in x:
            pats = [bytes.fromhex(x['h'])]
        else:
            t = x['t'].lower() if x.get('i') else x['t']
            pats = [t.encode('utf-8')] + ([t.encode('utf-16-le')] if x.get('w') else [])
        hay = low if x.get('i') else data
        if any(p in hay for p in pats):
            n += 1
    return n >= out['min']


def clean_rule(d):
    """A custom content rule (kind 'content') or behaviour rule (kind 'behavior')."""
    need(isinstance(d, dict), 'Invalid rule')
    kind = d.get('kind')
    need(kind in ('content', 'behavior'), 'A rule is a content rule or a behaviour rule')
    rid = d.get('id')
    need(isinstance(rid, str) and RULE_ID.fullmatch(rid), 'Rule id: 2 to 48 lower-case letters, digits, dots, dashes or underscores')
    need(not rid.startswith('hx-'), 'Rule ids starting with hx- are reserved')
    out = {'id': rid, 'name': line(d.get('name', ''), 120, 'rule name', False)}
    need(d.get('severity') in SEVERITIES, 'Invalid severity')
    out['severity'] = d['severity']
    if kind == 'behavior':
        need(d.get('platform') in PLATFORMS, 'Choose Windows or Linux')
        out['platform'] = d['platform']
        pat = d.get('pattern')
        need(isinstance(pat, str) and 3 <= len(pat) <= 600, 'Pattern: a regular expression of 3 to 600 characters')
        try:
            re.compile(pat)
        except re.error as e:
            raise Error('Pattern is not a valid regular expression: ' + str(e)[:120])
        need(not re.search(r'\(\?[<P]|\\[pPgk]|\(\?\(', pat), 'Pattern: named groups, conditionals and Unicode classes are not supported (both agents must read it)')
        need(not NESTED.search(pat), 'Pattern: a repeated group that is itself repeated, such as (a+)+, can take forever on a long command line')
        rx = re.compile(pat)
        hit = next((c for c in BENIGN[d['platform']] if rx.search(c.lower())), None)
        need(hit is None, 'Pattern matches an ordinary command line (%s); make it more specific' % (hit or '')[:80])
        out['pattern'] = pat
        need(type(d.get('kill', False)) is bool, 'Invalid kill setting')
        out['kill'] = d.get('kill', False)
        t = d.get('technique', '')
        need(isinstance(t, str) and (t == '' or re.fullmatch(r'T[0-9]{4}(?:\.[0-9]{3})?', t)), 'Technique: a MITRE ATT&CK id such as T1059.001')
        out['technique'] = t
        return kind, out
    pl = d.get('platforms', list(PLATFORMS))
    need(isinstance(pl, list) and pl and set(pl) <= set(PLATFORMS), 'Choose Windows, Linux or both')
    out['platforms'] = sorted(set(pl), key=PLATFORMS.index)
    s = d.get('strings')
    need(isinstance(s, list) and 1 <= len(s) <= 20, 'A content rule has 1 to 20 strings')
    strings = []
    for x in s:
        need(isinstance(x, dict) and (('t' in x) != ('h' in x)) and set(x) <= {'t', 'h', 'i', 'w'}, 'Invalid rule string')
        if 'h' in x:
            hx = x['h'].replace(' ', '').lower() if isinstance(x['h'], str) else ''
            need(re.fullmatch(r'(?:[0-9a-f]{2}){4,128}', hx), 'Hex strings are 4 to 128 bytes, such as 4d 5a 90 00')
            strings.append({'h': hx})
        else:
            t = x['t']
            need(isinstance(t, str) and 4 <= len(t) <= 200 and '\x00' not in t, 'Text strings are 4 to 200 characters')
            y = {'t': t}
            for f in ('i', 'w'):
                if x.get(f):
                    need(x[f] is True, 'Invalid rule string option')
                    y[f] = True
            strings.append(y)
    out['strings'] = strings
    mn = d.get('min', 1)
    need(type(mn) is int and 1 <= mn <= len(strings), 'Minimum matches: 1 to the number of strings')
    out['min'] = mn
    if d.get('ext'):
        need(isinstance(d['ext'], list) and len(d['ext']) <= 30, 'Invalid file endings')
        ext = sorted({e.lower() if e.startswith('.') else '.' + e.lower() for e in d['ext'] if isinstance(e, str)})
        need(all(re.fullmatch(r'\.[a-z0-9]{1,10}', e) for e in ext), 'File endings look like .php or .ps1')
        out['ext'] = ext
    if d.get('max_kb') is not None:
        need(type(d['max_kb']) is int and 1 <= d['max_kb'] <= 1048576, 'Largest file: 1 KB to 1 GB')
        out['max_kb'] = d['max_kb']
    need(not any(_content_hits(out, f) for f in BENIGN_FILES), 'The rule matches ordinary files (programs, scripts or pages); use more specific strings')
    return kind, out


def bundle(c, pol=None):
    """The signature bundle every agent fetches: hashes, allow list, content and behaviour rules, with a revision."""
    pol = pol or policy(c)
    allow = sorted(r['sha256'] for r in c.execute('SELECT sha256 FROM allow'))
    disabled = set(_get(c, 'builtin_disabled') or [])
    rules = [dict(r, id='hx-' + r['id'], builtin=True) for r in BUILTIN_RULES if r['id'] not in disabled]
    behaviors = [dict(b, id='hx-' + b['id'], builtin=True) for b in BUILTIN_BEHAVIORS if b['id'] not in disabled]
    for r in c.execute('SELECT * FROM rules WHERE enabled=1 ORDER BY id'):
        body = json.loads(r['body'])
        (rules if r['kind'] == 'content' else behaviors).append(body)
    hashes = {EICAR_SHA256: ['EICAR anti-virus test file', 'medium']}
    for r in c.execute("SELECT sha256, name, severity FROM hashes WHERE source='custom' ORDER BY at DESC LIMIT ?", (MAX_CUSTOM_HASHES,)):
        hashes[r['sha256']] = [r['name'], r['severity']]
    n = pol['feed_max']
    if n:
        for r in c.execute("SELECT sha256, name, severity FROM hashes WHERE source!='custom' ORDER BY at DESC LIMIT ?", (n,)):
            hashes.setdefault(r['sha256'], [r['name'], r['severity']])
    for a in allow:
        hashes.pop(a, None)
    # Hashes travel as {sha256: index into names}, so a feed of 50,000 hashes of one family stays small.
    names, index, packed = [], {}, {}
    for h, nm in sorted(hashes.items()):
        key = (nm[0], nm[1])
        if key not in index:
            index[key] = len(names); names.append(list(key))
        packed[h] = index[key]
    out = {'schema': 1, 'hashes': packed, 'names': names, 'allow': allow, 'rules': rules, 'behaviors': behaviors}
    raw = json.dumps(out, sort_keys=True, separators=(',', ':'))
    out['revision'] = hashlib.sha256(raw.encode()).hexdigest()[:24]
    return out


# ---- ingest --------------------------------------------------------------------------------------------------------

def _enrolled():
    try:
        out = {}
        for l in AUTH.read_text().splitlines():
            m = re.search(r' report ([A-Z0-9][A-Z0-9-]*) (linux|windows|macos)" ssh-ed25519 ', l)
            if m:
                out[m[1]] = m[2]
        return out
    except OSError:
        return {}


def _load_inbox_file(p):
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        raw = f.read(2 * 1024 * 1024 + 1)
    need(len(raw) <= 2 * 1024 * 1024, 'Report too large')
    d = json.loads(raw)
    need(isinstance(d, dict) and d.get('mode') == 'av' and HOST.fullmatch(str(d.get('host', ''))), 'Invalid report')
    return d


def take(c, d, now):
    """One validated agent report into the store. Returns the new detections (as dicts)."""
    h, kind = d['host'], d['kind']
    old = c.execute('SELECT sampled FROM devices WHERE host=?', (h,)).fetchone()
    if not old or (old['sampled'] or 0) <= d['sampled']:
        c.execute('INSERT OR REPLACE INTO devices(host, kind, version, sampled, received, state) VALUES(?,?,?,?,?,?)',
                  (h, kind, d.get('version', ''), d['sampled'], now, json.dumps(d.get('state') or {})))
    new = []
    for e in d.get('events') or []:
        if c.execute('SELECT 1 FROM detections WHERE host=? AND id=?', (h, e['id'])).fetchone():
            continue
        row = dict(host=h, id=e['id'], kind=kind, at=e['at'], received=now, type=e['type'], severity=e['severity'], rule=e.get('rule', ''),
                   name=e.get('name', ''), path=e.get('path', ''), sha256=e.get('sha256', ''), size=e.get('size'), pid=e.get('pid'),
                   process=e.get('process', ''), cmdline=e.get('cmdline', ''), user=e.get('user', ''), action=e.get('action', 'alerted'),
                   detail=e.get('detail', ''), technique=e.get('technique', ''), quarantined=1 if e.get('action') == 'quarantined' else 0,
                   state='new', updated=now, notified=0)
        c.execute('INSERT INTO detections(%s) VALUES(%s)' % (','.join(row), ','.join('?' * len(row))), tuple(row.values()))
        new.append(row)
    # The device's own list of quarantined files is the truth for the "quarantined" flag.
    q = (d.get('state') or {}).get('quarantine')
    if isinstance(q, list):
        ids = {x.get('id') for x in q if isinstance(x, dict)}
        c.execute('UPDATE detections SET quarantined=0 WHERE host=? AND quarantined=1', (h,))
        for x in ids:
            c.execute('UPDATE detections SET quarantined=1 WHERE host=? AND id=?', (h, x))
    return new


def ingest(now=None):
    now = time.time() if now is None else now
    if not INBOX.is_dir():
        return []
    files = sorted(INBOX.glob('*.json'), key=lambda p: p.name)[:INGEST_PER_RUN]
    enrolled = _enrolled()
    new = []
    with db(True) as c:
        for p in files:
            try:
                d = _load_inbox_file(p)
                if enrolled.get(d['host']) == d.get('kind'):
                    new += take(c, d, now)
            except (OSError, ValueError, KeyError, TypeError) as e:
                print('AV report skipped:', p.name, type(e).__name__, file=sys.stderr)
            p.unlink(missing_ok=True)
    return new


# ---- notices -------------------------------------------------------------------------------------------------------

def _notice(r):
    lines = ['HyperX Anti-Virus on %s: %s (%s).' % (r['host'], r['name'] or r['rule'], SEVERITY_LABEL.get(r['severity'], r['severity'])), '',
             'What: ' + TYPE_LABEL.get(r['type'], r['type'])]
    for label, k in (('File', 'path'), ('SHA-256', 'sha256'), ('Process', 'process'), ('Command line', 'cmdline'), ('User', 'user'),
                     ('MITRE ATT&CK', 'technique'), ('Details', 'detail')):
        if r.get(k):
            lines.append('%s: %s' % (label, str(r[k])[:600]))
    lines.append('Action taken: ' + {'quarantined': 'file moved to quarantine', 'blocked': 'program blocked before it started',
                                     'killed': 'process ended', 'alerted': 'none (alert only)', 'deleted': 'file deleted',
                                     'isolated': 'device isolated from the network', 'failed': 'the automatic action failed'}.get(r['action'], r['action']))
    try:
        import hxsettings
        lines += ['', 'Open in HyperX RMM: ' + hxsettings.OPS_URL + '/#antivirus']
    except Exception:
        pass
    return '\n'.join(lines)


def announce(now=None, send=None, emit=None):
    """Notices and webhook events for detections not yet announced. Never raises."""
    now = time.time() if now is None else now
    if not DB.exists():
        return 0
    with db() as c:
        pol = policy(c)
        rows = [dict(r) for r in c.execute('SELECT * FROM detections WHERE notified=0 ORDER BY at LIMIT 500')]
        recent = {r['host']: r['n'] for r in c.execute('SELECT host, count(*) AS n FROM detections WHERE notified=1 AND received>? GROUP BY host', (now - 3600,))}
    floor = SEVERITIES.index(pol['notify']) if pol['notify'] in SEVERITIES else None
    held = {}
    for r in rows:
        try:
            (emit or _emit)('av.detection', {k: r[k] for k in ('host', 'id', 'type', 'severity', 'rule', 'name', 'path', 'sha256', 'process',
                                                               'action', 'technique', 'at')}, [r['host']])
        except Exception as e:
            print('AV webhook not queued:', type(e).__name__, file=sys.stderr)
        if floor is not None and SEVERITIES.index(r['severity']) >= floor:
            if recent.get(r['host'], 0) < NOTIFY_PER_HOUR:
                try:
                    (send or _send)('HyperX Anti-Virus: %s on %s' % (r['name'] or r['rule'], r['host']), _notice(r), NOTIFY_SEVERITY[r['severity']])
                except Exception as e:
                    print('AV notice not sent:', type(e).__name__, file=sys.stderr)
            else:
                held[r['host']] = held.get(r['host'], 0) + 1
            recent[r['host']] = recent.get(r['host'], 0) + 1
    for h, n in held.items():
        try:
            (send or _send)('HyperX Anti-Virus: %d more detections on %s' % (n, h),
                            '%d more detections on %s in the last hour were not sent one by one. See Security > HyperX Anti-Virus.' % (n, h), 'critical')
        except Exception:
            pass
    if rows:
        with db(True) as c:
            c.executemany('UPDATE detections SET notified=1 WHERE host=? AND id=?', [(r['host'], r['id']) for r in rows])
    return len(rows)


def _send(subject, body, severity):
    import hxnotify
    print('AV notice:', hxnotify.send(subject, body, severity=severity))


def _emit(event, data, hosts):
    import hxwebhooks
    hxwebhooks.emit(event, data, hosts)


# ---- feeds ---------------------------------------------------------------------------------------------------------
# Optional lists of known-malware SHA-256 hashes, downloaded by this server (never by devices). A feed is a URL that
# answers text with one hash per line, or CSV with the hash in some column: every 64-hex-character token is taken.
# An optional header (for example an API key) is kept only in /etc/hyperx-rmm/av/feeds.json (root, 0600).

FEED_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._()-]{0,39}\Z')
FEED_MAX_BYTES = 64 * 1024 * 1024


def feeds_load():
    try:
        d = json.loads(FEEDS.read_text())
        return d if isinstance(d, dict) and isinstance(d.get('feeds'), list) else {'feeds': []}
    except (OSError, ValueError):
        return {'feeds': []}


def feeds_public(d=None):
    d = d or feeds_load()
    return [{k: f.get(k) for k in ('name', 'url', 'enabled', 'severity', 'hours', 'header_name')} | {'header_set': bool(f.get('header_value'))}
            for f in d['feeds']]


def feeds_save(feeds, actor=''):
    """Replace the feed list. A feed whose header value is left empty keeps the stored one."""
    need(isinstance(feeds, list) and len(feeds) <= 10, 'At most 10 feeds')
    old = {f['name']: f for f in feeds_load()['feeds']}
    out = []
    for f in feeds:
        need(isinstance(f, dict), 'Invalid feed')
        name = f.get('name')
        need(isinstance(name, str) and FEED_NAME.fullmatch(name), 'Feed name: letters, digits, spaces, dots, dashes')
        need(name != 'custom', 'That feed name is reserved')
        url = f.get('url')
        need(isinstance(url, str) and re.fullmatch(r'https://[^\s<>"\x00-\x1f]{4,500}', url), 'Feed address must start with https://')
        sev = f.get('severity', 'high')
        need(sev in SEVERITIES, 'Invalid severity')
        hours = f.get('hours', 24)
        need(type(hours) is int and 1 <= hours <= 720, 'Refresh every 1 to 720 hours')
        hn = f.get('header_name', '') or ''
        need(isinstance(hn, str) and (hn == '' or re.fullmatch(r'[A-Za-z0-9-]{1,64}', hn)), 'Invalid header name')
        hv = f.get('header_value', '') or ''
        need(isinstance(hv, str) and len(hv) <= 500 and '\n' not in hv and '\r' not in hv, 'Invalid header value')
        if hn and not hv and old.get(name, {}).get('header_name') == hn:
            hv = old[name].get('header_value', '')
        out.append({'name': name, 'url': url, 'enabled': f.get('enabled', True) is True, 'severity': sev, 'hours': hours,
                    'header_name': hn, 'header_value': hv if hn else ''})
    need(len({f['name'] for f in out}) == len(out), 'Feed names must be different')
    FEEDS.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = FEEDS.with_name('.feeds.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as fh:
        json.dump({'feeds': out}, fh, indent=1)
    os.replace(tmp, FEEDS)
    gone = set(old) - {f['name'] for f in out}
    if gone:
        with db(True) as c:
            for n in gone:
                c.execute('DELETE FROM hashes WHERE source=?', ('feed:' + n,))
    return feeds_public({'feeds': out})


FEED_LINE = re.compile(r'\s*"?([0-9a-fA-F]{64})"?\s*(?:[,;\t ]|$)')


def parse_feed(text, limit):
    """The hashes of a plain hash list: one SHA-256 per line, or CSV with the hash in the first column. Only the first
    column counts, so a page that merely mentions hashes (HTML, JSON, a list of good files with their hashes in another
    column) gives nothing instead of blocking whatever it happens to list."""
    head = text.lstrip('\ufeff \t\r\n')[:1]
    need(head not in ('<', '{', '['), 'The feed is a web page or JSON, not a plain list of SHA-256 hashes')
    out = []
    seen = set()
    for line in text.splitlines():
        if not line or line.lstrip().startswith(('#', '//', ';')):
            continue
        m = FEED_LINE.match(line)
        if not m:
            continue
        h = m[1].lower()
        if h not in seen:
            seen.add(h); out.append(h)
            if len(out) >= limit:
                break
    return out


FEED_CHANGE_MAX = 0.6   # a refresh may replace at most this share of a feed's hashes (a feed that suddenly lists other files)


def refresh_feeds(now=None, fetch=None, force=False):
    """Download the feeds that are due. Returns {name: count or error}."""
    now = time.time() if now is None else now
    d = feeds_load()
    res = {}
    with db() as c:
        pol = policy(c)
        state = _get(c, 'feeds_state') or {}
    for f in d['feeds']:
        if not f.get('enabled'):
            continue
        st = state.get(f['name'], {})
        if not force and now - st.get('tried', 0) < f['hours'] * 3600:
            continue
        st['tried'] = now
        try:
            text = (fetch or _fetch)(f)
            hashes = parse_feed(text, max(1, pol['feed_max']))
            need(hashes, 'The feed answered no SHA-256 hashes')
            with db() as c:
                old = {r['sha256'] for r in c.execute('SELECT sha256 FROM hashes WHERE source=?', ('feed:' + f['name'],))}
            if len(old) >= 100:
                new = set(hashes)
                gone = len(old - new)
                need(gone <= FEED_CHANGE_MAX * len(old),
                     'Refused: this refresh would drop %d of the feed\'s %d hashes. Check the feed; to start it over, remove it and add it again' % (gone, len(old)))
            with db(True) as c:
                c.execute('DELETE FROM hashes WHERE source=?', ('feed:' + f['name'],))
                c.executemany('INSERT OR IGNORE INTO hashes(sha256, name, severity, source, note, by, at) VALUES(?,?,?,?,?,?,?)',
                              [(h, 'Known malware (%s)' % f['name'], f['severity'], 'feed:' + f['name'], '', 'feed', now) for h in hashes])
            st.update(ok=now, count=len(hashes), error='')
            res[f['name']] = len(hashes)
        except Exception as e:
            st['error'] = (str(e) if isinstance(e, Error) else type(e).__name__ + ': ' + str(e))[:200]
            res[f['name']] = st['error']
        state[f['name']] = st
    if res:
        with db(True) as c:
            _put(c, 'feeds_state', state)
    return res


class _NoRedirect(__import__('urllib.request').request.HTTPRedirectHandler):
    """Feeds are fetched from the exact address saved: a redirect could carry the feed's API key to another host."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Error('The feed address redirects (to %s); save the final https:// address instead' % str(newurl)[:120])


def _fetch(f):
    import urllib.request
    need(f['url'].startswith('https://'), 'Feed address must start with https://')
    req = urllib.request.Request(f['url'], headers={'User-Agent': 'HyperX-RMM-AV/1.0', **({f['header_name']: f['header_value']} if f.get('header_name') else {})})
    with urllib.request.build_opener(_NoRedirect).open(req, timeout=60) as r:
        raw = r.read(FEED_MAX_BYTES + 1)
    need(len(raw) <= FEED_MAX_BYTES, 'The feed is larger than 64 MB')
    if raw[:2] == b'PK':
        import io, zipfile
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            names = [n for n in z.namelist() if not n.endswith('/')][:1]
            need(names, 'Empty zip file')
            with z.open(names[0]) as fh:
                raw = fh.read(FEED_MAX_BYTES + 1)
            need(len(raw) <= FEED_MAX_BYTES, 'The feed is larger than 64 MB')
    return raw.decode('utf-8', 'replace')


# ---- publish -------------------------------------------------------------------------------------------------------

def in_scope(pol, kind, name, scope):
    return pol['enabled'] and kind in pol['platforms'] and (scope is None or name in scope)


def scope_of(pol):
    if not pol['groups']:
        return None
    try:
        import hxrbac
        return hxrbac.scope_hosts(pol['groups'])
    except Exception:
        return set()   # groups unreadable: nobody, rather than everybody


def _write(path, data, owner):
    try:
        if path.read_bytes() == data:
            return False
    except OSError:
        pass
    tmp = path.with_name('.' + path.name + '.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
        if owner and os.geteuid() == 0:
            os.fchown(f.fileno(), *owner)
    os.replace(tmp, path)
    return True


def publish(now=None):
    """Write the signature bundle and each enrolled device's protection state for the Sentinel receiver."""
    now = time.time() if now is None else now
    hosts = _enrolled()
    owner = None
    try:
        import pwd
        u = pwd.getpwnam('hxsentinel')
        owner = (u.pw_uid, u.pw_gid)
    except (KeyError, ImportError):
        pass
    OUT.mkdir(mode=0o700, parents=True, exist_ok=True)
    with db() as c:
        pol = policy(c)
        b = bundle(c, pol)
    raw = json.dumps(b, sort_keys=True, separators=(',', ':')).encode()
    if len(raw) > BUNDLE_MAX:   # too many feed hashes: drop the oldest feed hashes until it fits
        keep = max(0, pol['feed_max'] * BUNDLE_MAX // len(raw) - 1000)
        with db() as c:
            b = bundle(c, dict(pol, feed_max=keep))
        raw = json.dumps(b, sort_keys=True, separators=(',', ':')).encode()
    _write(OUT / 'signatures.json', raw, owner)
    scope = scope_of(pol) if pol['enabled'] else None
    dp = device_policy(pol)
    for name, kind in hosts.items():
        on = in_scope(pol, kind, name, scope)
        d = {'schema': 1, 'enabled': on, 'signatures': b['revision']}
        if on:
            d['policy'] = dp
        _write(OUT / (name + '.json'), json.dumps(d, sort_keys=True, separators=(',', ':')).encode(), owner)
    for p in OUT.glob('*.json'):
        if p.stem != 'signatures' and p.stem not in hosts:
            p.unlink(missing_ok=True)
    return len(hosts), b['revision'], len(b['hashes'])


def expire(now=None):
    now = time.time() if now is None else now
    if not DB.exists():
        return
    with db(True) as c:
        days = policy(c)['retention_days']
        c.execute("DELETE FROM detections WHERE state IN ('resolved','false_positive') AND updated<?", (now - days * 86400,))
        c.execute('DELETE FROM history WHERE at<?', (now - days * 86400,))
        c.execute('DELETE FROM detections WHERE rowid NOT IN (SELECT rowid FROM detections ORDER BY at DESC LIMIT 100000)')


def sync(now=None):
    now = time.time() if now is None else now
    new = ingest(now)
    announce(now)
    expire(now)
    try:
        refresh_feeds(now)
    except Exception as e:
        print('AV feeds:', type(e).__name__, file=sys.stderr)
    n, rev, count = publish(now)
    with db(True) as c:
        _put(c, '_status', {'synced': int(now), 'devices': n, 'revision': rev, 'hashes': count})
    return new


# ---- dashboard -----------------------------------------------------------------------------------------------------

FRESH = 15 * 60   # a device whose engine reported within this many seconds counts as reporting


def device_rows(c, pol, enrolled, now, hosts=None):
    scope = scope_of(pol) if pol['enabled'] else None
    rows = {r['host']: r for r in c.execute('SELECT * FROM devices')}
    counts = {}
    for r in c.execute("SELECT host, severity, count(*) AS n FROM detections WHERE state IN ('new','in_progress') GROUP BY host, severity"):
        counts.setdefault(r['host'], {})[r['severity']] = r['n']
    out = []
    for name, kind in sorted(enrolled.items()):
        if hosts is not None and name not in hosts:
            continue
        r = rows.get(name)
        st = json.loads(r['state']) if r else {}
        covered = in_scope(pol, kind, name, scope)
        fresh = bool(r and r['received'] and now - r['received'] <= FRESH)
        if kind not in PLATFORMS:
            status = 'unsupported'
        elif not covered:
            status = 'off'
        elif not r:
            status = 'waiting'
        elif not fresh:
            status = 'stale'
        elif st.get('engine') != 'running':
            status = 'error'
        elif st.get('isolated'):
            status = 'isolated'
        elif not st.get('realtime'):
            status = 'partial'
        else:
            status = 'protected'
        out.append({'host': name, 'kind': kind, 'covered': covered, 'status': status, 'version': r['version'] if r else '',
                    'reported': r['received'] if r else None, 'state': st, 'open': counts.get(name, {})})
    return out


def snapshot(hosts=None, limit=500, now=None):
    """Everything the page shows. hosts: the devices the viewer may see (None: all)."""
    now = time.time() if now is None else now
    enrolled = _enrolled()
    with db() as c:
        pol = policy(c)
        status = _get(c, '_status') or {}
        devs = device_rows(c, pol, enrolled, now, hosts)
        q = 'SELECT * FROM detections ORDER BY CASE state WHEN \'new\' THEN 0 WHEN \'in_progress\' THEN 1 ELSE 2 END, at DESC LIMIT ?'
        dets = [dict(r) for r in c.execute(q, (limit * 2,)) if hosts is None or r['host'] in hosts][:limit]
        for dt in dets:
            dt.pop('notified', None)
        custom = [dict(r) for r in c.execute("SELECT sha256, name, severity, note, by, at FROM hashes WHERE source='custom' ORDER BY at DESC LIMIT 500")]
        feed_counts = {r['source'][5:]: r['n'] for r in c.execute("SELECT source, count(*) AS n FROM hashes WHERE source!='custom' GROUP BY source")}
        allow = [dict(r) for r in c.execute('SELECT * FROM allow ORDER BY at DESC LIMIT 500')]
        rules = [dict(json.loads(r['body']), kind=r['kind'], enabled=bool(r['enabled']), by=r['by'], at=r['at']) for r in c.execute('SELECT * FROM rules ORDER BY id')]
        disabled = set(_get(c, 'builtin_disabled') or [])
        fstate = _get(c, 'feeds_state') or {}
    kpi = {'devices': sum(1 for d in devs if d['covered']), 'protected': sum(1 for d in devs if d['status'] == 'protected'),
           'isolated': sum(1 for d in devs if d['status'] == 'isolated'),
           'attention': sum(1 for d in devs if d['status'] in ('error', 'stale', 'partial')),
           'open': sum(1 for d in dets if d['state'] in ('new', 'in_progress')),
           'critical': sum(1 for d in dets if d['state'] in ('new', 'in_progress') and d['severity'] in ('critical', 'high')),
           'quarantined': sum(1 for d in dets if d['quarantined'])}
    builtin = [{'id': r['id'], 'kind': 'content', 'name': r['name'], 'severity': r['severity'], 'platforms': r['platforms'],
                'enabled': r['id'] not in disabled} for r in BUILTIN_RULES]
    builtin += [{'id': b['id'], 'kind': 'behavior', 'name': b['name'], 'severity': b['severity'], 'platforms': [b['platform']],
                 'technique': b['technique'], 'kill': b['kill'], 'enabled': b['id'] not in disabled} for b in BUILTIN_BEHAVIORS]
    feeds = [dict(f, state=fstate.get(f['name'], {}), hashes=feed_counts.get(f['name'], 0)) for f in feeds_public()]
    return {'policy': pol, 'status': status, 'kpi': kpi, 'devices': devs, 'detections': dets, 'custom_hashes': custom, 'allow': allow,
            'rules': rules, 'builtin': builtin, 'feeds': feeds, 'eicar': EICAR}


def detection(h, det):
    with db() as c:
        r = c.execute('SELECT * FROM detections WHERE host=? AND id=?', (host(h), det)).fetchone()
        need(r, 'Unknown detection')
        d = dict(r)
        d['history'] = [dict(x) for x in c.execute('SELECT at, by, text FROM history WHERE host=? AND det=? ORDER BY n', (h, det))]
    d.pop('notified', None)
    return d


def device(h):
    enrolled = _enrolled()
    need(host(h) in enrolled, 'Not an enrolled device')
    with db() as c:
        pol = policy(c)
        rows = device_rows(c, pol, enrolled, time.time(), {h})
        hist = [dict(x) for x in c.execute("SELECT at, by, text FROM history WHERE host=? AND det='' ORDER BY n DESC LIMIT 30", (h,))]
        dets = [dict(r) for r in c.execute('SELECT * FROM detections WHERE host=? ORDER BY at DESC LIMIT 50', (h,))]
    for d in dets:
        d.pop('notified', None)
    return dict(rows[0], history=hist, detections=dets, policy_enabled=pol['enabled'])


def apply(action, d, actor, now=None):
    """Changes from the dashboard that touch only the server: detection state, policy, signatures, allow list, feeds."""
    now = time.time() if now is None else now
    need(isinstance(d, dict), 'Invalid request')
    if action in ('resolve', 'reopen', 'false_positive', 'take', 'note'):
        h = host(d.get('host'))
        det = d.get('id')
        need(isinstance(det, str) and ID.fullmatch(det), 'Unknown detection')
        with db(True) as c:
            r = c.execute('SELECT * FROM detections WHERE host=? AND id=?', (h, det)).fetchone()
            need(r, 'Unknown detection')
            if action == 'note':
                _event(c, h, det, actor, 'Note: ' + line(d.get('text', ''), 500, 'note', False), now)
                return {'ok': True}
            state = {'resolve': 'resolved', 'reopen': 'new', 'false_positive': 'false_positive', 'take': 'in_progress'}[action]
            c.execute('UPDATE detections SET state=?, updated=? WHERE host=? AND id=?', (state, now, h, det))
            text = 'Marked ' + STATE_LABEL[state].lower()
            if action == 'false_positive' and r['sha256'] and d.get('allow') is True:
                c.execute('INSERT OR IGNORE INTO allow(sha256, note, by, at) VALUES(?,?,?,?)', (r['sha256'], ('False positive: ' + (r['name'] or r['rule']))[:200], actor[:120], now))
                c.execute("DELETE FROM hashes WHERE sha256=? AND source='custom'", (r['sha256'],))
                text += '; its SHA-256 is now allowed on every device'
            _event(c, h, det, actor, text, now)
        return {'ok': True, 'state': state}
    if action == 'policy':
        with db(True) as c:
            p = clean_policy(d.get('policy'), policy(c))
            _put(c, 'policy', p)
            _event(c, '', '', actor, 'Policy saved (protection %s)' % ('on' if p['enabled'] else 'off'), now)
        return {'ok': True, 'policy': p}
    if action == 'hash_add':
        hs = d.get('hashes')
        need(isinstance(hs, list) and 1 <= len(hs) <= 500, 'Add 1 to 500 hashes at a time')
        hs = [sha(x) for x in hs]
        name = line(d.get('name', ''), 120, 'name', False)
        sev = d.get('severity')
        need(sev in SEVERITIES, 'Invalid severity')
        note = line(d.get('note', ''), 300, 'note')
        with db(True) as c:
            need(c.execute("SELECT count(*) FROM hashes WHERE source='custom'").fetchone()[0] + len(hs) <= MAX_CUSTOM_HASHES, 'Too many custom hashes')
            allowed = {r['sha256'] for r in c.execute('SELECT sha256 FROM allow')}
            need(not set(hs) & allowed, 'A hash in the list is on the allow list; remove it there first')
            c.executemany("INSERT OR REPLACE INTO hashes(sha256, name, severity, source, note, by, at) VALUES(?,?,?,'custom',?,?,?)",
                          [(h, name, sev, note, actor[:120], now) for h in hs])
        return {'ok': True, 'added': len(hs)}
    if action == 'hash_delete':
        h = sha(d.get('sha256'))
        with db(True) as c:
            c.execute("DELETE FROM hashes WHERE sha256=? AND source='custom'", (h,))
        return {'ok': True}
    if action == 'allow_add':
        h = sha(d.get('sha256'))
        need(h != EICAR_SHA256, 'The EICAR test file cannot be allowed')
        with db(True) as c:
            need(c.execute('SELECT count(*) FROM allow').fetchone()[0] < MAX_ALLOW, 'The allow list is full')
            c.execute('INSERT OR REPLACE INTO allow(sha256, note, by, at) VALUES(?,?,?,?)', (h, line(d.get('note', ''), 200, 'note'), actor[:120], now))
            c.execute("DELETE FROM hashes WHERE sha256=? AND source='custom'", (h,))
        return {'ok': True}
    if action == 'allow_delete':
        h = sha(d.get('sha256'))
        with db(True) as c:
            c.execute('DELETE FROM allow WHERE sha256=?', (h,))
        return {'ok': True}
    if action == 'rule_save':
        kind, body = clean_rule(d.get('rule'))
        with db(True) as c:
            exists = c.execute('SELECT 1 FROM rules WHERE id=?', (body['id'],)).fetchone()
            need(exists or c.execute('SELECT count(*) FROM rules').fetchone()[0] < MAX_RULES, 'Too many custom rules')
            c.execute('INSERT OR REPLACE INTO rules(id, kind, body, enabled, by, at) VALUES(?,?,?,?,?,?)',
                      (body['id'], kind, json.dumps(body, sort_keys=True), 1 if d.get('enabled', True) is not False else 0, actor[:120], now))
        return {'ok': True, 'rule': body}
    if action == 'rule_delete':
        rid = d.get('id')
        need(isinstance(rid, str) and RULE_ID.fullmatch(rid), 'Unknown rule')
        with db(True) as c:
            c.execute('DELETE FROM rules WHERE id=?', (rid,))
        return {'ok': True}
    if action == 'rule_switch':
        rid = d.get('id'); on = d.get('enabled')
        need(type(on) is bool, 'Invalid switch')
        builtin = {r['id'] for r in BUILTIN_RULES} | {b['id'] for b in BUILTIN_BEHAVIORS}
        with db(True) as c:
            if rid in builtin:
                need(rid != 'eicar-test' or on, 'The EICAR test rule stays on: it is how you check that protection works')
                dis = set(_get(c, 'builtin_disabled') or [])
                dis = dis - {rid} if on else dis | {rid}
                _put(c, 'builtin_disabled', sorted(dis))
            else:
                need(isinstance(rid, str) and c.execute('UPDATE rules SET enabled=? WHERE id=?', (1 if on else 0, rid)).rowcount == 1, 'Unknown rule')
        return {'ok': True}
    if action == 'feeds':
        return {'ok': True, 'feeds': feeds_save(d.get('feeds'), actor)}
    raise Error('Unknown action')


def note(h, det, by, text, now=None):
    """A line in a detection's (or, with det '', the device's) history; used by HyperX Command for response actions."""
    with db(True) as c:
        _event(c, h, det, by, text, now)
        if det:
            c.execute("UPDATE detections SET updated=?, state=CASE WHEN state='new' THEN 'in_progress' ELSE state END WHERE host=? AND id=?",
                      (time.time() if now is None else now, h, det))


def set_quarantined(h, det, flag):
    with db(True) as c:
        c.execute('UPDATE detections SET quarantined=? WHERE host=? AND id=?', (1 if flag else 0, h, det))


def lookup(h, det):
    with db() as c:
        r = c.execute('SELECT * FROM detections WHERE host=? AND id=?', (h, det)).fetchone()
    return dict(r) if r else None


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ''
    if cmd == 'sync':
        new = sync()
        if new:
            print('HyperX Anti-Virus detections received:', len(new))
    elif cmd == 'status':
        s = snapshot()
        p = s['policy']
        print('Protection:', 'on' if p['enabled'] else 'off', '| platforms:', ', '.join(p['platforms']), '| groups:', p['groups'] or 'all')
        print('Signatures:', s['status'].get('revision', '-'), '| hashes:', s['status'].get('hashes', 0))
        for d in s['devices']:
            print('%-20s %-8s %-11s %s' % (d['host'], d['kind'], d['status'], d['state'].get('signatures', '')))
    elif cmd == 'detections':
        for d in snapshot()['detections']:
            if d['state'] in ('new', 'in_progress'):
                print('%s %-14s %-8s %-11s %s %s' % (d['id'], d['host'], d['severity'], d['action'], d['name'] or d['rule'], d['path'] or d['process']))
    elif cmd == 'feeds':
        print(json.dumps(refresh_feeds(force=True), indent=1))
    else:
        raise SystemExit(__doc__)


if __name__ == '__main__':
    main(sys.argv)
