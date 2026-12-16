"""HX CONFIG CHECKS 1.0: detection templates, configuration baselines and the compliance view.

Agents send read-only configuration facts (protocol.validate_config): a flat map of setting -> value, from a fixed
list built into the agents. This module evaluates three things against those facts, on the server only:

* Detection templates (V2): for CVEs where the installed version alone cannot tell, whether a device is exposed
  (the vulnerable service listens on the network) or has the vendor's mitigation in place. Used by hxvuln.
* Baseline checks (S2): secure-configuration checks written for HyperX RMM in the spirit of the CIS Benchmarks
  (not copied from them). A check that passed and now fails on a device is drift, and alerts once.
* Compliance view (V4): checks, posture and vulnerability results grouped under CIS Controls v8, NIST CSF 2.0,
  ISO/IEC 27001:2022 Annex A and Cyber Essentials. An indicative mapping to help prepare, not a certification.

Nothing here changes a device. Every check carries a manual fix for an administrator; scripts, if any, are run only
by a person through the Script Library.

Settings (written by the Integrations service): /etc/hyperx-rmm/integrations/config-checks.json, root only
    {"disabled": ["LNX-SSH-04"], "drift_alerts": true,
     "exceptions": [{"check": "WIN-AUTH-03", "host": "" or "FS01", "reason": "...", "until": epoch, "by": "..."}]}
Output: /var/lib/hyperx-rmm/ops/checks.json (page), /var/lib/hyperx-rmm/ops/checks-state.json (drift memory).
"""
import ipaddress, json, os, pathlib, re, time

VERSION = '1.0.0'
CONF = pathlib.Path(os.environ.get('HX_CHECKS_SETTINGS', '/etc/hyperx-rmm/integrations/config-checks.json'))
OUT = pathlib.Path('/var/lib/hyperx-rmm/ops/checks.json')
STATE = pathlib.Path('/var/lib/hyperx-rmm/ops/checks-state.json')
STALE = 3 * 3600


# ---------------------------------------------------------------------------------------------- rules
def _tokens(v):
    """A fact as a set of lower-case tokens: a list is its items; text is split on commas and spaces."""
    if isinstance(v, list): return {str(x).strip().lower() for x in v}
    if isinstance(v, str): return {t for t in re.split(r'[,\s]+', v.strip().lower()) if t}
    return {str(v).lower()}


def _num(v):
    if type(v) is bool: return None
    if isinstance(v, (int, float)): return v
    if isinstance(v, str) and re.fullmatch(r'-?\d{1,15}', v.strip()): return int(v.strip())
    return None


def _same(a, b):
    if isinstance(b, bool) or isinstance(a, bool): return a is b if isinstance(a, bool) else str(a).lower() == str(b).lower()
    na, nb = _num(a), _num(b)
    if na is not None and nb is not None: return na == nb
    return str(a).strip().lower() == str(b).strip().lower()


LOOPBACK = re.compile(r'^(127\.|\[?::1\]?:|localhost:|\[?::ffff:127\.)')


def _listen_entries(v):
    """'addr:port process' entries from ss or Get-NetTCPConnection as (address, port, process)."""
    out = []
    for e in v if isinstance(v, list) else []:
        addr, _, proc = str(e).partition(' ')
        a, _, port = addr.rpartition(':')
        if port.isdigit(): out.append((a.strip('[]').split('%')[0], int(port), proc.strip().lower()))
    return out


def _public(addr):
    if addr in ('*', '0.0.0.0', '::', ''): return True
    try: return not ipaddress.ip_address(addr).is_loopback
    except ValueError: return not addr.startswith('localhost')


def evaluate(rule, facts):
    """True, False or None (cannot tell: the agent did not report the fact at all). A fact reported as null means
    "not set" (a registry value or mount that does not exist): it satisfies ne/not_in and fails every other test,
    unless the rule gives the platform default for an unset value."""
    if 'all' in rule:
        r = [evaluate(x, facts) for x in rule['all']]
        return False if False in r else (True if all(x is True for x in r) else None)
    if 'any' in rule:
        r = [evaluate(x, facts) for x in rule['any']]
        return True if True in r else (False if all(x is False for x in r) else None)
    if 'not' in rule:
        r = evaluate(rule['not'], facts)
        return None if r is None else not r
    op = rule['op']; key = rule['fact']
    if op == 'reported': return key in facts
    if key not in facts: return None
    v = facts[key]
    if v is None and 'default' in rule: v = rule['default']
    if op == 'missing': return v is None
    if op == 'present': return v is not None
    if op == 'empty': return v in (None, '', [])
    want = rule.get('value')
    if v is None: return op in ('ne', 'not_in')  # reported as not set: a required value is missing, a forbidden one is absent
    if op == 'eq': return _same(v, want)
    if op == 'ne': return not _same(v, want)
    if op == 'in': return any(_same(v, w) for w in want)
    if op == 'not_in': return not any(_same(v, w) for w in want)
    if op in ('lt', 'le', 'gt', 'ge'):
        n = _num(v)
        if n is None: return None
        return {'lt': n < want, 'le': n <= want, 'gt': n > want, 'ge': n >= want}[op]
    if op == 'has': return str(want).lower() in _tokens(v)
    if op == 'has_any': return bool(_tokens(v) & {str(w).lower() for w in want})
    if op == 'has_match': return any(re.search(want, t) for t in _tokens(v))
    if op == 'matches': return isinstance(v, str) and re.search(want, v) is not None
    if op == 'listens':  # a process (by name) or a port listening on an address other than loopback
        for addr, port, proc in _listen_entries(v):
            if (port == want if isinstance(want, int) else proc == str(want).lower()) and _public(addr): return True
        return False
    raise ValueError('Unknown rule op ' + op)


def F(fact, op, value=None, **kw):
    r = dict(fact=fact, op=op, **kw)
    if value is not None: r['value'] = value
    return r


def ALL(*r): return {'all': list(r)}
def ANY(*r): return {'any': list(r)}
def NOT(r): return {'not': r}


# ---------------------------------------------------------------------------------------------- detection templates (V2)
SSHD_LISTENS = ANY(F('listen.tcp', 'listens', 'sshd'), F('listen.tcp', 'listens', 22))
TEMPLATES = [
    dict(id='T-OPENSSH-REGRESSHION', cves=['CVE-2024-6387'], kind='linux',
         exposed=SSHD_LISTENS, mitigated=F('sshd.logingracetime', 'eq', 0),
         exposed_text='sshd accepts connections from the network', mitigated_text='LoginGraceTime is 0 (the published mitigation)',
         not_exposed_text='sshd is not listening on the network'),
    dict(id='T-OPENSSH-TERRAPIN', cves=['CVE-2023-48795'], kind='linux',
         exposed=SSHD_LISTENS,
         mitigated=ALL(NOT(F('sshd.ciphers', 'has_match', r'^chacha20-poly1305')),
                       NOT(ALL(F('sshd.ciphers', 'has_match', r'-cbc$'), F('sshd.macs', 'has_match', r'-etm@openssh\.com$')))),
         exposed_text='sshd accepts connections from the network', mitigated_text='ChaCha20-Poly1305 and CBC with EtM MACs are turned off',
         not_exposed_text='sshd is not listening on the network'),
    dict(id='T-CUPS-BROWSED', cves=['CVE-2024-47176', 'CVE-2024-47076', 'CVE-2024-47175', 'CVE-2024-47177'], kind='linux',
         exposed=ANY(F('svc.running', 'has', 'cups-browsed'), F('listen.udp', 'listens', 631)),
         mitigated=ALL(NOT(F('svc.running', 'has', 'cups-browsed')), NOT(F('svc.enabled', 'has', 'cups-browsed'))),
         exposed_text='cups-browsed is running', mitigated_text='cups-browsed is stopped and disabled (the published mitigation)',
         not_exposed_text='cups-browsed is not running'),
    dict(id='T-WIN-PRINTNIGHTMARE', cves=['CVE-2021-34527', 'CVE-2021-1675'], kind='windows',
         exposed=F('svc.Spooler.state', 'eq', 'Running'), mitigated=F('svc.Spooler.start', 'eq', 'Disabled'),
         exposed_text='The Print Spooler service is running', mitigated_text='The Print Spooler service is disabled',
         not_exposed_text='The Print Spooler service is not running'),
    dict(id='T-WIN-SMBGHOST', cves=['CVE-2020-0796'], kind='windows',
         exposed=F('svc.LanmanServer.state', 'eq', 'Running'), mitigated=F('reg.smb.server.DisableCompression', 'eq', 1),
         exposed_text='The SMB server is running', mitigated_text='SMBv3 compression is turned off on the server (the published workaround)',
         not_exposed_text='The SMB server is not running'),
    dict(id='T-WIN-IPV6-TCPIP', cves=['CVE-2024-38063'], kind='windows',
         exposed=F('net.ipv6_bound', 'eq', True), mitigated=ANY(F('net.ipv6_bound', 'eq', False), F('reg.tcpip6.DisabledComponents', 'eq', 255)),
         exposed_text='IPv6 is enabled on a network adapter', mitigated_text='IPv6 is turned off (the published mitigation)',
         not_exposed_text='IPv6 is not enabled'),
    dict(id='T-WIN-RDL', cves=['CVE-2024-38077', 'CVE-2024-38074', 'CVE-2024-38076'], kind='windows',
         exposed=F('svc.TermServLicensing.state', 'eq', 'Running'), mitigated=F('svc.TermServLicensing.start', 'eq', 'Disabled'),
         exposed_text='The Remote Desktop Licensing service is running', mitigated_text='The Remote Desktop Licensing service is disabled',
         not_exposed_text='The Remote Desktop Licensing service is not running'),
]
TEMPLATE_BY_CVE = {c: t for t in TEMPLATES for c in t['cves']}


def exposure(cve, kind, facts):
    """None (no template, or no facts), or {state: exposed|mitigated|not_exposed|unknown, text}."""
    t = TEMPLATE_BY_CVE.get(cve)
    if not t or t['kind'] != kind or facts is None: return None
    if evaluate(t['mitigated'], facts) is True: return dict(state='mitigated', text=t['mitigated_text'], template=t['id'])
    e = evaluate(t['exposed'], facts)
    if e is True: return dict(state='exposed', text=t['exposed_text'], template=t['id'])
    if e is False: return dict(state='not_exposed', text=t['not_exposed_text'], template=t['id'])
    return dict(state='unknown', text='The agent did not report the settings this check needs', template=t['id'])


# ---------------------------------------------------------------------------------------------- baseline checks (S2)
SSHD = F('sshd.installed', 'eq', True)
NOT_ROUTER = NOT(F('svc.running', 'has_any', ['docker', 'containerd', 'pve-cluster', 'pvedaemon', 'libvirtd', 'lxc', 'incus', 'k3s', 'kubelet', 'frr', 'bird', 'wg-quick@wg0']))
OWNER_ROOT_NOWRITE = r'^0[0-7][0145][0145] root:'


def C(id, kind, category, severity, title, test, why, fix, applies=None):
    return dict(id=id, kind=kind, category=category, severity=severity, title=title, test=test, applies=applies, why=why, fix=fix)


CHECKS = [
    # Linux: SSH
    C('LNX-SSH-01', 'linux', 'ssh', 'high', 'SSH does not accept root passwords',
      F('sshd.permitrootlogin', 'in', ['no', 'prohibit-password', 'without-password', 'forced-commands-only']),
      'A root password that can be guessed over the network gives full control.', 'Set PermitRootLogin no (or prohibit-password) in /etc/ssh/sshd_config and reload sshd.', SSHD),
    C('LNX-SSH-02', 'linux', 'ssh', 'medium', 'SSH password sign-in is off', F('sshd.passwordauthentication', 'eq', 'no'),
      'Keys cannot be guessed; passwords can.', 'Set PasswordAuthentication no after every user has a key, then reload sshd.', SSHD),
    C('LNX-SSH-03', 'linux', 'ssh', 'high', 'SSH refuses empty passwords', F('sshd.permitemptypasswords', 'eq', 'no'),
      'An account without a password must never be reachable over the network.', 'Set PermitEmptyPasswords no and reload sshd.', SSHD),
    C('LNX-SSH-04', 'linux', 'ssh', 'low', 'SSH X11 forwarding is off', F('sshd.x11forwarding', 'eq', 'no'),
      'X11 forwarding exposes the client display to the server.', 'Set X11Forwarding no unless graphical forwarding is needed.', SSHD),
    C('LNX-SSH-05', 'linux', 'ssh', 'low', 'SSH allows at most 4 sign-in attempts per connection', F('sshd.maxauthtries', 'le', 4),
      'Fewer attempts per connection slow down guessing.', 'Set MaxAuthTries 4 and reload sshd.', SSHD),
    C('LNX-SSH-06', 'linux', 'crypto', 'medium', 'SSH offers no weak ciphers, MACs or key exchange',
      ALL(NOT(F('sshd.ciphers', 'has_match', r'(cbc|arcfour|3des)')), NOT(F('sshd.macs', 'has_match', r'(md5|-96)')),
          NOT(F('sshd.kexalgorithms', 'has_match', r'group1-sha1|group-exchange-sha1'))),
      'Old algorithms weaken the encryption of every session.', 'Remove CBC, arcfour and 3DES ciphers, MD5 and 96-bit MACs and SHA-1 Diffie-Hellman key exchange from Ciphers, MACs and KexAlgorithms.', SSHD),
    C('LNX-SSH-07', 'linux', 'ssh', 'low', 'SSH host-based authentication is off',
      ALL(F('sshd.hostbasedauthentication', 'eq', 'no'), F('sshd.ignorerhosts', 'eq', 'yes')),
      'Trusting other hosts by name lets one compromised host reach others.', 'Set HostbasedAuthentication no and IgnoreRhosts yes.', SSHD),
    # Linux: kernel and network
    C('LNX-KRN-01', 'linux', 'kernel', 'medium', 'Address space layout randomization is fully on', F('sysctl.kernel.randomize_va_space', 'eq', 2),
      'Randomized memory layout makes memory-corruption exploits much harder.', 'Set kernel.randomize_va_space = 2 in /etc/sysctl.d/ and run sysctl --system.'),
    C('LNX-KRN-02', 'linux', 'kernel', 'low', 'Programs that change privileges do not write core dumps', F('sysctl.fs.suid_dumpable', 'eq', 0),
      'Core dumps of setuid programs can leak secrets.', 'Set fs.suid_dumpable = 0.'),
    C('LNX-KRN-03', 'linux', 'kernel', 'low', 'Kernel addresses are hidden from users', F('sysctl.kernel.kptr_restrict', 'ge', 1),
      'Kernel addresses help an attacker defeat randomization.', 'Set kernel.kptr_restrict = 1 (or 2).'),
    C('LNX-KRN-04', 'linux', 'kernel', 'low', 'Kernel log is limited to administrators', F('sysctl.kernel.dmesg_restrict', 'eq', 1),
      'The kernel log can reveal addresses and hardware details.', 'Set kernel.dmesg_restrict = 1.'),
    C('LNX-KRN-05', 'linux', 'kernel', 'medium', 'Hard link and symbolic link protection is on',
      ALL(F('sysctl.fs.protected_hardlinks', 'eq', 1), F('sysctl.fs.protected_symlinks', 'eq', 1)),
      'Stops a common class of attacks on files in shared directories such as /tmp.', 'Set fs.protected_hardlinks = 1 and fs.protected_symlinks = 1.'),
    C('LNX-KRN-06', 'linux', 'kernel', 'medium', 'Mandatory access control (AppArmor or SELinux) is on',
      ANY(F('mac.apparmor', 'eq', True), F('mac.selinux', 'eq', 'enforcing')),
      'Confines services so a compromised one can do less.', 'Keep AppArmor enabled (Debian, Ubuntu) or SELinux enforcing (Rocky, Alma).'),
    C('LNX-NET-01', 'linux', 'network', 'medium', 'ICMP redirects are not accepted',
      ALL(F('sysctl.net.ipv4.conf.all.accept_redirects', 'eq', 0), F('sysctl.net.ipv6.conf.all.accept_redirects', 'eq', 0, default=0)),
      'Forged redirects can send traffic through an attacker.', 'Set net.ipv4.conf.all.accept_redirects = 0 and net.ipv6.conf.all.accept_redirects = 0.'),
    C('LNX-NET-02', 'linux', 'network', 'medium', 'Source-routed packets are refused', F('sysctl.net.ipv4.conf.all.accept_source_route', 'eq', 0),
      'Source routing lets a sender choose the path and bypass filtering.', 'Set net.ipv4.conf.all.accept_source_route = 0.'),
    C('LNX-NET-03', 'linux', 'network', 'low', 'TCP SYN cookies are on', F('sysctl.net.ipv4.tcp_syncookies', 'eq', 1),
      'Keeps the host reachable during a SYN flood.', 'Set net.ipv4.tcp_syncookies = 1.'),
    C('LNX-NET-04', 'linux', 'network', 'low', 'Packet forwarding is off on hosts that are not routers', F('sysctl.net.ipv4.ip_forward', 'eq', 0),
      'A host that forwards packets can be used to reach other networks.', 'Set net.ipv4.ip_forward = 0, unless the host routes traffic (containers, VPN, router).', NOT_ROUTER),
    C('LNX-NET-05', 'linux', 'network', 'low', 'ICMP redirects are not sent by hosts that are not routers', F('sysctl.net.ipv4.conf.all.send_redirects', 'eq', 0),
      'Only routers should send redirects.', 'Set net.ipv4.conf.all.send_redirects = 0.', NOT_ROUTER),
    # Linux: files and mounts
    C('LNX-FS-01', 'linux', 'files', 'high', '/etc/shadow is readable only by root and the shadow group', F('file./etc/shadow', 'matches', r'^0[0-6][04]0 root:'),
      'Password hashes can be cracked offline.', 'chown root:shadow /etc/shadow && chmod 640 /etc/shadow (Debian), or 000 (Rocky, Alma).'),
    C('LNX-FS-02', 'linux', 'files', 'high', '/etc/passwd and /etc/group can be changed only by root',
      ALL(F('file./etc/passwd', 'matches', OWNER_ROOT_NOWRITE), F('file./etc/group', 'matches', OWNER_ROOT_NOWRITE)),
      'Anyone who can edit these files can make themselves root.', 'chown root:root /etc/passwd /etc/group && chmod 644 /etc/passwd /etc/group.'),
    C('LNX-FS-03', 'linux', 'files', 'medium', 'sshd_config can be changed only by root', F('file./etc/ssh/sshd_config', 'matches', OWNER_ROOT_NOWRITE),
      'The SSH server configuration decides who can sign in.', 'chown root:root /etc/ssh/sshd_config && chmod 600 /etc/ssh/sshd_config.', F('file./etc/ssh/sshd_config', 'present')),
    C('LNX-FS-04', 'linux', 'files', 'medium', '/dev/shm does not allow devices, setuid or programs',
      ALL(F('mount./dev/shm', 'has', 'nodev'), F('mount./dev/shm', 'has', 'nosuid'), F('mount./dev/shm', 'has', 'noexec')),
      'Shared memory is writable by every user and is a common place to drop tools.', 'Mount /dev/shm with nodev,nosuid,noexec in /etc/fstab.', F('mount./dev/shm', 'present')),
    C('LNX-FS-05', 'linux', 'files', 'low', '/tmp is a separate mount without devices or setuid',
      ALL(F('mount./tmp', 'has', 'nodev'), F('mount./tmp', 'has', 'nosuid')),
      'A separate /tmp limits what files dropped there can do.', 'Use tmp.mount (systemctl enable tmp.mount) or an fstab entry with nodev,nosuid.'),
    C('LNX-MOD-01', 'linux', 'services', 'low', 'Rarely used file systems are not loaded',
      ALL(*[F('module.' + m, 'eq', False) for m in ('cramfs', 'freevxfs', 'hfs', 'hfsplus', 'jffs2', 'udf')]),
      'Each file system driver is code an attacker can reach with a crafted disk.', 'Add "install <name> /bin/false" lines for unused file systems in /etc/modprobe.d/.'),
    C('LNX-MOD-02', 'linux', 'services', 'low', 'Rarely used network protocols are not loaded',
      ALL(*[F('module.' + m, 'eq', False) for m in ('dccp', 'sctp', 'rds', 'tipc')]),
      'These protocols have had kernel vulnerabilities and are seldom needed.', 'Add "install <name> /bin/false" lines in /etc/modprobe.d/.'),
    # Linux: accounts and services
    C('LNX-ACC-01', 'linux', 'auth', 'high', 'No account has an empty password', F('accounts.empty_password', 'empty'),
      'An empty password lets anyone sign in as that user.', 'Lock the account (passwd -l NAME) or set a password.'),
    C('LNX-ACC-02', 'linux', 'auth', 'medium', 'Passwords are stored with a strong hash', F('login.ENCRYPT_METHOD', 'in', ['SHA512', 'YESCRYPT']),
      'Weak hashes are cracked quickly if the password file leaks.', 'Set ENCRYPT_METHOD YESCRYPT (or SHA512) in /etc/login.defs; users get the new hash at their next password change.'),
    C('LNX-ACC-03', 'linux', 'files', 'low', 'New files are not readable by everyone (umask 027)', F('login.UMASK', 'in', ['027', '077']),
      'A strict default umask keeps new files private.', 'Set UMASK 027 in /etc/login.defs.'),
    C('LNX-SVC-01', 'linux', 'services', 'medium', 'No plain-text remote access or file transfer servers run',
      NOT(F('svc.running', 'has_any', ['inetd', 'openbsd-inetd', 'inetutils-inetd', 'xinetd', 'telnetd', 'tftpd-hpa', 'vsftpd', 'proftpd', 'pure-ftpd', 'rsh-server', 'rlogin'])),
      'Telnet, FTP and the r-commands send passwords in clear text.', 'Stop and remove these services; use SSH and SFTP instead.'),
    C('LNX-SVC-02', 'linux', 'services', 'low', 'Printer and network discovery services are not running',
      NOT(F('svc.running', 'has_any', ['cups-browsed', 'avahi-daemon'])),
      'Servers seldom need them, and both listen on the network.', 'systemctl disable --now cups-browsed avahi-daemon (if the host does not print or advertise services).'),
    C('LNX-LOG-01', 'linux', 'logging', 'low', 'The audit daemon is running', F('svc.running', 'has', 'auditd'),
      'The audit log records security-relevant events such as changes to accounts and privileges.', 'Install auditd and enable it: apt install auditd (or dnf install audit), then systemctl enable --now auditd.'),
    C('LNX-TIME-01', 'linux', 'time', 'low', 'Time synchronization is running',
      F('svc.running', 'has_any', ['systemd-timesyncd', 'chrony', 'chronyd', 'ntp', 'ntpd', 'ntpsec', 'openntpd']),
      'Accurate clocks keep logs, certificates and sign-in codes valid.', 'Enable systemd-timesyncd or chrony.'),

    # Windows
    C('WIN-SMB-01', 'windows', 'services', 'high', 'SMBv1 server is off',
      ANY(F('smb.server.smb1_enabled', 'eq', False), F('reg.smb.server.SMB1', 'eq', 0)),
      'SMBv1 is obsolete and was used by WannaCry and NotPetya.', 'Set-SmbServerConfiguration -EnableSMB1Protocol $false, or remove the SMB 1.0 feature.'),
    C('WIN-SMB-02', 'windows', 'services', 'medium', 'SMBv1 client is off', F('reg.smb.client.mrxsmb10.Start', 'eq', 4, default=4),
      'The SMBv1 client lets the device talk to obsolete, vulnerable servers.', 'Remove the "SMB 1.0/CIFS Client" Windows feature.'),
    C('WIN-SMB-03', 'windows', 'network', 'medium', 'The SMB server requires signing', F('smb.server.signing_required', 'eq', True),
      'Without signing, SMB traffic can be relayed or changed in transit.', 'Set-SmbServerConfiguration -RequireSecuritySignature $true (or the Group Policy "Microsoft network server: Digitally sign communications (always)").'),
    C('WIN-SMB-04', 'windows', 'network', 'low', 'The SMB client requires signing', F('reg.smb.client.RequireSecuritySignature', 'eq', 1),
      'Protects the device against relayed SMB connections.', 'Group Policy "Microsoft network client: Digitally sign communications (always)" = Enabled.'),
    C('WIN-AUTH-01', 'windows', 'auth', 'high', 'WDigest does not keep passwords in memory', F('reg.wdigest.UseLogonCredential', 'eq', 0, default=0),
      'With WDigest on, clear-text passwords can be read from memory.', 'Set HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest UseLogonCredential = 0.'),
    C('WIN-AUTH-02', 'windows', 'auth', 'medium', 'LSA protection is on', F('reg.lsa.RunAsPPL', 'in', [1, 2]),
      'Protects stored credentials from tools that read the LSA process.', 'Turn on "Local Security Authority protection" in Windows Security (or RunAsPPL = 1), then restart.'),
    C('WIN-AUTH-03', 'windows', 'auth', 'medium', 'Only NTLMv2 is used, LM and NTLMv1 are refused', F('reg.lsa.LmCompatibilityLevel', 'ge', 5, default=3),
      'LM and NTLMv1 responses can be cracked quickly.', 'Group Policy "Network security: LAN Manager authentication level" = Send NTLMv2 response only. Refuse LM & NTLM.'),
    C('WIN-AUTH-04', 'windows', 'auth', 'high', 'LM password hashes are not stored', F('reg.lsa.NoLMHash', 'eq', 1, default=1),
      'LM hashes can be cracked in seconds.', 'Group Policy "Network security: Do not store LAN Manager hash value on next password change" = Enabled.'),
    C('WIN-AUTH-05', 'windows', 'auth', 'medium', 'Anonymous users cannot list accounts and shares',
      ALL(F('reg.lsa.RestrictAnonymousSAM', 'eq', 1, default=1), F('reg.lsa.RestrictAnonymous', 'ge', 1, default=0)),
      'Anonymous enumeration helps attackers find accounts to target.', 'Group Policy "Network access: Do not allow anonymous enumeration of SAM accounts and shares" = Enabled.'),
    C('WIN-AUTH-06', 'windows', 'auth', 'high', 'The Guest account is disabled', F('accounts.guest_enabled', 'eq', False),
      'The Guest account gives access without a password.', 'Disable-LocalUser -Name Guest (the account is found by its well-known SID ending in -501).'),
    C('WIN-AUTH-07', 'windows', 'auth', 'medium', 'Passwords are at least 14 characters', F('policy.min_password_length', 'ge', 14),
      'Length is the strongest defence against guessing.', 'Group Policy "Minimum password length" = 14 (domain policy for domain accounts).'),
    C('WIN-AUTH-08', 'windows', 'auth', 'medium', 'Accounts lock after repeated wrong passwords',
      ALL(F('policy.lockout_threshold', 'ne', 'Never'), F('policy.lockout_threshold', 'le', 10)),
      'Lockout stops online password guessing.', 'Group Policy "Account lockout threshold" = 5 to 10 attempts.'),
    C('WIN-UAC-01', 'windows', 'privilege', 'high', 'User Account Control is on', F('reg.uac.EnableLUA', 'eq', 1, default=1),
      'Without UAC every program an administrator starts runs with full rights.', 'Group Policy "User Account Control: Run all administrators in Admin Approval Mode" = Enabled, then restart.'),
    C('WIN-UAC-02', 'windows', 'privilege', 'low', 'Administrators confirm elevation on the secure desktop', F('reg.uac.ConsentPromptBehaviorAdmin', 'in', [1, 2]),
      'A secure-desktop prompt cannot be clicked by other programs.', 'Group Policy "Behavior of the elevation prompt for administrators" = Prompt for consent (or credentials) on the secure desktop.'),
    C('WIN-NET-01', 'windows', 'network', 'medium', 'LLMNR name resolution is off', F('reg.dns.EnableMulticast', 'eq', 0),
      'LLMNR answers can be spoofed to capture password hashes.', 'Group Policy "Turn off multicast name resolution" = Enabled.'),
    C('WIN-RDP-01', 'windows', 'auth', 'high', 'Remote Desktop requires Network Level Authentication', F('reg.rdp.UserAuthentication', 'eq', 1, default=1),
      'NLA signs the user in before a session starts, which blocks several pre-authentication attacks.', 'System Properties > Remote > "Allow connections only from computers running Remote Desktop with Network Level Authentication".',
      F('reg.rdp.fDenyTSConnections', 'eq', 0)),
    C('WIN-CRY-01', 'windows', 'crypto', 'medium', 'WinRM refuses unencrypted traffic and Basic authentication',
      ALL(F('reg.winrm.AllowUnencryptedTraffic', 'eq', 0, default=0), F('reg.winrm.AllowBasic', 'eq', 0, default=0)),
      'Unencrypted or Basic WinRM sends credentials that can be captured.', 'Group Policy "WinRM Service: Allow unencrypted traffic" and "Allow Basic authentication" = Disabled.'),
    C('WIN-CRY-02', 'windows', 'crypto', 'low', 'SSL 3.0, TLS 1.0 and TLS 1.1 are turned off for the server',
      ALL(*[F('reg.schannel.' + p + '.Server.Enabled', 'eq', 0) for p in ('SSL30', 'TLS10', 'TLS11')]),
      'Old protocol versions have known weaknesses.', 'Set Enabled = 0 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\<version>\\Server, test applications, then restart.'),
    C('WIN-AUTO-01', 'windows', 'autorun', 'low', 'AutoRun is off for every drive', F('reg.autorun.NoDriveTypeAutoRun', 'eq', 255),
      'AutoRun starts programs from removable media without asking.', 'Group Policy "Turn off AutoPlay" = Enabled, All drives.'),
    C('WIN-PS-01', 'windows', 'services', 'medium', 'Windows PowerShell 2.0 is removed', F('feature.powershell_v2', 'eq', False),
      'PowerShell 2.0 skips logging and AMSI, so attackers use it to hide.', 'Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root.'),
    C('WIN-LOG-01', 'windows', 'logging', 'low', 'PowerShell script block logging is on', F('reg.ps.EnableScriptBlockLogging', 'eq', 1),
      'Records the PowerShell code that runs, including obfuscated code.', 'Group Policy "Turn on PowerShell Script Block Logging" = Enabled.'),
    C('WIN-SVC-01', 'windows', 'services', 'low', 'Remote Registry is not running', F('svc.RemoteRegistry.state', 'ne', 'Running'),
      'Lets other computers read and change the registry over the network.', 'Set-Service RemoteRegistry -StartupType Disabled; Stop-Service RemoteRegistry.', F('svc.RemoteRegistry.state', 'present')),
    C('WIN-SVC-02', 'windows', 'services', 'low', 'Legacy discovery and file transfer services are not running',
      ALL(*[F('svc.' + n + '.state', 'ne', 'Running', default='Stopped') for n in ('SSDPSRV', 'upnphost', 'TlntSvr', 'FTPSVC')]),
      'SSDP, UPnP, Telnet and FTP are seldom needed and widen what the network can reach.', 'Disable the services that are not needed.'),
    C('WIN-SVC-03', 'windows', 'services', 'low', 'Print Spooler is off on devices that do not print', F('svc.Spooler.state', 'ne', 'Running'),
      'The spooler has had many remote vulnerabilities; servers and domain controllers rarely need it.', 'On servers that do not print: Set-Service Spooler -StartupType Disabled; Stop-Service Spooler. Leave it on for workstations that print.'),
    C('WIN-MAL-01', 'windows', 'malware', 'high', 'Microsoft Defender is not turned off by policy', F('reg.defender.DisableAntiSpyware', 'ne', 1, default=0),
      'A policy that turns Defender off leaves the device without protection unless another antivirus is installed.', 'Remove the DisableAntiSpyware policy, or confirm another antivirus is active (see Posture).'),
]
CHECK_BY_ID = {c['id']: c for c in CHECKS}

# ---------------------------------------------------------------------------------------------- frameworks (V4)
FRAMEWORKS = {
    'cis8': dict(name='CIS Controls v8', controls={
        '3.3': 'Configure data access control lists', '3.10': 'Encrypt sensitive data in transit', '3.11': 'Encrypt sensitive data at rest',
        '4.1': 'Establish and maintain a secure configuration process', '4.4': 'Implement and manage a firewall on servers',
        '4.5': 'Implement and manage a firewall on end-user devices', '4.7': 'Manage default accounts on enterprise assets and software',
        '4.8': 'Uninstall or disable unnecessary services', '5.2': 'Use unique passwords', '5.4': 'Restrict administrator privileges to dedicated administrator accounts',
        '7.3': 'Perform automated operating system patch management', '7.4': 'Perform automated application patch management',
        '7.7': 'Remediate detected vulnerabilities', '8.2': 'Collect audit logs', '8.4': 'Standardize time synchronization',
        '10.1': 'Deploy and maintain anti-malware software', '10.3': 'Disable autorun and autoplay for removable media', '10.5': 'Enable anti-exploitation features'}),
    'nist_csf2': dict(name='NIST CSF 2.0', controls={
        'ID.RA-01': 'Vulnerabilities in assets are identified, validated and recorded', 'PR.AA-01': 'Identities and credentials are managed',
        'PR.AA-05': 'Access permissions are managed with least privilege', 'PR.DS-01': 'Data at rest is protected', 'PR.DS-02': 'Data in transit is protected',
        'PR.PS-01': 'Configuration management practices are applied', 'PR.PS-02': 'Software is maintained, replaced and removed commensurate with risk',
        'PR.PS-04': 'Log records are generated for continuous monitoring', 'PR.IR-01': 'Networks are protected from unauthorized logical access',
        'DE.CM-09': 'Computing hardware, software and their data are monitored'}),
    'iso27001': dict(name='ISO/IEC 27001:2022 Annex A', controls={
        'A.5.17': 'Authentication information', 'A.8.2': 'Privileged access rights', 'A.8.3': 'Information access restriction', 'A.8.5': 'Secure authentication',
        'A.8.7': 'Protection against malware', 'A.8.8': 'Management of technical vulnerabilities', 'A.8.9': 'Configuration management',
        'A.8.15': 'Logging', 'A.8.17': 'Clock synchronization', 'A.8.20': 'Networks security', 'A.8.21': 'Security of network services', 'A.8.24': 'Use of cryptography'}),
    'cyber_essentials': dict(name='Cyber Essentials', controls={
        'Firewalls': 'Firewalls', 'Secure configuration': 'Secure configuration', 'Security update management': 'Security update management',
        'User access control': 'User access control', 'Malware protection': 'Malware protection'}),
}
CATEGORY_REFS = {
    'ssh': dict(cis8=['4.1'], nist_csf2=['PR.PS-01', 'PR.AA-01'], iso27001=['A.8.5', 'A.8.9'], cyber_essentials=['Secure configuration']),
    'auth': dict(cis8=['4.7', '5.2'], nist_csf2=['PR.AA-01'], iso27001=['A.5.17', 'A.8.5'], cyber_essentials=['User access control', 'Secure configuration']),
    'privilege': dict(cis8=['5.4'], nist_csf2=['PR.AA-05'], iso27001=['A.8.2'], cyber_essentials=['User access control']),
    'kernel': dict(cis8=['10.5'], nist_csf2=['PR.PS-01'], iso27001=['A.8.9'], cyber_essentials=['Secure configuration']),
    'network': dict(cis8=['4.1'], nist_csf2=['PR.IR-01'], iso27001=['A.8.20'], cyber_essentials=['Secure configuration']),
    'services': dict(cis8=['4.8'], nist_csf2=['PR.PS-01'], iso27001=['A.8.9', 'A.8.21'], cyber_essentials=['Secure configuration']),
    'files': dict(cis8=['3.3', '4.1'], nist_csf2=['PR.AA-05'], iso27001=['A.8.3', 'A.8.9'], cyber_essentials=['Secure configuration']),
    'crypto': dict(cis8=['3.10'], nist_csf2=['PR.DS-02'], iso27001=['A.8.24'], cyber_essentials=['Secure configuration']),
    'logging': dict(cis8=['8.2'], nist_csf2=['PR.PS-04'], iso27001=['A.8.15']),
    'time': dict(cis8=['8.4'], nist_csf2=['PR.PS-04'], iso27001=['A.8.17']),
    'autorun': dict(cis8=['10.3'], nist_csf2=['PR.PS-01'], iso27001=['A.8.9'], cyber_essentials=['Secure configuration']),
    'malware': dict(cis8=['10.1'], nist_csf2=['DE.CM-09'], iso27001=['A.8.7'], cyber_essentials=['Malware protection']),
}
# Evidence from the Posture page and from Vulnerability Intelligence.
POSTURE_REFS = {
    'antivirus': dict(cis8=['10.1'], nist_csf2=['DE.CM-09'], iso27001=['A.8.7'], cyber_essentials=['Malware protection']),
    'firewall': dict(cis8=['4.4', '4.5'], nist_csf2=['PR.IR-01'], iso27001=['A.8.20'], cyber_essentials=['Firewalls']),
    'encryption': dict(cis8=['3.11'], nist_csf2=['PR.DS-01'], iso27001=['A.8.24']),
    'admins': dict(cis8=['5.4'], nist_csf2=['PR.AA-05'], iso27001=['A.8.2'], cyber_essentials=['User access control']),
    'updates': dict(cis8=['7.3']),
}
VULN_REFS = dict(cis8=['7.3', '7.4', '7.7'], nist_csf2=['ID.RA-01', 'PR.PS-02'], iso27001=['A.8.8'], cyber_essentials=['Security update management'])
CE_PATCH_DAYS = 14  # Cyber Essentials: critical and high-risk updates within 14 days of release


# ---------------------------------------------------------------------------------------------- settings and results
def settings(path=None):
    s = dict(disabled=[], exceptions=[], drift_alerts=True)
    try:
        d = json.loads((path or CONF).read_text())
        if isinstance(d, dict):
            s['disabled'] = [x for x in d.get('disabled') or [] if x in CHECK_BY_ID]
            s['drift_alerts'] = d.get('drift_alerts') is not False
            s['exceptions'] = [e for e in d.get('exceptions') or [] if isinstance(e, dict) and e.get('check') in CHECK_BY_ID and isinstance(e.get('host'), str)
                               and isinstance(e.get('until'), (int, float))]
    except (OSError, ValueError): pass
    return s


def accepted(cfg, check, host, now):
    for e in cfg['exceptions']:
        if e['check'] == check and e['host'] in ('', host) and e['until'] > now: return e
    return None


def host_results(kind, facts, cfg, now, host):
    out = {}
    for c in CHECKS:
        if c['kind'] != kind or c['id'] in cfg['disabled']: continue
        if c['applies'] is not None and evaluate(c['applies'], facts) is not True:
            out[c['id']] = dict(result='na'); continue
        r = evaluate(c['test'], facts)
        row = dict(result='pass' if r is True else 'fail' if r is False else 'unknown')
        acc = accepted(cfg, c['id'], host, now) if r is False else None
        if acc: row.update(result='accepted', accepted=dict(reason=acc.get('reason', ''), until=acc['until'], by=acc.get('by', '')))
        out[c['id']] = row
    return out


def _load(path):
    try: return json.loads(pathlib.Path(path).read_text())
    except (OSError, ValueError): return {}


def compliance(hosts, posture, vuln, now):
    """Each framework's controls with their evidence: baseline checks, posture checks and vulnerability state."""
    ev = {fw: {cid: [] for cid in f['controls']} for fw, f in FRAMEWORKS.items()}

    def add(refs, item):
        for fw, ids in refs.items():
            for cid in ids:
                if cid in ev.get(fw, {}): ev[fw][cid].append(item)
    for c in CHECKS:
        res = [h['checks'][c['id']]['result'] for h in hosts if c['id'] in h['checks']]
        p, f = res.count('pass') + res.count('accepted'), res.count('fail')
        if p + f: add(CATEGORY_REFS.get(c['category'], {}), dict(source='check', id=c['id'], title=c['title'], passed=p, failed=f))
    for check, refs in POSTURE_REFS.items():
        p = f = 0
        for h in (posture or {}).get('hosts') or []:
            lvl = ((h.get('checks') or {}).get(check) or {}).get('level')
            if lvl == 'healthy': p += 1
            elif lvl in ('warning', 'critical'): f += 1
        if p + f: add(refs, dict(source='posture', id=check, title='Posture: ' + check.replace('_', ' '), passed=p, failed=f))
    if vuln and vuln.get('enabled') and vuln.get('cves') is not None:
        late = set(); clean = set()
        for c in vuln['cves']:
            for h in c.get('hosts') or []:
                old = c['level'] in ('critical', 'high') and not c.get('no_fix') and not h.get('accepted') and now - (h.get('first_seen') or now) > CE_PATCH_DAYS * 86400
                (late if old else clean).add(h['host'])
        names = {h['name'] for h in hosts} | clean
        add(VULN_REFS, dict(source='vulnerabilities', id='patch-14d', title='No critical or high vulnerability with a fix open for more than %d days' % CE_PATCH_DAYS,
                            passed=len(names - late), failed=len(late), hosts=sorted(late)[:50]))
    out = {}
    for fw, f in FRAMEWORKS.items():
        rows = []
        for cid, name in f['controls'].items():
            items = ev[fw][cid]
            p = sum(i['passed'] for i in items); x = sum(i['failed'] for i in items)
            state = 'no_data' if not items else 'met' if x == 0 else 'partial' if p else 'not_met'
            rows.append(dict(id=cid, name=name, state=state, passed=p, failed=x, evidence=items))
        out[fw] = dict(name=f['name'], controls=rows, met=sum(r['state'] == 'met' for r in rows), partial=sum(r['state'] == 'partial' for r in rows),
                       not_met=sum(r['state'] == 'not_met' for r in rows), no_data=sum(r['state'] == 'no_data' for r in rows))
    return out


def drift(state, hosts, now):
    """Checks that passed before and fail now, per device. Remembers the last result of every check."""
    changes = []
    seen = state.setdefault('last', {})
    for h in hosts:
        if h['state'] != 'current': continue
        mine = seen.setdefault(h['name'], {})
        for cid, r in h['checks'].items():
            before = mine.get(cid)
            if r['result'] in ('pass', 'fail'):
                if before == 'pass' and r['result'] == 'fail': changes.append(dict(host=h['name'], check=cid, at=now))
                mine[cid] = r['result']
    log = (state.get('drift') or []) + changes
    state['drift'] = [d for d in log if now - d['at'] < 30 * 86400][-500:]
    return changes


def build(agents, reports, cfg, now, posture=None, vuln=None):
    hosts = []
    for name, kind in sorted(agents.items()):
        r = reports.get(name)
        row = dict(name=name, kind=kind, state='waiting', sampled=None, checks={})
        if r and isinstance(r.get('facts'), dict):
            row.update(sampled=r.get('sampled'), received=r.get('received'), checks=host_results(kind, r['facts'], cfg, now, name))
            row['state'] = 'current' if 0 <= now - (r.get('received') or 0) <= STALE else 'stale'
            res = [v['result'] for v in row['checks'].values()]
            row.update(passed=res.count('pass'), failed=res.count('fail'), accepted=res.count('accepted'), unknown=res.count('unknown'))
            scored = row['passed'] + row['failed']
            row['score'] = round(100 * row['passed'] / scored) if scored else None
        hosts.append(row)
    checks = []
    for c in CHECKS:
        if not any(h['kind'] == c['kind'] for h in hosts): continue
        res = [(h['name'], h['checks'][c['id']]['result']) for h in hosts if c['id'] in h['checks']]
        checks.append(dict(id=c['id'], kind=c['kind'], category=c['category'], severity=c['severity'], title=c['title'], why=c['why'], fix=c['fix'],
                           disabled=c['id'] in cfg['disabled'], passed=sum(r == 'pass' for _, r in res), failed=[h for h, r in res if r == 'fail'],
                           accepted=[h for h, r in res if r == 'accepted'], unknown=sum(r == 'unknown' for _, r in res), na=sum(r == 'na' for _, r in res),
                           frameworks=CATEGORY_REFS.get(c['category'], {})))
    sev = {'high': 0, 'medium': 1, 'low': 2}
    checks.sort(key=lambda c: (c['disabled'], not c['failed'], sev[c['severity']], -len(c['failed']), c['id']))
    current = [h for h in hosts if h.get('score') is not None]
    summary = dict(devices=len(hosts), reporting=len(current), waiting=sum(h['state'] == 'waiting' for h in hosts),
                   score=round(sum(h['score'] for h in current) / len(current)) if current else None,
                   failing_high=sum(1 for c in checks if c['failed'] and c['severity'] == 'high' and not c['disabled']),
                   failures=sum(len(c['failed']) for c in checks if not c['disabled']), accepted=sum(len(c['accepted']) for c in checks))
    return dict(schema=1, version=VERSION, sampled=now, summary=summary, hosts=hosts, checks=checks,
                compliance=compliance(hosts, posture, vuln, now), settings=dict(disabled=cfg['disabled'], drift_alerts=cfg['drift_alerts'],
                exceptions=[dict(e, until=e['until']) for e in cfg['exceptions'] if e['until'] > now - 30 * 86400]),
                templates=[dict(id=t['id'], kind=t['kind'], cves=t['cves']) for t in TEMPLATES],
                note='Checks are written for HyperX RMM in the spirit of the CIS Benchmarks and are not CIS content. The framework mapping is indicative, to help prepare for an assessment; it is not a certification.')


def notify_drift(changes, send=None):
    if not changes: return None
    lines = []
    for d in changes[:40]:
        c = CHECK_BY_ID[d['check']]
        lines.append('%s on %s: %s [%s]. Fix: %s' % (d['check'], d['host'], c['title'], c['severity'].upper(), c['fix']))
    if len(changes) > 40: lines.append('... and %d more. See Protection > Configuration checks.' % (len(changes) - 40))
    lines += ['', 'These checks passed before and fail now. Nothing has been changed on any device by HyperX RMM.']
    hosts = sorted({d['host'] for d in changes})
    subject = 'HyperX RMM: configuration drift on %d device%s' % (len(hosts), '' if len(hosts) == 1 else 's')
    if send is None:
        import hxnotify
        send = hxnotify.send
    high = any(CHECK_BY_ID[d['check']]['severity'] == 'high' for d in changes)
    try: return send(subject, '\n'.join(lines), severity='critical' if high else 'warning')
    except TypeError: return send(subject, '\n'.join(lines))


def write(agents, now=None, out=OUT, state_path=STATE, send=None):
    import protocol as p
    now = time.time() if now is None else now
    cfg = settings()
    reports = {h: p.report(h, 'config') for h in agents}
    root = pathlib.Path(out).parent
    result = build(agents, reports, cfg, now, _load(root / 'posture.json'), _load(root / 'vulnerabilities.json'))
    state = _load(state_path) or {}
    changes = drift(state, result['hosts'], now)
    if changes and cfg['drift_alerts']:
        try: result['notification'] = notify_drift(changes, send)
        except Exception as e: result['notification'] = 'failed: ' + type(e).__name__
    result['drift'] = sorted(state['drift'], key=lambda d: -d['at'])[:100]
    p.atomic(state_path, json.dumps(state), 0o600)
    p.atomic(out, json.dumps(result, allow_nan=False), 0o644)
    return result
