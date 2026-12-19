#!/usr/bin/env python3
"""HX RMM provisioning: lay out a Debian 13 server for HX RMM. Run as root by install.sh.

Idempotent: running it again (for example after an upgrade) keeps keys, accounts, settings and data, and only
replaces program files and unit files. Nothing here asks questions; the browser setup wizard does that.

  provision.py install SOURCE_DIR    copy SOURCE_DIR (an unpacked release) into place and prepare the server
  provision.py setup-url             print the setup wizard address and one-time code again
"""
import grp, json, os, pathlib, pwd, secrets, shutil, site, socket, subprocess, sys

OPT = pathlib.Path('/opt/hxrmm')
ETC = pathlib.Path('/etc/hxrmm')
VAR = pathlib.Path('/var/lib/hxrmm')
UNITS = pathlib.Path('/etc/systemd/system')
SBIN = pathlib.Path('/usr/local/sbin')
LIBEXEC = pathlib.Path('/usr/local/libexec/hxrmm')
SETUP = ETC / 'setup'
NPM = ETC / 'npm'
SETUP_PORT = 8440

# Program folders copied from the release (source path -> installed name).
MODULES = {'src/common': 'common', 'src/ops': 'ops', 'src/identity': 'identity', 'src/command': 'command',
           'src/remote': 'remote', 'src/update-center': 'update-center', 'src/agent-release': 'agent-release',
           'src/proxmox': 'proxmox', 'src/mirror-status': 'mirror-status', 'src/setup': 'setup', 'src/licensing': 'licensing', 'packaging/npm': 'npm-templates', 'installer': 'installer'}

# System accounts: name -> (primary group, home, shell, supplementary groups)
GROUPS = ('hxops-session', 'hxops-proxmox', 'hxagent-release', 'hxremote-native', 'hxops-identity', 'hxsentinel', 'hxaudit',
          'hxops-groups', 'hxops-reports', 'hxops-automation', 'hxops-docs', 'hxapprovals', 'hxapi', 'hxstandby',
          'hxops-help', 'hxops-psa', 'hxops-itdocs', 'hxops-portal')
USERS = {
    # hxapprovals: four-eyes approval requests; hxops-groups: read device groups for role scopes (HX RMM ROLES 1.0.0)
    'hxops-identity': ('hxops-session', '/nonexistent', '/usr/sbin/nologin', ('hxaudit', 'hxapprovals', 'hxops-groups')),
    'hxremote-native': ('hxremote-native', str(VAR / 'remote'), '/usr/sbin/nologin', ('hxops-session', 'hxaudit', 'hxapprovals', 'hxops-groups')),
    'hxagent-release': ('hxagent-release', '/nonexistent', '/usr/sbin/nologin', ()),
    'hxproxmox': ('hxops-proxmox', '/nonexistent', '/usr/sbin/nologin', ()),
    # Agents log in as hxsentinel over SSH; every key in its authorized_keys carries a forced command.
    'hxsentinel': ('hxsentinel', '/var/lib/hxsentinel', '/bin/sh', ()),
    # The only account that can write the audit log; services in group hxaudit may add records through its socket.
    'hxaudit': ('hxaudit', '/nonexistent', '/usr/sbin/nologin', ()),
    # A paired warm standby logs in as hxstandby over SSH to fetch the newest (encrypted) self-backup; its key carries a
    # forced command (hxstandby.py serve) and the account can read only the outbox. See docs/HIGH-AVAILABILITY.md.
    'hxstandby': ('hxstandby', '/var/lib/hxstandby', '/bin/sh', ()),
    # hxapi.service has DynamicUser=yes, and its dynamic user takes the unit's name. The group hxapi exists for its data,
    # and Debian 13's systemd refuses a dynamic user whose name only a group has. With a static user of that name,
    # systemd uses it instead.
    'hxapi': ('hxapi', '/nonexistent', '/usr/sbin/nologin', ()),
}

# Directories: path -> (owner, group, mode)
DIRS = {
    ETC: ('root', 'root', 0o755),
    ETC / 'identity': ('root', 'root', 0o755),
    ETC / 'identity' / 'directory': ('hxops-identity', 'hxops-session', 0o700),  # Active Directory / Entra ID settings
    ETC / 'update-center': ('root', 'root', 0o700),
    ETC / 'ops': ('root', 'root', 0o700),
    ETC / 'ops-access': ('root', 'root', 0o755),
    ETC / 'command': ('root', 'root', 0o755),
    ETC / 'tls': ('root', 'root', 0o755),
    ETC / 'compliance': ('root', 'root', 0o755),
    ETC / 'integrations': ('root', 'root', 0o700),
    ETC / 'file-backup': ('root', 'root', 0o700),      # endpoint file backup storage targets (vault names, no secrets)
    ETC / 'agent-release': ('root', 'hxagent-release', 0o750),
    ETC / 'remote': ('root', 'hxremote-native', 0o750),
    ETC / 'remote' / 'managed': ('root', 'hxremote-native', 0o750),
    SETUP: ('root', 'root', 0o700),
    NPM: ('root', 'root', 0o700),
    VAR: ('root', 'root', 0o755),
    VAR / 'ops': ('root', 'root', 0o755),
    VAR / 'groups': ('root', 'hxops-groups', 0o2770),  # device groups, tags, custom fields (written by the dashboard)
    VAR / 'api': ('root', 'hxapi', 0o2770),           # API tokens (hashes) and approval requests (API service + Command)
    VAR / 'webhooks': ('root', 'root', 0o700),        # webhook receivers with their signing secrets, and the outbox
    VAR / 'reports': ('root', 'hxops-reports', 0o2770),  # report schedules (written by the dashboard, sent by root)
    VAR / 'automation': ('root', 'hxops-automation', 0o2770),  # automation workflows (dashboard and the root engine)
    VAR / 'docs': ('root', 'hxops-docs', 0o2770),     # device notes, runbooks, links, attachments (written by the dashboard)
    VAR / 'psa': ('root', 'hxops-psa', 0o2770),       # tickets, time entries, SLA plans and rates (written by the dashboard)
    VAR / 'itdocs': ('root', 'hxops-itdocs', 0o2770),  # IT documentation: articles, checklists, encrypted passwords (dashboard)
    ETC / 'itdocs': ('root', 'hxops-itdocs', 0o750),   # IT documentation password vault key (itdocs.key, 0640)
    VAR / 'help': ('root', 'hxops-help', 0o2770),     # help requests from the HX Help app (dashboard and the root timer)
    VAR / 'portal': ('root', 'hxops-portal', 0o2770),
    VAR / 'av': ('root', 'root', 0o700),              # HX Anti-Virus: detections, policy, signatures (hxav.py, Command)
    ETC / 'license': ('root', 'root', 0o700),         # HX RMM LICENSE 1.0: instance id, license key and lease (0600)
    ETC / 'av': ('root', 'root', 0o700),              # HX Anti-Virus hash feed settings, with any feed API key (feeds.json, 0600)  # client portal accounts and sessions (portal service and the dashboard)
    VAR / 'identity': ('hxops-identity', 'hxops-session', 0o750),
    VAR / 'approvals': ('root', 'hxapprovals', 0o2770),  # four-eyes approval requests (Command and Remote file, identity decides)
    VAR / 'audit': ('hxaudit', 'hxaudit', 0o700),
    VAR / 'command': ('root', 'root', 0o700),
    VAR / 'remote': ('hxremote-native', 'hxremote-native', 0o700),
    VAR / 'remote' / 'audit': ('hxremote-native', 'hxremote-native', 0o700),
    VAR / 'remote' / 'scripts': ('hxremote-native', 'hxremote-native', 0o700),
    VAR / 'remote' / 'vault': ('hxremote-native', 'hxremote-native', 0o700),  # secrets vault (encrypted values)
    VAR / 'shared-recordings': ('hxremote-native', 'hxops-portal', 0o2750),   # recordings shared with a client's portal (copies)
    ETC / 'vault': ('hxremote-native', 'hxremote-native', 0o700),             # secrets vault key (vault.key, 0600)
    VAR / 'update-center': ('root', 'root', 0o700),
    VAR / 'update-center' / 'github': ('root', 'root', 0o700),
    VAR / 'update-center' / 'jobs': ('root', 'root', 0o700),
    VAR / 'agent-release': ('root', 'hxagent-release', 0o750),
    VAR / 'sentinel-state': ('root', 'root', 0o700),
    VAR / 'notify': ('root', 'root', 0o700),
    VAR / 'cert-alerts': ('root', 'root', 0o700),  # which certificate expiry notices were sent (hxcerts.py alerts)
    VAR / 'vuln': ('root', 'root', 0o700),  # Vulnerability Intelligence: feed downloads and findings
    VAR / 'npm': ('root', 'root', 0o700),
    VAR / 'npm' / 'data': ('root', 'root', 0o700),
    VAR / 'npm' / 'letsencrypt': ('root', 'root', 0o700),
    pathlib.Path('/var/lib/hxsentinel'): ('hxsentinel', 'hxsentinel', 0o755),
    pathlib.Path('/var/lib/hxsentinel/.ssh'): ('hxsentinel', 'hxsentinel', 0o700),
    pathlib.Path('/var/lib/hxsentinel/inbox'): ('hxsentinel', 'hxsentinel', 0o700),
    pathlib.Path('/var/lib/hxsentinel/inbox/help'): ('hxsentinel', 'hxsentinel', 0o700),  # help requests waiting for hxhelp
    pathlib.Path('/var/lib/hxsentinel/help'): ('hxsentinel', 'hxsentinel', 0o700),        # what each device's Help app shows
    pathlib.Path('/var/lib/hxsentinel/inbox/av'): ('hxsentinel', 'hxsentinel', 0o700),    # HX Anti-Virus reports waiting for hxav
    pathlib.Path('/var/lib/hxsentinel/av'): ('hxsentinel', 'hxsentinel', 0o700),          # signatures and each device's policy
    LIBEXEC: ('root', 'root', 0o755),
    ETC / 'backup': ('root', 'root', 0o700),                       # self-backup key and settings
    ETC / 'webpush': ('root', 'root', 0o700),                      # browser push (VAPID) key
    VAR / 'self-backup': ('root', 'root', 0o755),                  # self-backup status (no secrets)
    pathlib.Path('/var/backups/hxrmm'): ('root', 'root', 0o700),  # self-backup archives
    ETC / 'ha': ('root', 'root', 0o755),                           # high availability: fallback servers (ha.json, no secrets)
    VAR / 'ha': ('root', 'root', 0o700),                           # agent relays (ha.db)
    pathlib.Path('/var/lib/hxstandby'): ('root', 'hxstandby', 0o755),
    pathlib.Path('/var/lib/hxstandby/.ssh'): ('root', 'hxstandby', 0o755),     # root-owned keys: the account cannot add any
    pathlib.Path('/var/lib/hxstandby/outbox'): ('root', 'hxstandby', 0o750),   # the newest archive, for the standby
    pathlib.Path('/var/lib/hxstandby/report'): ('hxstandby', 'hxstandby', 0o755),  # what the standby last restored
}

# Services that run once setup has finished, in start order. hxrmm-setup runs only until then.
SERVICES = ('hxaudit.service', 'hxops-identity.service', 'hxrmm-collect.timer', 'hxrmm-ops.service', 'hxagent-fleet.timer',
            'hxsentinel.timer', 'hxcommand.service', 'hxremote-native.service', 'hxupdate-center.service',
            'hxagent-release.service', 'hxproxmox.service', 'hxproxmox-provision.service',
            'hxrmm-backup.timer', 'hxrmm-vuln.timer', 'hxrmm-notify.timer',
            'hxrmm-reports.timer', 'hxrmm-automation.timer', 'hxrmm-autofix.timer', 'hxapi.service', 'hxrmm-webhooks.timer',
            'hxrelay.service', 'hxrmm-help.timer', 'hxportal.service', 'hxrmm-certs.timer',
            'hxrmm-av.timer', 'hxrmm-audit-verify.timer', 'hxrmm-snmptrap.service', 'hxrmm-license.timer')

NPM_IMAGE = 'jc21/nginx-proxy-manager:2.17.1'


def need(ok, msg):
    if not ok:
        raise SystemExit('HX RMM install: ' + msg)


def run(*args, **kw):
    return subprocess.run(args, check=True, **kw)


def ids(user, group):
    return pwd.getpwnam(user).pw_uid, grp.getgrnam(group).gr_gid


def write(path, data, owner='root', group='root', mode=0o644):
    """Atomically write data (str or bytes) with the given ownership and mode."""
    path = pathlib.Path(path)
    tmp = path.with_name('.' + path.name + '.' + secrets.token_hex(4))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data.encode() if isinstance(data, str) else data)
            f.flush()
            os.fchown(f.fileno(), *ids(owner, group))
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def compose_yaml(image=NPM_IMAGE):
    """Docker Compose file for Nginx Proxy Manager. Host networking, so the RMM services stay on 127.0.0.1."""
    return f"""# HX RMM: Nginx Proxy Manager. Written by the installer; changes are replaced on upgrade.
services:
  npm:
    image: '{image}'
    container_name: hxrmm-npm
    restart: unless-stopped
    network_mode: host
    env_file: {NPM}/npm.env
    environment:
      X_FRAME_OPTIONS: 'sameorigin'
      DISABLE_IPV6: 'true'
    volumes:
      - {VAR}/npm/data:/data
      - {VAR}/npm/letsencrypt:/etc/letsencrypt
"""


def npm_env(email, password):
    """Initial administrator for Nginx Proxy Manager (skips its first-user screen). Root-only file."""
    return f'INITIAL_ADMIN_EMAIL={email}\nINITIAL_ADMIN_PASSWORD={password}\n'


def ensure_accounts():
    for g in GROUPS:
        if subprocess.run(['getent', 'group', g], capture_output=True).returncode:
            run('groupadd', '--system', g)
    for name, (group, home, shell, extra) in USERS.items():
        if subprocess.run(['id', '-u', name], capture_output=True).returncode:
            run('useradd', '--system', '--gid', group, '--home-dir', home, '--no-create-home', '--shell', shell, name)
        if extra:
            run('usermod', '-aG', ','.join(extra), name)


def ensure_dirs():
    for path, (owner, group, mode) in DIRS.items():
        path.mkdir(parents=True, exist_ok=True)
        os.chown(path, *ids(owner, group))
        os.chmod(path, mode)
        if mode == 0o2770:
            share_databases(path, ids(owner, group)[1])


SQLITE_SUFFIXES = ('.sqlite3', '.db', '.sqlite3-journal', '.db-journal', '.sqlite3-wal', '.db-wal', '.sqlite3-shm', '.db-shm')


def share_databases(folder, gid):
    """Group read and write on the SQLite databases of a group-shared folder. SQLite created them 0640 before
    hxshared.group_writable existed, so the second service of the group could only read them (an upgrade repairs it)."""
    for f in folder.rglob('*'):
        if f.is_symlink() or not f.is_file() or not f.name.endswith(SQLITE_SUFFIXES):
            continue
        st = f.stat()
        if st.st_gid != gid:
            os.chown(f, -1, gid, follow_symlinks=False)
        if st.st_mode & 0o060 != 0o060:
            os.chmod(f, (st.st_mode | 0o060) & 0o7777)


def compile_program(opt=OPT):
    """Byte-compile the program once, as root, into root-owned __pycache__ folders that every account can read.

    The services see /opt/hxrmm read-only (ProtectSystem=strict) or run as their own accounts, so they cannot keep a
    cache there: without this, every service start and every timer run (the collector every 15 seconds) compiled its
    Python again. Python still checks each cache entry against its source file, so a changed file is never run stale.
    """
    import compileall
    old = os.umask(0o022)
    try:
        ok = compileall.compile_dir(str(opt), quiet=2, force=True)
    finally:
        os.umask(old)
    for cache in pathlib.Path(opt).rglob('__pycache__'):
        os.chmod(cache, 0o755)
        for f in cache.iterdir():
            if f.is_file() and not f.is_symlink():
                os.chmod(f, 0o644)
    return ok


def copy_program(src):
    src = pathlib.Path(src)
    OPT.mkdir(mode=0o755, exist_ok=True)
    for rel, name in MODULES.items():
        need((src / rel).is_dir(), 'release is missing ' + rel)
        dest = OPT / name
        stage = OPT / ('.' + name + '.new')
        if stage.exists():
            shutil.rmtree(stage)
        shutil.copytree(src / rel, stage, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        for p in [stage, *stage.rglob('*')]:
            os.chown(p, 0, 0, follow_symlinks=False)
            if not p.is_symlink():
                os.chmod(p, 0o755 if p.is_dir() or p.stat().st_mode & 0o111 else 0o644)
        old = OPT / ('.' + name + '.old')
        if old.exists():
            shutil.rmtree(old)
        if dest.exists():
            dest.rename(old)
        stage.rename(dest)
        if old.exists():
            shutil.rmtree(old)
    compile_program()
    write(OPT / 'VERSION', (src / 'VERSION').read_text() if (src / 'VERSION').exists() else 'development\n')
    # The cumulative release's component versions and changelog, read by Update Center and the dashboard.
    for name in ('RELEASE.json', 'CHANGELOG.md'):
        if (src / name).exists():
            write(OPT / name, (src / name).read_bytes())
    # Every service imports hxsettings; a .pth file puts /opt/hxrmm/common on the system path (works with -I).
    site_dir = pathlib.Path(site.getsitepackages()[0])   # /usr/local/lib/python3.13/dist-packages on Debian 13
    site_dir.mkdir(parents=True, exist_ok=True)
    write(site_dir / 'hxrmm.pth', str(OPT / 'common') + '\n')


def install_units_and_commands(src):
    src = pathlib.Path(src)
    for unit in sorted((src / 'packaging/systemd').iterdir()):
        write(UNITS / unit.name, unit.read_bytes())
    for tool in sorted((src / 'packaging/bin').iterdir()):
        dest = LIBEXEC / tool.name if tool.name.endswith('-snapshot') else SBIN / tool.name
        write(dest, tool.read_bytes(), mode=0o755)
    run('systemctl', 'daemon-reload')


def keygen():
    """Signing and SSH keys. Existing keys are never replaced."""
    for path in (VAR / 'command' / 'command.key', ETC / 'agent-release' / 'signing.key'):
        if not path.exists():
            tmp = path.with_name('.' + path.name + '.new')
            run('/usr/bin/openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:3072', '-out', str(tmp),
                capture_output=True)
            os.chown(tmp, 0, 0)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
    broker = VAR / 'remote' / 'id_ed25519'
    if not broker.exists():
        run('/usr/sbin/runuser', '-u', 'hxremote-native', '--', '/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '',
            '-C', 'hxrmm-remote', '-f', str(broker))
    # Secrets vault key (32 random bytes). Only the Remote broker, which runs scripts, can read it. A restore brings the
    # key back together with the vault, so it is made only when neither exists.
    vault_key = ETC / 'vault' / 'vault.key'
    if not vault_key.exists() and not (VAR / 'remote' / 'vault' / 'vault.sqlite3').exists():
        write(vault_key, secrets.token_hex(32) + '\n', 'hxremote-native', 'hxremote-native', 0o600)
    # IT documentation password vault key (HX IT DOCS 1.0). The dashboard reads it to show a password to someone whose
    # role allows it. Like the secrets vault key, it is made only when neither the key nor the store exists, so a
    # restored server keeps the key that belongs to its store.
    itdocs_key = ETC / 'itdocs' / 'itdocs.key'
    if not itdocs_key.exists() and not (VAR / 'itdocs' / 'itdocs.sqlite3').exists():
        write(itdocs_key, secrets.token_hex(32) + '\n', 'root', 'hxops-itdocs', 0o640)
    # Remote terminal: enrolled Linux agents grant the broker key short SSH leases (from this server only, and only
    # where the host's sshd already allows root key logins). Turned off by setting "enabled" to false.
    policy = ETC / 'remote' / 'trust-policy.json'
    if not policy.exists():
        pub = ' '.join(broker.with_suffix('.pub').read_text().split()[:2])
        write(policy, json.dumps({'enabled': True, 'public_key': pub}, indent=2) + '\n', 'root', 'hxremote-native', 0o640)
    # Windows shell and remote desktop through the agent: on for every enrolled Windows agent, like the Linux
    # terminal. hxremote-winshell and hxremote-windesk narrow them to listed hosts or turn them off. macOS scripts
    # through the agent (HX MACOS MANAGEMENT 1.0): on for every enrolled Mac; edit macos-scripts.json to narrow them.
    # Linux terminal, scripts and tools through the agent where the device has no SSH trust (HX LINUX AGENT CHANNEL
    # 1.0): on for every enrolled Linux agent; edit linux-agent.json to narrow them.
    for name, policy in (('windows-shell.json', {'enabled': True, 'hosts': 'all'}),
                         ('macos-scripts.json', {'enabled': True, 'hosts': 'all'}),
                         ('linux-agent.json', {'enabled': True, 'hosts': 'all'}),
                         ('windows-desktop.json', {'enabled': True, 'hosts': 'all', 'banner': True, 'files': True,
                                                   'clipboard': True})):
        if not (ETC / 'remote' / name).exists():
            write(ETC / 'remote' / name, json.dumps(policy, indent=2) + '\n')
    auth = pathlib.Path('/var/lib/hxsentinel/.ssh/authorized_keys')
    if not auth.exists():
        write(auth, '', 'hxsentinel', 'hxsentinel', 0o600)
    lock = pathlib.Path('/var/lib/hxsentinel/.ssh/registry.lock')  # shared by root tools and the receiver
    if not lock.exists():
        write(lock, '', 'hxsentinel', 'hxsentinel', 0o600)
    else:
        u, g = ids('hxsentinel', 'hxsentinel')
        os.chown(lock, u, g)
    if not (ETC / 'ops' / 'sentinel-enrollment' / 'bootstrap').exists():
        run('/usr/bin/python3', str(OPT / 'ops' / 'sentinel' / 'ctl.py'), 'export')


def ensure_npm():
    """Write the Compose file and start Nginx Proxy Manager. Its admin password is random and root-only."""
    creds = NPM / 'admin.json'
    if not creds.exists():
        c = {'email': 'admin@example.com', 'password': secrets.token_urlsafe(24)}
        write(creds, json.dumps(c, indent=2) + '\n', mode=0o600)
        write(NPM / 'npm.env', npm_env(c['email'], c['password']), mode=0o600)
    write(NPM / 'compose.yml', compose_yaml(), mode=0o600)
    run(*compose_cmd(), '-f', str(NPM / 'compose.yml'), '-p', 'hxrmm', 'up', '-d', '--pull', 'missing')


def compose_cmd():
    need(shutil.which('docker'), 'the docker command is missing (Debian 13 package docker-cli)')
    if subprocess.run(['docker', 'compose', 'version'], capture_output=True).returncode == 0:
        return ['docker', 'compose']
    need(shutil.which('docker-compose'), 'Docker Compose is not installed')
    return ['docker-compose']


def ensure_setup():
    """TLS certificate and one-time code for the setup wizard, then start it unless setup has finished."""
    if (SETUP / 'complete').exists():
        return
    if not (SETUP / 'tls.key').exists():
        name = socket.gethostname()
        run('/usr/bin/openssl', 'req', '-x509', '-newkey', 'rsa:3072', '-nodes', '-days', '14', '-subj', '/CN=' + name,
            '-addext', 'subjectAltName=DNS:' + name + ',IP:' + (primary_ip() or '127.0.0.1'),
            '-keyout', str(SETUP / 'tls.key'), '-out', str(SETUP / 'tls.crt'), capture_output=True)
        os.chmod(SETUP / 'tls.key', 0o600)
    if not (SETUP / 'code').exists():
        write(SETUP / 'code', secrets.token_urlsafe(18) + '\n', mode=0o600)
    run('systemctl', 'enable', '--now', 'hxrmm-setup.service')


def primary_ip():
    """The IPv4 address of the default route (no packets are sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(('192.0.2.1', 9))
            return s.getsockname()[0]
    except OSError:
        return None


def fingerprint():
    out = subprocess.run(['/usr/bin/openssl', 'x509', '-in', str(SETUP / 'tls.crt'), '-noout', '-fingerprint', '-sha256'],
                         capture_output=True, text=True).stdout
    return out.strip().split('=', 1)[-1]


def setup_url():
    if (SETUP / 'complete').exists():
        print('Setup has finished. Open your Ops URL to sign in.')
        return
    code = (SETUP / 'code').read_text().strip()
    print()
    print('HX RMM is installed. Finish setup in a browser on your network:')
    print()
    print(f'    https://{primary_ip() or "<this-server-ip>"}:{SETUP_PORT}/?code={code}')
    print()
    print('Your browser will warn about the certificate once. Its SHA-256 fingerprint is:')
    print('    ' + fingerprint())
    print()
    print('Show this again with:  hxrmm-setup-url')


def ensure_packages():
    """Debian packages added after the first release. install.sh installs them on a new server; on an upgrade they are
    added here. Never fatal: what needs a missing package says so on its own page."""
    missing = [pkg for pkg, module in (('python3-cryptography', 'cryptography'),)
               if subprocess.run(['/usr/bin/python3', '-I', '-c', 'import ' + module], capture_output=True).returncode]
    # wixl builds the Windows agent MSI (mass deployment through Intune and Group Policy).
    missing += [pkg for pkg, program in (('wixl', '/usr/bin/wixl'),) if not os.access(program, os.X_OK)]
    if not missing:
        return
    env = dict(os.environ, DEBIAN_FRONTEND='noninteractive')
    ok = False
    for refresh in (False, True):  # an old package list may not know the package yet: refresh it once
        try:
            if refresh:
                subprocess.run(['apt-get', 'update', '-q'], capture_output=True, env=env, timeout=600)
            ok = subprocess.run(['apt-get', 'install', '-y', '-q', '--no-install-recommends', *missing], capture_output=True,
                                env=env, timeout=900).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            ok = False
        if ok:
            break
    if not ok:
        print('Could not install ' + ', '.join(missing) + ' (browser push and the Windows agent MSI need them). Install it later with: '
              'sudo apt install ' + ' '.join(missing), flush=True)


# HX SECURITY REVIEW 1.4.0: the agent relay hub (relay_hub.py) reaches sshd on 127.0.0.2. Connections to that address may
# only log in as hxsentinel with a key and get no shell, forwarding or terminal, so a relay carries agents and nothing
# else: nobody at a relay's site can try a password or another account on this server through it.
RELAY_SSHD_FILE = pathlib.Path('/etc/ssh/sshd_config.d/hxrmm-relay.conf')
RELAY_SSHD = """# Written by the HX RMM installer. Connections from the agent relay hub (hxrelay.service) arrive on 127.0.0.2:
# only enrolled agents (hxsentinel, key login) may use them. Remove hxrelay.service before removing this file.
Match LocalAddress 127.0.0.2
    AllowUsers hxsentinel
    AuthenticationMethods publickey
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PermitRootLogin no
    AllowTcpForwarding no
    AllowAgentForwarding no
    AllowStreamLocalForwarding no
    X11Forwarding no
    PermitTTY no
"""


def ensure_relay_sshd(path=None, sshd='/usr/sbin/sshd', runner=subprocess.run):
    """Install the relay's sshd drop-in, keep it only if sshd accepts the configuration, then reload sshd.
    Returns True when the drop-in is in place (the relay hub refuses links otherwise)."""
    path = pathlib.Path(path or RELAY_SSHD_FILE)
    if not path.parent.is_dir() or not pathlib.Path(sshd).exists():
        print('sshd not found: agent relays stay unavailable until OpenSSH server is installed', flush=True)
        return False
    old = path.read_text() if path.exists() else None
    if old != RELAY_SSHD:
        write(path, RELAY_SSHD, mode=0o644)
    if runner([sshd, '-t'], capture_output=True).returncode != 0:
        if old is None:
            path.unlink(missing_ok=True)
        else:
            write(path, old, mode=0o644)
        print('sshd refused the agent relay settings; agent relays stay unavailable (check: sshd -t)', flush=True)
        return False
    if old != RELAY_SSHD:
        runner(['systemctl', 'try-reload-or-restart', 'ssh.service'], capture_output=True)
    return True


def standby():
    """True on a warm standby that has not been promoted (see src/common/hxstandby.py)."""
    try:
        return json.loads(pathlib.Path('/etc/hxrmm-standby/standby.json').read_text()).get('role') == 'standby'
    except (OSError, ValueError, AttributeError):
        return False


def load_layout():
    import importlib.util
    spec = importlib.util.spec_from_file_location('hx_layout', pathlib.Path(__file__).resolve().with_name('layout.py'))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def install(src):
    need(os.geteuid() == 0, 'run as root')
    layout = load_layout()
    # A HyperX RMM 1.x server moves to the HX RMM folders, units and commands first (nothing to do on 2.x).
    layout.migrate(services=SERVICES, log=lambda m: print(m, flush=True))
    ensure_packages()
    ensure_accounts()
    ensure_dirs()
    copy_program(src)
    install_units_and_commands(src)
    layout.link_old_commands(SBIN)
    write(SBIN / 'hxrmm-setup-url', f'#!/bin/sh\nexec /usr/bin/python3 {OPT}/installer/provision.py setup-url\n', mode=0o755)
    keygen()
    ensure_relay_sshd()
    run('/usr/bin/python3', '-I', str(OPT / 'common' / 'hxbackup.py'), 'init')   # the self-backup key, once
    # The browser push (VAPID) key, once. Update Center also makes it on first use, so a missing package is no error here.
    subprocess.run(['/usr/bin/python3', '-I', '-c', 'import sys; sys.path.insert(0, %r); import hxwebpush; hxwebpush.available() or hxwebpush.public_key()'
                    % str(OPT / 'common')], capture_output=True)
    if standby():
        # A warm standby keeps HX RMM stopped until a person promotes it (hxstandby.py); an upgrade leaves it so.
        print('This server is a warm standby: HX RMM stays stopped. Promote it with: sudo hxrmm-standby promote', flush=True)
        return
    ensure_npm()
    if (SETUP / 'complete').exists():
        # An upgrade: restart what was running so new program files take effect, and start services that are new in
        # this release (enable --now leaves running ones alone). The audit log writer comes first, so the services
        # that restart can record to it straight away.
        run('systemctl', 'enable', '--now', 'hxaudit.service')
        run('systemctl', 'try-restart', *SERVICES)
        run('systemctl', 'enable', '--now', *SERVICES)
        # New proxy locations (for example /api/v1) reach Nginx Proxy Manager with the networks already in use.
        r = subprocess.run(['/usr/bin/python3', '-I', str(OPT / 'common' / 'hxnetworks.py'), 'publish'], capture_output=True, text=True, timeout=180)
        print((r.stdout or r.stderr).strip()[-400:])
    ensure_setup()
    setup_url()


if __name__ == '__main__':
    if sys.argv[1:2] == ['install'] and len(sys.argv) == 3:
        install(sys.argv[2])
    elif sys.argv[1:] == ['setup-url']:
        setup_url()
    else:
        raise SystemExit(__doc__)
