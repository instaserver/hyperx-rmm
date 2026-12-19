"""HX RMM Proxmox: Install Agent on Proxmox VMs through the QEMU guest agent (port of HyperX Ops Proxmox 1.4.0).

Loaded by hxproxmox.py (init(px) hands over the connector module). Flow for one VM:

  check    read only: VM running, QEMU VM (not a container), guest agent enabled and answering, token rights,
           guest OS and host name, and a read-only probe inside the guest (tools present, agent already there).
  install  1. prepare: inside the guest, create the agent's own SSH identity (the private key never leaves the VM)
              and a private staging folder;
           2. register: the root helper adds that public key to the Sentinel registry on the HX RMM server, exactly like a
              bootstrap enrollment would; no shared enrollment key is ever written into the VM;
           3. upload the current signed-channel installer in pieces (guest-agent file-write), check its SHA-256,
              run it (guest-agent exec) and wait for it; the installer only finishes after the first heartbeat;
           4. link the VM to the new host in HX RMM if the VM name differs from the guest's host name.
"""
import base64, json, os, re, secrets, socket, time

px = None  # the hxproxmox module
PROVISION_SOCK = os.getenv('HXPX_PROVISION_SOCK', '/run/hxrmm-provision/provision.sock')
AGENT_HOST = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')   # the agent installers' own host name rule
CHUNK = 30000                 # bytes per file-write (base64 + form encoding stays under Proxmox's 64 KiB POST limit)
PROBE_TIMEOUT = 30
PREPARE_TIMEOUT = 90
INSTALL_TIMEOUT = 15 * 60
LINUX_TOOLS = 'python3 ssh ssh-keygen systemctl base64 openssl sha256sum'
POWERSHELL = r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'


def init(module):
    global px
    px = module


def need(ok, msg):
    px.need(ok, msg)


# ---------------------------------------------------------------------------------------------- guest scripts
LINUX_PREP = r'''export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
MODE=__MODE__; S=/root/.hx-rmm-install-__RAND__; B=/opt/hxagent
# An agent from HyperX RMM 1.x not moved yet: its installer moves the folder.
[ ! -e "$B" ] && [ ! -L "$B" ] && [ -d /opt/hyperx-agent ] && [ ! -L /opt/hyperx-agent ] && B=/opt/hyperx-agent
say(){ printf 'HXPREP %s\n' "$1"; }
missing=; for c in __TOOLS__; do command -v "$c" >/dev/null 2>&1 || missing="$missing $c"; done
host=$(hostname -s 2>/dev/null | tr '[:lower:]' '[:upper:]' | tr -cd 'A-Z0-9-' | cut -c1-64)
os=$( (. /etc/os-release 2>/dev/null; printf '%s' "$ID") | tr -cd 'a-z0-9._-' | cut -c1-32)
[ -L "$B" ] && { say '{"error":"/opt/hxagent is a symbolic link"}'; exit 0; }
sentinel=0; [ -e /etc/hxsentinel-agent ] && sentinel=1
state=none; [ -f "$B/id_ed25519" ] && state=identity
timer=0; systemctl is-enabled --quiet hxagent-heartbeat.timer 2>/dev/null && timer=1
if [ "$MODE" = prepare ] && [ -z "$missing" ] && [ $sentinel = 0 ]; then
  umask 077
  install -d -m 0700 "$B" || { say '{"error":"cannot create /opt/hxagent"}'; exit 0; }
  rm -f "$B/bootstrap"
  [ -f "$B/id_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -f "$B/id_ed25519" </dev/null >/dev/null || { say '{"error":"ssh-keygen failed"}'; exit 0; }
  chmod 600 "$B/id_ed25519"
  rm -rf "$S"; mkdir -m 0700 "$S" || { say '{"error":"cannot create the staging folder"}'; exit 0; }
fi
pub=; [ -f "$B/id_ed25519" ] && pub=$(ssh-keygen -y -f "$B/id_ed25519" 2>/dev/null | awk '{print $1" "$2}' | tr -cd 'A-Za-z0-9+/= -')
apt=0; command -v apt-get >/dev/null 2>&1 && apt=1
say "{\"host\":\"$host\",\"os\":\"$os\",\"missing\":\"${missing# }\",\"state\":\"$state\",\"timer\":$timer,\"sentinel\":$sentinel,\"apt\":$apt,\"pub\":\"$pub\"}"
'''

LINUX_RUN = r'''export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
S=/root/.hx-rmm-install-__RAND__
cd "$S" || { echo 'Staging folder missing'; exit 90; }
cat part-* > Install-HXAgent.sh
echo '__SHA__  Install-HXAgent.sh' | sha256sum -c --quiet - || { echo 'Installer checksum mismatch; not run'; cd /; rm -rf "$S"; exit 91; }
bash Install-HXAgent.sh 2>&1; rc=$?
cd /; rm -rf "$S"; exit $rc
'''

LINUX_CLEAN = 'rm -rf /root/.hx-rmm-install-__RAND__\n'

WINDOWS_PREP = r'''$ErrorActionPreference='Stop'
$mode='__MODE__';$stage=Join-Path $env:ProgramData 'HXRMMInstall-__RAND__';$base=Join-Path $env:ProgramData 'HXAgent';$legacy=Join-Path $env:ProgramData 'HyperXAgent'
$keygen="$env:WINDIR\System32\OpenSSH\ssh-keygen.exe";$missing=@()
foreach($f in @('ssh.exe','ssh-keygen.exe')){if(-not(Test-Path "$env:WINDIR\System32\OpenSSH\$f")){$missing+=$f}}
$sentinel=[int]((Test-Path (Join-Path $env:ProgramData 'HyperXSentinel')) -or [bool](Get-ScheduledTask -TaskName 'HyperX Sentinel Heartbeat' -ErrorAction SilentlyContinue))
$timer=[int]([bool](Get-ScheduledTask -TaskName 'HX Agent Heartbeat' -ErrorAction SilentlyContinue) -or [bool](Get-ScheduledTask -TaskName 'HyperX Agent Heartbeat' -ErrorAction SilentlyContinue))
$state=if((Test-Path "$base\id_ed25519") -or (Test-Path "$legacy\id_ed25519")){'identity'}else{'none'}   # HyperXAgent: an agent from HyperX RMM 1.x
function Lock($p){$acl=Get-Acl -LiteralPath $p;$acl.SetAccessRuleProtection($true,$false);foreach($r in @($acl.Access)){[void]$acl.RemoveAccessRuleSpecific($r)}
 foreach($sid in @('S-1-5-18','S-1-5-32-544')){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))};Set-Acl -LiteralPath $p -AclObject $acl}
try{
 if($mode -eq 'prepare' -and -not $missing -and -not $sentinel){
  if(-not(Test-Path $base)){New-Item -ItemType Directory -Path $base | Out-Null}
  if((Get-Item $base -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'The agent folder is a reparse point'}
  Lock $base
  Remove-Item "$base\bootstrap","$base\bootstrap.next" -Force -ErrorAction SilentlyContinue
  if(-not(Test-Path "$base\id_ed25519")){$p=Start-Process -FilePath $keygen -ArgumentList ('-q -t ed25519 -N "" -f "'+$base+'\id_ed25519"') -NoNewWindow -Wait -PassThru;if($p.ExitCode -ne 0 -or -not(Test-Path "$base\id_ed25519")){throw 'ssh-keygen failed'}}
  & icacls.exe "$base\id_ed25519" /inheritance:r /grant:r '*S-1-5-18:F' | Out-Null
  & icacls.exe "$base\id_ed25519" /setowner '*S-1-5-18' | Out-Null
  if(Test-Path $stage){Remove-Item -LiteralPath $stage -Recurse -Force}
  New-Item -ItemType Directory -Path $stage | Out-Null;Lock $stage
 }
 $pub='';if(Test-Path "$base\id_ed25519"){$pub=((((& $keygen -y -f "$base\id_ed25519") -join ' ').Trim() -split '\s+')[0..1]) -join ' '}
 $o=[ordered]@{host=$env:COMPUTERNAME.ToUpperInvariant();os='windows';missing=($missing -join ' ');state=$state;timer=$timer;sentinel=$sentinel;apt=0;pub=$pub}
 'HXPREP '+($o|ConvertTo-Json -Compress)
}catch{'HXPREP '+(@{error=[string]$_.Exception.Message}|ConvertTo-Json -Compress)}
'''

WINDOWS_RUN = r'''$ErrorActionPreference='Stop';$stage=Join-Path $env:ProgramData 'HXRMMInstall-__RAND__';$rc=1
try{
 $out=Join-Path $stage 'Install-HXAgent.ps1'
 $fs=[IO.File]::Create($out);try{foreach($p in (Get-ChildItem -LiteralPath $stage -Filter 'part-*' | Sort-Object Name)){$b=[IO.File]::ReadAllBytes($p.FullName);$fs.Write($b,0,$b.Length)}}finally{$fs.Close()}
 if((Get-FileHash -Algorithm SHA256 -LiteralPath $out).Hash.ToLowerInvariant() -ne '__SHA__'){'Installer checksum mismatch; not run';$rc=91}
 else{& "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $out 2>&1 | ForEach-Object {"$_"};$rc=$LASTEXITCODE}
}catch{"$($_.Exception.Message)"}finally{Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue}
exit $rc
'''

WINDOWS_CLEAN = "Remove-Item -LiteralPath (Join-Path $env:ProgramData 'HXRMMInstall-__RAND__') -Recurse -Force -ErrorAction SilentlyContinue\n"


def fill(script, **kw):
    for k, v in kw.items():
        script = script.replace('__%s__' % k, str(v))
    need('__MODE__' not in script and '__RAND__' not in script and '__SHA__' not in script, 'Internal error: script not filled in')
    return script


def command(kind, script):
    """guest-exec arguments for a script. Linux: bash reads the script on stdin. Windows: -EncodedCommand."""
    if kind == 'linux':
        return [('command', '/bin/bash'), ('command', '-s'), ('input-data', script)]
    enc = base64.b64encode(script.encode('utf-16-le')).decode()
    return [('command', POWERSHELL), ('command', '-NoProfile'), ('command', '-NonInteractive'), ('command', '-ExecutionPolicy'),
            ('command', 'Bypass'), ('command', '-EncodedCommand'), ('command', enc)]


# ---------------------------------------------------------------------------------------------- guest agent calls
def base(vm):
    return '/nodes/%s/qemu/%d/agent' % (px.q(vm['node']), vm['vmid'])


def agent_result(x):
    return x.get('result') if isinstance(x, dict) and 'result' in x else x


def gexec(c, vm, kind, script, timeout, job=None, step=None):
    """Run a script in the guest and wait for it. Returns (exit code, output)."""
    pve = px.PVE(c, timeout=30)
    r = pve.call('POST', base(vm) + '/exec', command(kind, script))
    pid = (r or {}).get('pid') if isinstance(r, dict) else None
    need(isinstance(pid, int), 'The guest agent did not start the command')
    end = time.monotonic() + timeout
    every = 1.0
    while time.monotonic() < end:
        time.sleep(every)
        every = min(3.0, every + 0.5)
        st = pve.call('GET', base(vm) + '/exec-status?pid=%d' % pid)
        if isinstance(st, dict) and st.get('exited') in (1, True):
            out = str(st.get('out-data') or '') + str(st.get('err-data') or '')
            code = st.get('exitcode') if isinstance(st.get('exitcode'), int) else (1 if st.get('signal') else 0)
            return code, out
        if job is not None and step:
            job['detail'] = '%s (%d s)' % (step, timeout - int(end - time.monotonic()))
    raise px.Error('The command in the guest did not finish within %d minutes' % max(1, timeout // 60))


def prep_result(out):
    for line in reversed(out.splitlines()):
        if line.startswith('HXPREP '):
            try:
                d = json.loads(line[7:])
            except ValueError:
                break
            if isinstance(d, dict):
                return d
    raise px.Error('Unexpected answer from the guest: %s' % px.clean(out.strip()[-200:] or 'no output', 200))


def os_info(c, vm):
    info = agent_result(px.PVE(c).call('GET', base(vm) + '/get-osinfo')) or {}
    host = agent_result(px.PVE(c).call('GET', base(vm) + '/get-host-name')) or {}
    oid = px.clean(info.get('id', ''), 32).lower()
    kind = 'windows' if oid == 'mswindows' or 'windows' in px.clean(info.get('name', ''), 80).lower() else 'linux'
    name = px.clean(info.get('pretty-name') or info.get('name') or oid or 'unknown', 80)
    hn = px.clean(host.get('host-name', ''), 64).split('.')[0].upper()
    return kind, name, hn


def pve_major(c):
    with px.LOCK:
        hit = GUEST_CACHE.get('version')
        if hit and time.time() - hit[0] < 3600:
            return hit[1]
    try:
        v = str((px.PVE(c).call('GET', '/version') or {}).get('version', ''))
        major = int(v.split('.')[0])
    except (px.Error, ValueError):
        major = 9
    with px.LOCK:
        GUEST_CACHE['version'] = (time.time(), major)
    return major


GUEST_CACHE = {}


def exec_priv(c):
    return 'VM.Monitor' if pve_major(c) < 9 else 'VM.GuestAgent.Unrestricted'


def rights_ok(c, vmid, force=False):
    perms = px.my_permissions(c, force)
    return px.has(perms, '/vms/%d' % vmid, exec_priv(c))


def rights_commands(c, token_id=None):
    """Install Agent is part of the one HX RMM role; an older role only needs updating."""
    cmds = px.pve_commands(pve_major(c), token_id or c.get('token_id'))
    return dict(give=cmds['update'], privilege=exec_priv(c), role=cmds['role'])


def provision(d, timeout=60):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(PROVISION_SOCK)
            s.sendall(json.dumps(d).encode() + b'\n')
            with s.makefile('rb') as f:
                r = json.loads(f.readline(8 * 1024 * 1024))
    except (OSError, ValueError):
        raise px.Error('The provisioning helper is not running (hxproxmox-provision.service)')
    need(isinstance(r, dict), 'Unexpected answer from the provisioning helper')
    if r.get('error'):
        raise px.Error(r['error'])
    return r


# ---------------------------------------------------------------------------------------------- the VM list
def targets(c, rows, matched, agents):
    """Proxmox VMs and containers that no HX RMM agent belongs to (All Devices: VMs without the agent)."""
    owned = {vm['vmid'] for h, (vm, how) in matched.items() if vm and (h in agents or how == 'manual')}
    hidden = set(c.get('install_hidden') or [])
    with px.LOCK:
        jobs = {}
        for j in px.JOBS.values():
            if j.get('kind') == 'install' and (j['state'] == 'running' or time.time() - (j['ended'] or 0) < 900):
                if j.get('vmid') not in jobs or j['started'] > jobs[j['vmid']]['started']:
                    jobs[j['vmid']] = dict(j)
    out = []
    for r in sorted(rows, key=lambda r: r['vmid']):
        if r['template'] or (r['vmid'] in owned and r['vmid'] not in jobs):
            continue
        n = px.norm(r['name'])
        if n in agents and r['vmid'] not in jobs:
            continue
        out.append(dict(vmid=r['vmid'], name=r['name'], node=r['node'], type=r['type'], status=r['status'], lock=r['lock'],
                        hidden=r['vmid'] in hidden, job=jobs.get(r['vmid'])))
    return out


def summary(c, rows, matched, agents):
    t = targets(c, rows, matched, agents)
    try:
        perms = px.my_permissions(c)
        allowed = px.has(perms, '/vms', exec_priv(c)) or any(px.has(perms, '/vms/%d' % x['vmid'], exec_priv(c)) for x in t)
    except px.Error:
        allowed = None
    return dict(vms=t, rights=allowed, privilege=exec_priv(c))


# ---------------------------------------------------------------------------------------------- check and install
def find(c, vmid):
    need(isinstance(vmid, int) and not isinstance(vmid, bool) and 0 < vmid < 1000000000, 'Invalid VM ID')
    vm = next((r for r in px.inventory(True) or [] if r['vmid'] == vmid), None)
    need(vm is not None, 'VM %d not found in Proxmox' % vmid)
    return vm


def check(vmid, actor='', probe=True):
    """Everything that can be known before installing; read only. Returns problems (each with a fix) or ok."""
    c = px.load()
    need(px.configured(c), 'Connect Proxmox first')
    vm = find(c, vmid)
    out = dict(vmid=vm['vmid'], name=vm['name'], node=vm['node'], type=vm['type'], status=vm['status'], ok=False, problems=[],
               rights=rights_commands(c))
    def problem(text, fix=None, code=None):
        out['problems'].append(dict(text=text, fix=fix, code=code))
        return out
    if vm['type'] == 'lxc':
        return problem('This is a container (LXC). Proxmox has no API to run commands inside containers, so HX RMM cannot install the agent here.',
                       'Install it from the node: pct enter %d, then run the usual Linux installer.' % vm['vmid'], 'lxc')
    if vm['template']:
        return problem('This is a template.', None, 'template')
    if vm['status'] != 'running':
        return problem('The VM is %s.' % vm['status'], 'Start it in Proxmox, wait until it has booted, then try again.', 'stopped')
    if vm['lock']:
        return problem('Proxmox is busy with this VM (%s).' % vm['lock'], 'Try again when it finishes.', 'locked')
    if not rights_ok(c, vm['vmid'], force=True):
        return problem('The Proxmox token may not run commands in VMs (%s is missing).' % exec_priv(c),
                       'Update the HX RMM role with the command below (Proxmox node › Shell), then try again.', 'rights')
    cfg = px.PVE(c).call('GET', '/nodes/%s/qemu/%d/config' % (px.q(vm['node']), vm['vmid']))
    agent_opt = str((cfg or {}).get('agent', '0')) if isinstance(cfg, dict) else '0'
    if not re.match(r'(1|enabled=1|enabled=yes|enabled=on)\b', agent_opt):
        return problem('The QEMU guest agent is turned off for this VM in Proxmox.',
                       'In Proxmox: VM %d › Options › QEMU Guest Agent › Use QEMU Guest Agent. Install qemu-guest-agent in the guest '
                       '(Linux: apt install qemu-guest-agent; Windows: VirtIO guest tools), then shut the VM down and start it again.' % vm['vmid'], 'agent_off')
    try:
        px.PVE(c, timeout=15).call('POST', base(vm) + '/ping', {})
    except px.Error as e:
        return problem('The QEMU guest agent in the VM does not answer (%s).' % str(e).replace('Proxmox: ', ''),
                       'Install and start qemu-guest-agent in the guest (Linux: apt install qemu-guest-agent && systemctl start qemu-guest-agent; '
                       'Windows: VirtIO guest tools).', 'agent_down')
    kind, osname, host = os_info(c, vm)
    out.update(kind=kind, os=osname, host=host)
    if not AGENT_HOST.fullmatch(host or ''):
        return problem('The guest’s host name (%s) cannot be used as an agent name.' % (host or 'unknown'),
                       'Give the computer a name of letters, digits and dashes (for example %s), restart it, then try again.' % (re.sub(r'[^A-Z0-9-]', '', (vm['name'] or 'APP01').upper())[:30] or 'APP01'), 'hostname')
    if not probe:
        out['ok'] = True
        return out
    code, text = gexec(c, vm, kind, fill(LINUX_PREP if kind == 'linux' else WINDOWS_PREP, MODE='probe', RAND='0' * 16, TOOLS=LINUX_TOOLS), PROBE_TIMEOUT)
    p = prep_result(text)
    if p.get('error'):
        return problem('The check inside the guest failed: %s' % px.clean(p['error'], 160))
    out.update(state=p.get('state'), timer=bool(p.get('timer')), os_id=p.get('os'))
    if p.get('missing'):
        fix = ('apt install %s' % p['missing'].replace('ssh-keygen', '').replace('ssh', 'openssh-client').replace('sha256sum', 'coreutils')) if kind == 'linux' else \
              'Add the Windows feature "OpenSSH Client" (Settings › Optional features), then try again.'
        return problem('The guest is missing %s.' % p['missing'], fix, 'tools')
    if kind == 'linux' and not p.get('apt'):
        return problem('The guest is not Debian or Ubuntu (no apt-get). The HX Agent for Linux supports Debian and Ubuntu.', None, 'distro')
    if p.get('sentinel'):
        return problem('An old HX Sentinel agent is installed in this guest. It must be migrated, not installed over.', None, 'sentinel')
    agents = px.known_agents()
    if host in agents and p.get('timer'):
        out.update(ok=True, already=True)
        return out
    out['ok'] = True
    return out


def install(vmid, actor, job=None):
    c = px.load()
    pre = check(vmid, actor)
    if not pre['ok']:
        raise px.Error(pre['problems'][0]['text'] + ((' ' + pre['problems'][0]['fix']) if pre['problems'][0].get('fix') else ''))
    vm = find(c, vmid)
    kind, host = pre['kind'], pre['host']
    px.vm_lock(vm)
    rand = secrets.token_hex(8)
    staged = False
    def step(n, text):
        if job is not None:
            job.update(step=n, steps=5, detail=text, host=host, os=pre.get('os'), platform=kind)
    try:
        if job is not None:
            job.update(vmid=vm['vmid'], node=vm['node'], snapshot=host)
        px.log('Install agent start vm=%d node=%s host=%s kind=%s actor=%s' % (vm['vmid'], vm['node'], host, kind, px.clean(actor, 64)))
        if pre.get('already'):
            step(5, 'Already installed; linking the VM')
            link_vm(c, host, vm)
            if job is not None:
                job['detail'] = 'The agent was already installed as %s; the VM is now linked to it' % host
            return dict(vmid=vm['vmid'], host=host, state='linked')
        step(1, 'Creating the agent identity in the VM')
        code, text = gexec(c, vm, kind, fill(LINUX_PREP if kind == 'linux' else WINDOWS_PREP, MODE='prepare', RAND=rand, TOOLS=LINUX_TOOLS), PREPARE_TIMEOUT)
        p = prep_result(text)
        need(not p.get('error'), 'Preparing the guest failed: %s' % px.clean(p.get('error', ''), 160))
        need(p.get('host') == host, 'The guest’s host name changed during the install (%s); try again' % px.clean(p.get('host'), 64))
        need(p.get('pub'), 'The guest did not create an agent identity')
        staged = True
        step(2, 'Registering %s on the HX RMM server' % host)
        reg = provision({'action': 'register', 'host': host, 'kind': kind, 'public_key': p['pub'], 'vmid': vm['vmid'], 'actor': actor})
        if reg.get('state') == 'already' and p.get('timer'):
            step(5, 'Already installed; linking the VM')
            link_vm(c, host, vm)
            return dict(vmid=vm['vmid'], host=host, state='linked')
        step(3, 'Copying the installer into the VM')
        inst = provision({'action': 'installer', 'kind': kind})
        raw = inst['text'].encode()
        pve = px.PVE(c, timeout=30)
        sep = '/' if kind == 'linux' else '\\'
        folder = '/root/.hx-rmm-install-%s' % rand if kind == 'linux' else 'C:\\ProgramData\\HXRMMInstall-%s' % rand
        parts = [raw[i:i + CHUNK] for i in range(0, len(raw), CHUNK)]
        need(len(parts) <= 99, 'Installer too large')
        for i, part in enumerate(parts):
            pve.call('POST', base(vm) + '/file-write', {'file': '%s%spart-%02d' % (folder, sep, i), 'content': base64.b64encode(part).decode(), 'encode': 0})
            if job is not None:
                job.update(detail='Copying the installer into the VM (%d of %d)' % (i + 1, len(parts)))
        step(4, 'Running the HX Agent %s installer' % (inst.get('version') or ''))
        code, text = gexec(c, vm, kind, fill(LINUX_RUN if kind == 'linux' else WINDOWS_RUN, RAND=rand, SHA=inst['sha256']), INSTALL_TIMEOUT, job, 'Running the installer; waiting for the first heartbeat')
        staged = False
        tail = [l for l in (text or '').splitlines() if l.strip()][-6:]
        if job is not None:
            job['output'] = [px.clean(l, 200) for l in tail]
        need(code == 0, 'The installer stopped (exit %s): %s' % (code, px.clean(' | '.join(tail[-3:]) or 'no output', 300)))
        step(5, 'Linking the VM to %s' % host)
        link_vm(c, host, vm)
        px.log('Install agent done vm=%d host=%s kind=%s' % (vm['vmid'], host, kind))
        if job is not None:
            job['detail'] = 'Installed as %s. First heartbeat accepted; it shows in All Devices within a minute.' % host
        return dict(vmid=vm['vmid'], host=host, state='installed')
    finally:
        if staged:
            try:
                gexec(c, vm, kind, fill(LINUX_CLEAN if kind == 'linux' else WINDOWS_CLEAN, RAND=rand), 30)
            except px.Error:
                pass
        px.vm_unlock(vm)
        with px.LOCK:
            px.CACHE['at'] = 0


def link_vm(c, host, vm):
    """HX RMM finds a VM by name. When the guest's host name differs from the VM name, remember the link."""
    if px.norm(vm['name']) == host:
        return
    c = px.load()
    c.setdefault('overrides', {})[host] = vm['vmid']
    px.save(c)
    px.log('Proxmox link host=%s vmid=%d actor=Install Agent' % (host, vm['vmid']))


def hide(vmid, hidden):
    c = px.load()
    need(isinstance(vmid, int) and not isinstance(vmid, bool) and 0 < vmid < 1000000000, 'Invalid VM ID')
    need(isinstance(hidden, bool), 'Invalid value')
    h = set(c.get('install_hidden') or [])
    (h.add if hidden else h.discard)(vmid)
    c['install_hidden'] = sorted(h)[:2000]
    px.save(c)
    return dict(ok=True)


def handle(d, actor):
    """Requests arrive as {'action': 'snapshot', 'guest': 'check'|'install'|'hide'|'rights', ...}: the Ops relay passes
    the 'snapshot' action unchanged."""
    g = d.get('guest')
    vmid = d.get('vmid')
    if g == 'check':
        return check(vmid, actor)
    if g == 'install':
        c = px.load()
        need(px.configured(c), 'Connect Proxmox first')
        find(c, vmid)
        with px.LOCK:
            need(not any(j.get('kind') == 'install' and j.get('vmid') == vmid and j['state'] == 'running' for j in px.JOBS.values()),
                 'An install on VM %s is already running' % vmid)
        j = px.start_job('install', lambda v, a, job: install(v, a, job=job), vmid, actor)
        with px.LOCK:
            px.JOBS[j['id']].update(vmid=vmid)
        j['vmid'] = vmid
        return j
    if g == 'hide':
        return hide(vmid, d.get('hidden'))
    if g == 'rights':
        c = px.load()
        need(px.configured(c), 'Connect Proxmox first')
        return rights_commands(c)
    raise px.Error('Unknown request')
