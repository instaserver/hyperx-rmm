"""HyperX RMM Custom Patching Actions 1.0.0: workflows that wrap a device's restart in Patch Center.

An action has a name, the devices it covers (one action per device) and two step lists: Before restart and After
restart. Patch Center runs it around every restart of those devices: after an install that needs a restart, a
scheduled ring restart, Restart… on the Hosts tab, or Test run.

Gates
  * Before restart: steps run in order. The first failure stops the list and the device is NOT restarted. If at
    least one step had already passed (something may have been stopped), the After restart steps still run, so what
    was stopped is started again.
  * After restart: every step runs, even after a failure, so later "start again" steps still happen. Any failure
    marks the run failed and sends the notification (hxnotify: e-mail and Teams from /etc/hyperx-rmm/notify.json).

Steps come from a fixed list; the browser never sends a command. Step scripts that touch a device (run a saved
script, start or stop a service, check a mount) run through the Remote broker's Script Library on its local action
socket, over the same audited paths as any library run (Linux: managed SSH trust; Windows: agent PowerShell), and
appear in the library's run history and the session audit with the operator "Patch Center".

State carried between steps: a "stop service" step records whether the service was running; the matching "start
service" step after the restart starts it only if it was (unless set to always start).
"""
import json, re, socket, time
import hxsettings as HXS

VERSION = '1.0.0'
BROKER_SOCKET = '/run/hyperx-remote/actions.sock'
MAX_ACTIONS = 50; MAX_STEPS = 12; MAX_DEVICES = 200; OUTPUT = 8 * 1024; POLL = 10
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._()&+-]{0,59}\Z')
HOST = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
ID = re.compile(r'[0-9a-f]{16}\Z')
ADDR = re.compile(r'(?=.{1,253}\Z)[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*\Z')
SERVICE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.@-]{0,95}\Z')
# The agent and its SSH path must stay up, or the action could never report back.
SERVICE_DENY = re.compile(r'(?i)ssh|hyperx|hxagent')
MOUNT = re.compile(r'/(?:[A-Za-z0-9._@+-]+/?){0,32}\Z')
# type: (label, default time limit in minutes, maximum, platforms or None for both)
TYPES = {
    'script': ('Run a saved script', 10, 60, None),
    'wait_device': ('Wait for device', 5, 60, None),
    'tcp_port': ('Wait for a TCP port', 5, 60, None),
    'mount': ('Check a mount', 5, 60, ('linux',)),
    'service': ('Start or stop a service', 5, 30, None),
    'pause': ('Pause', 0, 0, None),
    'portainer_stop': ('Stop Portainer stacks', 5, 30, None),
    'portainer_start': ('Start Portainer stacks', 10, 30, None),
    'docker_stop': ('Stop Docker containers', 5, 30, ('linux',)),
    'docker_start': ('Start Docker containers', 10, 30, ('linux',)),
}
NO_DEVICE = ('pause', 'portainer_stop', 'portainer_start')
CONTAINER = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z')
STACK = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}\Z')
MAX_TARGETS = 30
PHASES = ('before', 'after')


class Invalid(ValueError): pass


def need(ok, msg):
    if not ok: raise Invalid(msg)


# ---------------------------------------------------------------------------------------------- broker socket
class BrokerError(RuntimeError): pass


def broker(req, timeout, path=None):
    """One request to the Remote broker's action socket; the answer dict. Raises BrokerError."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout); s.connect(path or BROKER_SOCKET)
        s.sendall(json.dumps(req).encode() + b'\n'); buf = b''
        while not buf.endswith(b'\n'):
            b = s.recv(65536)
            if not b: raise BrokerError('The Remote service closed the connection')
            buf += b
            if len(buf) > 1024 * 1024: raise BrokerError('Invalid answer from the Remote service')
        d = json.loads(buf)
        if not isinstance(d, dict): raise BrokerError('Invalid answer from the Remote service')
        if 'error' in d: raise BrokerError(str(d['error'])[:300])
        return d
    except socket.timeout: raise BrokerError('No answer from the Remote service in time') from None
    except (FileNotFoundError, ConnectionRefusedError): raise BrokerError('The Remote service (hxremote-native) is not running') from None
    except (OSError, ValueError) as e:
        if isinstance(e, BrokerError): raise
        raise BrokerError('Remote service unavailable: ' + type(e).__name__) from None
    finally: s.close()


def library_scripts(path=None):
    """{id: {name, shell}} from the Script Library, or None when the Remote service cannot be reached."""
    try: return {x['id']: dict(name=x['name'], shell=x['shell']) for x in broker({'op': 'scripts'}, 5, path)['scripts']}
    except (BrokerError, KeyError, TypeError): return None


# ---------------------------------------------------------------------------------------------- validation
def _minutes(v, lo, hi, what):
    need(type(v) is int and lo <= v <= hi, f'{what} must be {lo}–{hi} minutes'); return v


def clean_step(d, devices, kinds, scripts, portainer=None, docker=None):
    """One step from the editor, checked against the enrolled devices, the Script Library and the integrations.
    portainer: the stored Portainer inventory (None when not connected); docker: {host: info} of Docker hosts."""
    need(isinstance(d, dict), 'Invalid step')
    t = d.get('type'); need(t in TYPES, 'Unknown step type'); label, default, hi, only = TYPES[t]
    dev = d.get('device', '')
    need(dev == '' or isinstance(dev, str) and HOST.fullmatch(dev), f'{label}: invalid device')
    if dev: need(dev in kinds, f'{label}: {dev} is not an enrolled agent')
    # "This device" means every device the action covers, so every one of them must fit.
    targets = [dev] if dev else devices
    tkinds = {kinds.get(h) for h in targets}
    if t in NO_DEVICE: dev = ''; targets = []; tkinds = set()
    if only: need(tkinds <= set(only), f'{label}: only for {", ".join(k.capitalize() for k in only)} devices' + ('' if dev else ' (this action covers other devices too)'))
    out = dict(type=t, device=dev)
    if t != 'pause': out['timeout'] = _minutes(d.get('timeout', default), 1, hi, f'{label}: time limit')
    if t == 'script':
        sid = d.get('script'); need(isinstance(sid, str) and ID.fullmatch(sid), 'Run a saved script: choose a script')
        need(scripts is not None, 'Run a saved script: the Script Library cannot be reached right now (is the Remote service running?)')
        need(sid in scripts, 'Run a saved script: that script no longer exists in the Script Library')
        shell = scripts[sid]['shell']; want = 'linux' if shell == 'bash' else 'windows'
        need(tkinds == {want}, f'Run a saved script: "{scripts[sid]["name"]}" is a {"Bash" if shell == "bash" else "PowerShell"} script; it needs {want.capitalize()} devices only')
        out['script'] = sid; out['script_name'] = scripts[sid]['name']
    elif t == 'tcp_port':
        a = d.get('address', ''); need(a == '' or isinstance(a, str) and ADDR.fullmatch(a), 'Wait for a TCP port: invalid address')
        p = d.get('port'); need(type(p) is int and 1 <= p <= 65535, 'Wait for a TCP port: port must be 1–65535')
        out.update(address=a.lower(), port=p)
    elif t == 'mount':
        p = d.get('path'); need(isinstance(p, str) and MOUNT.fullmatch(p) and p != '/' and '/../' not in p + '/' and '/./' not in p + '/', 'Check a mount: path must be an absolute path such as /mnt/media')
        srv = d.get('server', ''); need(srv == '' or isinstance(srv, str) and ADDR.fullmatch(srv), 'Check a mount: invalid server')
        out.update(path=p.rstrip('/'), server=srv.lower())
    elif t == 'service':
        n = d.get('name'); need(isinstance(n, str) and SERVICE.fullmatch(n), 'Start or stop a service: invalid service name')
        need(not SERVICE_DENY.search(n), 'Start or stop a service: SSH and the HyperX agent cannot be stopped by an action')
        op = d.get('op'); need(op in ('start', 'stop'), 'Start or stop a service: choose start or stop')
        out.update(name=n, op=op)
        if op == 'start': out['only_if_was_running'] = d.get('only_if_was_running', True) is not False
    elif t == 'pause':
        out['minutes'] = _minutes(d.get('minutes'), 1, 60, 'Pause'); out['device'] = ''
    elif t in ('portainer_stop', 'portainer_start'):
        need(portainer is not None, f'{label}: connect Portainer first (Integrations › Portainer)')
        env = d.get('environment'); envs = {e['id']: e for e in portainer.get('environments') or []}
        need(type(env) is int and env in envs, f'{label}: choose a Portainer environment')
        st = d.get('stacks'); known = {x['name'] for x in portainer.get('stacks') or [] if x['environment'] == env}
        need(isinstance(st, list) and 1 <= len(st) <= MAX_TARGETS and all(isinstance(x, str) and STACK.fullmatch(x) for x in st) and len(set(st)) == len(st), f'{label}: choose at least one stack')
        missing = [x for x in st if x not in known]
        need(not missing, f'{label}: {", ".join(missing[:3])} not found in {envs[env]["name"]} (refresh Portainer on the Integrations page)')
        out.update(device='', environment=env, env_name=envs[env]['name'], stacks=st)
        if t == 'portainer_start': out['only_if_was_running'] = d.get('only_if_was_running', True) is not False
    elif t in ('docker_stop', 'docker_start'):
        hosts = docker or {}
        bad = [h for h in targets if h not in hosts]
        need(not bad, f'{label}: {", ".join(bad[:3])} is not a Docker host (add it on the Integrations page)' + ('' if dev else '; or choose the Docker host instead of "this device"'))
        cs = d.get('containers') or []; ps = d.get('projects') or []
        need(isinstance(cs, list) and isinstance(ps, list) and all(isinstance(x, str) and CONTAINER.fullmatch(x) for x in cs + ps), f'{label}: invalid container or project name')
        need(1 <= len(cs) + len(ps) <= MAX_TARGETS and len(set(cs)) == len(cs) and len(set(ps)) == len(ps), f'{label}: choose at least one container or Compose project')
        out.update(containers=cs, projects=ps)
        if t == 'docker_start': out['only_if_was_running'] = d.get('only_if_was_running', True) is not False
    return out


def clean_action(d, enrolled, scripts, portainer=None, docker=None):
    """The whole action from the editor. enrolled: {host: kind}; scripts: library_scripts() (None if unreachable);
    portainer, docker: see clean_step."""
    need(isinstance(d, dict), 'Invalid action')
    name = d.get('name'); need(isinstance(name, str) and NAME.fullmatch(name.strip()), 'Name: 1–60 letters, digits, spaces and . _ ( ) & + -')
    devices = d.get('devices')
    need(isinstance(devices, list) and len(devices) <= MAX_DEVICES and all(isinstance(h, str) and HOST.fullmatch(h) for h in devices) and len(set(devices)) == len(devices), 'Invalid device list')
    need(devices, 'Pick at least one device')
    for h in devices: need(enrolled.get(h) in ('windows', 'linux'), f'{h} is not an enrolled Windows or Linux agent')
    out = dict(name=name.strip(), devices=sorted(devices))
    for ph in PHASES:
        steps = d.get(ph, [])
        need(isinstance(steps, list) and len(steps) <= MAX_STEPS, f'At most {MAX_STEPS} steps before and after the restart')
        out[ph] = [clean_step(s, devices, enrolled, scripts, portainer, docker) for s in steps]
    need(out['before'] or out['after'], 'Add at least one step')
    return out


# ---------------------------------------------------------------------------------------------- descriptions
def describe(s):
    dev = s.get('device') or 'this device'
    t = s['type']
    if t == 'script': return f'Run "{s.get("script_name") or "script"}" on {dev}'
    if t == 'wait_device': return f'Wait for {dev} to report'
    if t == 'tcp_port': return f'Wait for {s["address"] or dev}:{s["port"]}'
    if t == 'mount': return f'Check mount {s["path"]} on {dev}' + (f' (from {s["server"]})' if s.get('server') else '')
    if t == 'service': return f'{s["op"].capitalize()} service {s["name"]} on {dev}' + (' (if it was running)' if s.get('op') == 'start' and s.get('only_if_was_running') else '')
    if t == 'pause': return f'Pause {s["minutes"]} min'
    if t.startswith('portainer_'):
        return f'{"Start" if t.endswith("start") else "Stop"} Portainer stacks {", ".join(s["stacks"])} on {s.get("env_name") or "Portainer"}' + (' (those that were running)' if s.get('only_if_was_running') else '')
    if t.startswith('docker_'):
        what = ', '.join(s.get('containers', []) + [p + ' (Compose)' for p in s.get('projects', [])])
        return f'{"Start" if t.endswith("start") else "Stop"} Docker {what} on {dev}' + (' (those that were running)' if s.get('only_if_was_running') else '')
    return t


def plan(action, host):
    """The steps of one run, with their device resolved, ready for the run history."""
    out = []
    for ph in PHASES:
        for i, s in enumerate(action[ph]):
            x = dict(s, phase=ph, index=i, device='' if s['type'] in NO_DEVICE else s.get('device') or host, label=describe(dict(s, device=s.get('device') or host)),
                     state='pending', started=None, finished=None, message='', output='')
            out.append(x)
    return out


# ---------------------------------------------------------------------------------------------- generated step scripts
def q(v): return "'" + v.replace("'", "'\\''") + "'"


def service_script(kind, name, op):
    if kind == 'linux':
        head = f"u={q(name)}; case \"$u\" in *.*) ;; *) u=\"$u.service\";; esac\n" \
               "systemctl cat -- \"$u\" >/dev/null 2>&1 || { echo \"Unit $u not found\"; exit 3; }\n" \
               "if systemctl is-active --quiet -- \"$u\"; then echo 'HXSTATE was_active=1'; else echo 'HXSTATE was_active=0'; fi\n"
        if op == 'stop':
            return head + "systemctl stop -- \"$u\" || exit 1\n" \
                          "if systemctl is-active --quiet -- \"$u\"; then echo \"$u is still active\"; exit 1; fi\necho \"$u stopped\"\n"
        return head + "systemctl start -- \"$u\" || exit 1\n" \
                      "for i in $(seq 1 30); do systemctl is-active --quiet -- \"$u\" && { echo \"$u is active\"; exit 0; }; sleep 2; done\n" \
                      "echo \"$u did not become active ($(systemctl is-active -- \"$u\"))\"; exit 1\n"
    n = name.replace("'", "''")
    head = f"$ErrorActionPreference='Stop'; $n='{n}'; $s=Get-Service -Name $n -ErrorAction SilentlyContinue\n" \
           "if(-not $s){Write-Output \"Service $n not found\"; exit 3}\n" \
           "Write-Output ('HXSTATE was_active='+[int]($s.Status -eq 'Running'))\n"
    if op == 'stop':
        return head + "try{Stop-Service -InputObject $s -Force; $s.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(120))}catch{Write-Output $_.Exception.Message; exit 1}\n" \
                      "Write-Output \"$n stopped\"; exit 0\n"
    return head + "try{Start-Service -InputObject $s; $s.WaitForStatus('Running',[TimeSpan]::FromSeconds(120))}catch{Write-Output $_.Exception.Message; exit 1}\n" \
                  "Write-Output \"$n is running\"; exit 0\n"


def mount_script(path, server, seconds):
    """Waits until path is a CIFS/SMB/NFS mount (from server, when given) that answers, or the time limit passes."""
    return (f"p={q(path)}; want={q(server)}; end=$(( $(date +%s) + {int(seconds)} ))\n"
            "while :; do\n"
            "  line=$(findmnt -n -o SOURCE,FSTYPE --mountpoint \"$p\" 2>/dev/null | head -n 1)\n"
            "  src=${line%% *}; fs=${line##* }; why=''\n"
            "  case \"$fs\" in cifs|smb3|nfs|nfs4) ;; *) why=\"$p is not a CIFS or NFS mount${line:+ ($line)}\";; esac\n"
            "  if [ -z \"$why\" ] && [ -n \"$want\" ]; then\n"
            "    h=$(printf '%s' \"$src\" | sed -E 's#^//([^/]+)/.*#\\1#; s#^([^:/]+):.*#\\1#' | tr 'A-Z' 'a-z')\n"
            "    [ \"$h\" = \"$want\" ] || [ \"${h%%.*}\" = \"${want%%.*}\" ] || why=\"$p comes from $h, expected $want\"\n"
            "  fi\n"
            "  if [ -z \"$why\" ]; then timeout 15 stat -t \"$p\" >/dev/null 2>&1 || why=\"$p is mounted but does not answer\"; fi\n"
            "  if [ -z \"$why\" ]; then echo \"OK: $p is $src ($fs)\"; exit 0; fi\n"
            "  if [ \"$(date +%s)\" -ge \"$end\" ]; then echo \"$why\"; exit 1; fi\n"
            "  sleep 10\n"
            "done\n")


def docker_expand(containers, projects):
    """Shell that sets $names to the listed containers plus every container of the listed Compose projects."""
    return ("command -v docker >/dev/null 2>&1 || { echo 'Docker is not installed on this device'; exit 3; }\n"
            "names=''\n"
            f"for c in {' '.join(q(c) for c in containers)}; do docker inspect --type container \"$c\" >/dev/null 2>&1 || {{ echo \"Container $c not found\"; exit 3; }}; names=\"$names $c\"; done\n"
            f"for p in {' '.join(q(p) for p in projects)}; do found=$(docker ps -a --filter \"label=com.docker.compose.project=$p\" --format '{{{{.Names}}}}'); "
            "[ -n \"$found\" ] || { echo \"Compose project $p has no containers\"; exit 3; }; names=\"$names $found\"; done\n"
            "names=$(printf '%s\\n' $names | sort -u | tr '\\n' ' ')\n")


def docker_script(op, containers, projects, seconds, skip=()):
    head = docker_expand(containers, projects)
    if op == 'stop':
        return head + ("running=''\n"
                       "for c in $names; do r=$(docker inspect -f '{{.State.Running}}' \"$c\"); echo \"HXSTATE container=$c running=$([ \"$r\" = true ] && echo 1 || echo 0)\"; "
                       "[ \"$r\" = true ] && running=\"$running $c\"; done\n"
                       "[ -n \"$running\" ] || { echo 'Nothing was running'; exit 0; }\n"
                       "docker stop -t 30 $running >/dev/null || exit 1\n"
                       "for c in $running; do [ \"$(docker inspect -f '{{.State.Running}}' \"$c\")\" = true ] && { echo \"$c is still running\"; exit 1; }; done\n"
                       "echo \"Stopped:$running\"\n")
    return head + (f"skip={q(' '.join(skip))}\nstart=''\n"
                   "for c in $names; do case \" $skip \" in *\" $c \"*) echo \"$c was not running before; left stopped\";; *) start=\"$start $c\";; esac; done\n"
                   "[ -n \"$start\" ] || { echo 'Nothing to start (none was running before)'; exit 0; }\n"
                   "docker start $start >/dev/null || exit 1\n"
                   f"end=$(( $(date +%s) + {int(seconds)} ))\n"
                   "while :; do bad=''\n"
                   "  for c in $start; do s=$(docker inspect -f '{{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{end}}' \"$c\")\n"
                   "    case \"$s\" in running/|running/healthy) ;; running/unhealthy) echo \"$c is running but unhealthy\"; exit 1;; *) bad=\"$bad $c($s)\";; esac; done\n"
                   "  [ -z \"$bad\" ] && { echo \"Running:$start\"; exit 0; }\n"
                   "  [ \"$(date +%s)\" -ge \"$end\" ] && { echo \"Not running yet:$bad\"; exit 1; }\n"
                   "  sleep 5\n"
                   "done\n")


# ---------------------------------------------------------------------------------------------- running steps
class Context:
    """What a run needs from Patch Center; replaced by fakes in the tests."""
    def __init__(self, host, kinds, ready, broker_call=broker, sleep=time.sleep, connect=None, stop=None, address=HXS.host_address, clock=time.monotonic, portainer=None):
        self.host = host; self.kinds = kinds; self.ready = ready; self.broker = broker_call; self.sleep = sleep; self.clock = clock
        self.portainer = portainer  # () -> integrations.Portainer client
        self.connect = connect or (lambda addr, t: socket.create_connection(addr, t))
        self.stop = stop; self.address = address


def _wait(ctx, seconds, test):
    end = ctx.clock() + seconds
    while True:
        r = test()
        if r: return True
        if ctx.clock() >= end: return False
        if ctx.stop is not None and ctx.stop.is_set(): return False
        ctx.sleep(POLL)


def _remote(ctx, step, name, shell, body, seconds, action_name):
    d = ctx.broker({'op': 'run', 'host': step['device'], 'name': name, 'shell': shell, 'body': body, 'timeout': seconds,
                    'actor': 'Patch Center', 'target': ('Action ' + action_name)[:80]}, seconds + 600)
    return d


def run_step(step, ctx, vars_, action_name):
    """Run one step. Returns (state, message, output) with state 'passed', 'failed' or 'skipped'."""
    t = step['type']; dev = step['device']; limit = step.get('timeout', 0) * 60
    try:
        if t == 'pause':
            m = step['minutes']; _wait(ctx, m * 60, lambda: False)
            return 'passed', f'Paused {m} min', ''
        if t == 'wait_device':
            ok = _wait(ctx, limit, lambda: ctx.ready(dev))
            return ('passed', f'{dev} is reporting', '') if ok else ('failed', f'{dev} did not report within {step["timeout"]} min', '')
        if t == 'tcp_port':
            addr = step['address'] or ctx.address(dev); last = ['']
            def up():
                try:
                    with ctx.connect((addr, step['port']), 3): return True
                except OSError as e: last[0] = type(e).__name__; return False
            ok = _wait(ctx, limit, up)
            return ('passed', f'{addr}:{step["port"]} answers', '') if ok else ('failed', f'{addr}:{step["port"]} did not answer within {step["timeout"]} min' + (f' ({last[0]})' if last[0] else ''), '')
        if t in ('portainer_stop', 'portainer_start'): return portainer_step(step, ctx, vars_, limit)
        kind = ctx.kinds.get(dev)
        if kind not in ('linux', 'windows'): return 'failed', f'{dev} is no longer an enrolled agent', ''
        if t == 'script':
            d = ctx.broker({'op': 'run', 'host': dev, 'script': step['script'], 'timeout': limit, 'actor': 'Patch Center', 'target': ('Action ' + action_name)[:80]}, limit + 600)
        elif t == 'service':
            if step['op'] == 'start' and step.get('only_if_was_running') and vars_.get(f'service:{dev}:{step["name"]}') is False:
                return 'skipped', f'{step["name"]} was not running before the restart; left stopped', ''
            d = _remote(ctx, step, f'Patching action: {step["op"]} {step["name"]}', 'bash' if kind == 'linux' else 'powershell', service_script(kind, step['name'], step['op']), limit, action_name)
            m = re.search(r'HXSTATE was_active=([01])', d.get('output') or '')
            if m and step['op'] == 'stop': vars_[f'service:{dev}:{step["name"]}'] = m[1] == '1'
        elif t in ('docker_stop', 'docker_start'):
            op = t[7:]; skip = [k.split(':', 2)[2] for k, v in vars_.items() if k.startswith(f'docker:{dev}:') and v is False] if op == 'start' and step.get('only_if_was_running') else []
            d = _remote(ctx, step, f'Patching action: {op} Docker containers', 'bash', docker_script(op, step.get('containers', []), step.get('projects', []), limit, skip), limit + 120, action_name)
            if op == 'stop':
                for m in re.finditer(r'HXSTATE container=(\S+) running=([01])', d.get('output') or ''): vars_[f'docker:{dev}:{m[1]}'] = m[2] == '1'
        elif t == 'mount':
            d = _remote(ctx, step, f'Patching action: check mount {step["path"]}', 'bash', mount_script(step['path'], step.get('server', ''), limit), limit + 60, action_name)
        else:
            return 'failed', 'Unknown step type', ''
    except BrokerError as e:
        return 'failed', str(e), ''
    out = (d.get('output') or '')[-OUTPUT:]
    st = d.get('state'); code = d.get('code')
    last = next((ln.strip() for ln in reversed(out.splitlines()) if ln.strip() and not ln.startswith('HXSTATE ')), '')
    if st == 'success': return 'passed', (last or 'exit 0')[:300], out
    if st == 'failed': return 'failed', (f'exit {code}' + (f': {last}' if last else ''))[:300], out
    if st == 'timeout': return 'failed', f'Stopped after the {step["timeout"]} min time limit', out
    return 'failed', (d.get('message') or st or 'error')[:300], out


def portainer_step(step, ctx, vars_, limit):
    """Stop or start Portainer stacks through the Portainer API and wait until Docker shows the result."""
    if ctx.portainer is None: return 'failed', 'Portainer is not connected', ''
    try:
        p = ctx.portainer(); names = step['stacks']; log = []
        env = step['environment'] if type(step.get('environment')) is int else p.env_id(step.get('env_name'))  # migrated actions name it only
        stacks = p.stacks(env)
        missing = [n for n in names if n not in stacks]
        if missing: return 'failed', f'Stack {", ".join(missing)} not found in {step.get("env_name") or env}', ''
        if step['type'] == 'portainer_stop':
            todo = []
            for n in names:
                s = stacks[n]; live, running = p.containers(env, n); was = s.get('Status') == 1
                vars_[f'portainer:{env}:{n}'] = dict(running=was, services=running)
                if was: todo.append(n); p.stack_action(s['Id'], env, 'stop'); log.append(f'{n}: stop requested ({sum(running.values())} running containers)')
                else: log.append(f'{n}: already stopped')
            def off():
                cur = p.stacks(env)
                return all(cur[n].get('Status') == 2 and not p.containers(env, n)[0] for n in names)
            ok = _wait(ctx, limit, off)
            msg = ('Stopped ' + ', '.join(todo) if todo else 'Nothing was running') + (f'; left stopped: {", ".join(n for n in names if n not in todo)}' if len(todo) < len(names) and todo else '')
            return ('passed', msg, '\n'.join(log)) if ok else ('failed', f'Stacks still running after {step["timeout"]} min', '\n'.join(log))
        todo = []
        for n in names:
            rec = vars_.get(f'portainer:{env}:{n}')
            if step.get('only_if_was_running') and rec is not None and not rec.get('running'): log.append(f'{n}: was not running before; left stopped'); continue
            todo.append(n)
            if stacks[n].get('Status') != 1: p.stack_action(stacks[n]['Id'], env, 'start'); log.append(f'{n}: start requested')
            else: log.append(f'{n}: already active; checking its containers')
        if not todo: return 'skipped', 'None of the stacks was running before the restart', '\n'.join(log)
        def on():
            cur = p.stacks(env)
            for n in todo:
                live, running = p.containers(env, n); want = (vars_.get(f'portainer:{env}:{n}') or {}).get('services') or {}
                if cur[n].get('Status') != 1 or live != running or not running or any(running.get(k, 0) < v for k, v in want.items()): return False
            return True
        ok = _wait(ctx, limit, on)
        return ('passed', 'Running: ' + ', '.join(todo), '\n'.join(log)) if ok else ('failed', f'Not all containers of {", ".join(todo)} running after {step["timeout"]} min', '\n'.join(log))
    except (ValueError, OSError) as e:
        return 'failed', str(e)[:300] or type(e).__name__, ''


def run_phase(steps, phase, ctx, vars_, action_name, save):
    """Run the steps of one phase in place. save(steps, vars_) persists progress after every change.
    Returns (passed, ran_any): before stops at the first failure; after runs every step."""
    ok = True; ran = False
    for s in steps:
        if s['phase'] != phase or s['state'] in ('passed', 'skipped'): continue
        if not ok and phase == 'before':
            s.update(state='skipped', message='Not run: an earlier step failed'); save(steps, vars_); continue
        s.update(state='running', started=time.time(), finished=None, message='', output=''); save(steps, vars_)
        st, msg, out = run_step(s, ctx, vars_, action_name)
        s.update(state=st, message=msg, output=out, finished=time.time()); save(steps, vars_)
        if st == 'failed': ok = False
        else: ran = ran or st == 'passed'
    return ok, ran
