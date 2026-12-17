"""HyperX RMM hypervisors 1.0.0: one virtual-machine model for every hypervisor integration.

VMware vSphere (read through vCenter) and Microsoft Hyper-V (reported by the Windows agent on each Hyper-V host) both
describe their virtual machines with vm() below, and use the same rules to say which HyperX agent runs inside which
VM (match()) and which problems a VM inventory shows (problems()). The Proxmox integration keeps its own service; its
matching rules are the same (a manual link wins, otherwise a unique VM whose name is the agent's host name), so it can
move onto this module without changing what users see.

Pure functions only: no network, no files. Tested in tests/test_hypervisors.py.
"""
import re

VERSION = '1.0.0'
STATES = ('running', 'stopped', 'paused', 'suspended', 'starting', 'stopping', 'saved', 'unknown')
LEVELS = ('healthy', 'info', 'warning', 'critical')
PLATFORMS = {'vmware': 'VMware vSphere', 'hyperv': 'Hyper-V', 'proxmox': 'Proxmox VE'}
_HOST = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,62}')


def text(v, n=120):
    if isinstance(v, bool) or not isinstance(v, (str, int, float)): return ''
    return ''.join(c for c in str(v) if c.isprintable())[:n]


def norm(name):
    """The short, upper-case host name an agent reports: 'fs01.example.com' -> 'FS01'. '' when it cannot be one."""
    n = text(name, 253).strip().split('.')[0].upper()
    return n if _HOST.fullmatch(n) else ''


def number(v, lo=0, hi=2 ** 53):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v: return None
    return v if lo <= v <= hi else None


def vm(platform, vid, name, state, host='', cpus=None, memory_mb=None, guest_host='', guest_os='', ips=(), tools='',
       uptime=None, checkpoints=None, oldest_checkpoint=None, heartbeat='', replication=''):
    """One virtual machine, the same shape for every platform. state is one of STATES."""
    st = str(state or 'unknown').lower()
    return dict(platform=platform if platform in PLATFORMS else 'unknown', id=text(vid, 80), name=text(name, 128),
                state=st if st in STATES else 'unknown', host=text(host, 128), cpus=number(cpus, 0, 4096),
                memory_mb=number(memory_mb, 0, 2 ** 31), guest_host=text(guest_host, 253), guest_os=text(guest_os, 120),
                ips=[text(x, 45) for x in list(ips or [])[:8] if text(x, 45)], tools=text(tools, 40),
                uptime=number(uptime), checkpoints=number(checkpoints, 0, 100000), oldest_checkpoint=number(oldest_checkpoint),
                heartbeat=text(heartbeat, 40), replication=text(replication, 40))


def match(vms, agents, overrides=None):
    """{agent HOST: (vm | None, how)} for every agent and every VM name that could be one.

    how: 'manual' (an override names the VM's id), 'guest' (the guest OS reports the agent's host name), 'name' (the
    VM is named like the agent), 'ambiguous' (several VMs fit), 'not_a_vm' (override 0/None: this agent is no VM here),
    'missing' (the override's VM is gone), 'none'. A guest host name beats a VM name; two VMs that fit equally well
    are never guessed between."""
    agents = {norm(a) for a in agents or () if norm(a)}
    by_guest, by_name = {}, {}
    for v in vms:
        g, n = norm(v.get('guest_host')), norm(v.get('name'))
        if g: by_guest.setdefault(g, []).append(v)
        if n: by_name.setdefault(n, []).append(v)
    out = {}
    for host in agents | set(by_guest) | set(by_name):
        g, n = by_guest.get(host, []), by_name.get(host, [])
        if len(g) == 1: out[host] = (g[0], 'guest')
        elif len(g) > 1: out[host] = (None, 'ambiguous')
        elif len(n) == 1: out[host] = (n[0], 'name')
        elif len(n) > 1: out[host] = (None, 'ambiguous')
        else: out[host] = (None, 'none')
    by_id = {v['id']: v for v in vms}
    for host, vid in (overrides or {}).items():
        h = norm(host)
        if not h: continue
        if vid in (0, None, ''): out[h] = (None, 'not_a_vm')
        elif str(vid) in by_id: out[h] = (by_id[str(vid)], 'manual')
        else: out[h] = (None, 'missing')
    return out


def agent_of(vms, agents, overrides=None):
    """{vm id: agent HOST} for the VMs a known agent runs in."""
    agents = {norm(a) for a in agents or ()}
    return {v['id']: h for h, (v, how) in match(vms, agents, overrides).items() if v and h in agents}


def problems(vms, agents=(), overrides=None, stale_checkpoint_days=7, now=None):
    """[(level, text)] for an inventory: a VM that runs a HyperX agent and is not running is a warning (the device is
    down because its VM is), a stopped VM with no agent is only counted. Checkpoints (snapshots) older than
    stale_checkpoint_days are a note, unhealthy Hyper-V heartbeats or replication a warning."""
    out = []
    linked = agent_of(vms, agents, overrides)
    down = [f'{v["name"]} ({linked[v["id"]]})' for v in vms if v['id'] in linked and v['state'] not in ('running', 'starting')]
    if down: out.append(('warning', f'{len(down)} VM{"" if len(down) == 1 else "s"} with a HyperX agent not running: ' + ', '.join(down[:6])))
    hb = [v['name'] for v in vms if v['state'] == 'running' and v.get('heartbeat') in ('error', 'lost', 'no_contact')]
    if hb: out.append(('warning', f'{len(hb)} VM{"" if len(hb) == 1 else "s"} without a guest heartbeat: ' + ', '.join(hb[:6])))
    rep = [v['name'] for v in vms if v.get('replication') in ('critical', 'warning')]
    if rep: out.append(('warning' if not any(v.get('replication') == 'critical' for v in vms) else 'critical',
                        f'Replication not healthy for {len(rep)} VM{"" if len(rep) == 1 else "s"}: ' + ', '.join(rep[:6])))
    if now is not None:
        cp = [v['name'] for v in vms if v.get('oldest_checkpoint') and now - v['oldest_checkpoint'] > stale_checkpoint_days * 86400]
        if cp: out.append(('info', f'{len(cp)} VM{"" if len(cp) == 1 else "s"} with a checkpoint older than {stale_checkpoint_days} days: ' + ', '.join(cp[:6])))
    tools = [v['name'] for v in vms if v['state'] == 'running' and v.get('tools') in ('not_running', 'not_installed')]
    if tools: out.append(('info', f'{len(tools)} running VM{"" if len(tools) == 1 else "s"} without guest tools: ' + ', '.join(tools[:6])))
    return out


def summary(vms, agents=(), overrides=None):
    """Counts for a card: total, running, with an agent, and the running VMs without one (candidates to install it)."""
    linked = agent_of(vms, agents, overrides)
    running = [v for v in vms if v['state'] == 'running']
    return dict(total=len(vms), running=len(running), with_agent=len(linked),
                without_agent=sorted(v['name'] for v in running if v['id'] not in linked)[:500])


def rows(vms, agents=(), overrides=None):
    """Table rows for the integration card: VM, host, state, CPUs, memory, guest, agent."""
    linked = agent_of(vms, agents, overrides)
    out = []
    for v in sorted(vms, key=lambda v: (v['host'], v['name'].lower())):
        mem = v.get('memory_mb')
        out.append([v['name'], v['host'] or '—', v['state'], str(v['cpus']) if v.get('cpus') is not None else '—',
                    (f'{mem / 1024:.1f} GB' if mem >= 1024 else f'{mem:.0f} MB') if mem is not None else '—',
                    v['guest_host'] or v['guest_os'] or '—', linked.get(v['id'], '—')])
    return out


ROW_HEAD = ['VM', 'Host', 'State', 'vCPU', 'Memory', 'Guest', 'HyperX agent']
