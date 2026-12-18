"""HX NETWORK MAP 1.0: site discovery plans, unmanaged devices and the topology map (Devices -> Network discovery).

Three parts, all read-only towards the network:

* Discovery sites. A discovery site names the subnets of one location (usually a site from Clients & sites), the
  enrolled Linux agent there that scans them, and a schedule (off, daily or weekly at an hour). A run queues one
  net_scan (hxnetdev, at most 256 addresses) per /24 of the site's subnets on that agent, one after the other, through
  hxcommand's job table. A site may hold subnets up to /22, at most 16 blocks of 256 addresses in all.
* Unmanaged devices. Every discovered host is matched against the enrolled agents (the MAC and IPv4 addresses of
  their adapters, reported with each heartbeat, and their names) and the monitored network devices. What matches
  neither is unmanaged, unless an administrator marked it as known (phones, TVs, guests).
* The map. Hosts are placed under the gateway of their subnet, and under the switch port they are plugged into when
  a monitored switch's MAC table (BRIDGE-MIB) or LLDP neighbours say so (hxnetdev.poll_topology). Switches are linked
  to each other through LLDP. Agents report their default gateway with each scan.

Settings: /etc/hyperx-rmm/integrations/network-sites.json (root, 0600), written by hxcommand:

{
  "schema": 1,
  "sites": [
    {"id": "5be0c1d2", "name": "Head office", "client_site": 3, "agent": "FS01",
     "networks": ["172.16.10.0/24", "172.16.20.0/23"], "ports": null, "schedule": "daily", "hour": 2, "weekday": 0}
  ]
}

client_site  a site id from Clients & sites, or null
ports        TCP ports to try, or null for the default list of Network devices
schedule     off, daily or weekly; hour 0-23 (server time); weekday 0 (Monday) to 6, for weekly

Runs and their progress are kept with the scans in /var/lib/hyperx-rmm/command/network-discovery.json (hxnetdev).
"""
import ipaddress, json, os, pathlib, re, secrets, threading, time

import hxnetdev

FILE = pathlib.Path(os.environ.get('HXRMM_NETWORK_SITES', str(hxnetdev.DIR / 'network-sites.json')))
SCHEDULES = ('off', 'daily', 'weekly')
MAX_SITES = 100
MAX_BLOCKS = 16
MAX_NODES = 2500
RUN_LIMIT = 3 * 3600     # a run that has not finished after this long is given up
WAIT_LIMIT = 30 * 60     # how long a run waits for its agent to be ready or free
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._()&/+-]{0,63}\Z')
AGENT = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]{0,63}\Z')
_lock = threading.Lock()


class Invalid(hxnetdev.Invalid):
    pass


def _need(ok, msg):
    if not ok:
        raise Invalid(msg)


# ---- discovery sites -----------------------------------------------------------------------------------------------

def site_network(value):
    """A private IPv4 network of at most 1024 addresses (/22 or smaller)."""
    try:
        n = ipaddress.IPv4Network(str(value).strip(), strict=False)
    except ValueError:
        raise Invalid('Enter networks such as 172.16.10.0/24') from None
    _need(n.prefixlen >= 22, '%s: at most 1024 addresses per network (/22 or smaller)' % n)
    _need(any(n.subnet_of(p) for p in hxnetdev.PRIVATE), '%s: only private networks (10.x, 172.16-31.x, 192.168.x) can be scanned' % n)
    return n


def blocks(networks):
    """The networks of a site as scan blocks of at most 256 addresses, in order, without duplicates."""
    out = []
    for n in networks:
        n = ipaddress.IPv4Network(n)
        for b in (n.subnets(new_prefix=24) if n.prefixlen < 24 else [n]):
            if not any(b.subnet_of(x) for x in out):
                out.append(b)
    return [str(b) for b in out]


def normalize_site(raw, old=None):
    _need(isinstance(raw, dict), 'Expected a discovery site')
    old = old or {}
    s = {'id': old.get('id') or secrets.token_hex(4)}
    _need(isinstance(s['id'], str) and hxnetdev.ID.fullmatch(s['id']), 'Invalid discovery site id')
    s['name'] = raw.get('name').strip() if isinstance(raw.get('name'), str) else ''
    _need(NAME.fullmatch(s['name']), 'Name: 1 to 64 letters, digits, spaces and . _ ( ) & / + -')
    cs = raw.get('client_site')
    _need(cs is None or cs == '' or type(cs) is int and cs > 0 or isinstance(cs, str) and cs.isdigit(), 'Invalid client site')
    s['client_site'] = int(cs) if cs not in (None, '') else None
    s['agent'] = raw.get('agent') if isinstance(raw.get('agent'), str) else ''
    _need(AGENT.fullmatch(s['agent']), 'Choose the Linux agent that scans this site')
    nets = raw.get('networks')
    if isinstance(nets, str):
        nets = [x for x in re.split(r'[\s,;]+', nets) if x]
    _need(isinstance(nets, list) and 1 <= len(nets) <= MAX_BLOCKS, 'Enter 1 to %d networks' % MAX_BLOCKS)
    parsed = []
    for n in nets:
        n = site_network(n)
        if str(n) not in parsed:
            parsed.append(str(n))
    _need(len(blocks(parsed)) <= MAX_BLOCKS, 'At most %d blocks of 256 addresses per site (for example 16 × /24 or 4 × /22)' % MAX_BLOCKS)
    s['networks'] = parsed
    p = raw.get('ports')
    s['ports'] = None if p in (None, '', []) else hxnetdev.ports(p)
    s['schedule'] = raw.get('schedule', 'off')
    _need(s['schedule'] in SCHEDULES, 'Schedule: off, daily or weekly')
    s['hour'] = raw.get('hour', 2)
    _need(type(s['hour']) is int and 0 <= s['hour'] <= 23, 'Hour: 0 to 23')
    s['weekday'] = raw.get('weekday', 0)
    _need(type(s['weekday']) is int and 0 <= s['weekday'] <= 6, 'Weekday: 0 (Monday) to 6 (Sunday)')
    c = old.get('created') or raw.get('created')
    s['created'] = c if isinstance(c, (int, float)) and not isinstance(c, bool) else time.time()
    return s


def load(path=None):
    """{'schema': 1, 'sites': [...]}. Never raises: damaged settings are reported in 'error'."""
    try:
        raw = json.loads(pathlib.Path(path or FILE).read_text())
        _need(isinstance(raw, dict) and isinstance(raw.get('sites'), list), 'bad')
        sites = [normalize_site(x, {'id': x.get('id'), 'created': x.get('created')}) for x in raw['sites'] if isinstance(x, dict)]
        return {'schema': 1, 'sites': sites}
    except FileNotFoundError:
        return {'schema': 1, 'sites': []}
    except (OSError, ValueError):
        return {'schema': 1, 'sites': [], 'error': 'The discovery sites could not be read'}


def save(cfg, path=None):
    hxnetdev._write(path or FILE, {'schema': 1, 'sites': cfg['sites']}, 0o600)


def apply(change, path=None):
    """{"action": "site_save", "site": {...}} or {"action": "site_delete", "id": "..."}."""
    _need(isinstance(change, dict), 'Expected an object')
    with _lock:
        cfg = load(path)
        _need('error' not in cfg, 'The discovery sites on the server are damaged; fix or remove ' + str(path or FILE))
        sites = cfg['sites']
        if change.get('action') == 'site_save':
            raw = change.get('site') if isinstance(change.get('site'), dict) else {}
            sid = raw.get('id')
            if sid:
                old = next((s for s in sites if s['id'] == sid), None)
                _need(old, 'That discovery site no longer exists')
                new = normalize_site(raw, old)
                sites = [new if s['id'] == sid else s for s in sites]
            else:
                _need(len(sites) < MAX_SITES, 'Up to %d discovery sites' % MAX_SITES)
                new = normalize_site(raw)
                while any(s['id'] == new['id'] for s in sites):
                    new['id'] = secrets.token_hex(4)
                sites = sites + [new]
            _need(not any(s['name'].lower() == new['name'].lower() and s['id'] != new['id'] for s in sites), 'Another discovery site has this name')
            mine = [ipaddress.IPv4Network(n) for n in new['networks']]
            for s in sites:
                if s['id'] != new['id']:
                    clash = [n for n in s['networks'] if any(ipaddress.IPv4Network(n).overlaps(m) for m in mine)]
                    _need(not clash, '%s is already part of %s' % (clash[0] if clash else '', s['name']))
        elif change.get('action') == 'site_delete':
            _need(any(s['id'] == change.get('id') for s in sites), 'That discovery site no longer exists')
            sites = [s for s in sites if s['id'] != change.get('id')]
        else:
            raise Invalid('Unknown action')
        cfg = {'schema': 1, 'sites': sites}
        save(cfg, path)
        return cfg


def next_due(site, last, now=None):
    """When the schedule next runs after LAST (or after the site was created), as a timestamp; None when off."""
    if site['schedule'] == 'off':
        return None
    start = max(last or 0, site.get('created') or 0) or (now if now is not None else time.time())
    t = time.localtime(start)
    base = time.mktime((t.tm_year, t.tm_mon, t.tm_mday, site['hour'], 0, 0, 0, 0, -1))
    for day in range(0, 9):
        cand = time.mktime((t.tm_year, t.tm_mon, t.tm_mday + day, site['hour'], 0, 0, 0, 0, -1)) if day else base
        if cand <= start:
            continue
        if site['schedule'] == 'weekly' and time.localtime(cand).tm_wday != site['weekday']:
            continue
        return cand
    return None


# ---- runs: one scan per block, one after the other ------------------------------------------------------------------

def runs(disc):
    r = disc.get('runs')
    return r if isinstance(r, dict) else {}


def begin(site, actor, now=None, path=None):
    """Queue a run of every block of SITE. Refused while one is still going."""
    now = time.time() if now is None else now
    with hxnetdev._lock:
        disc = hxnetdev.load_discovery(path); rs = runs(disc)
        cur = rs.get(site['id'])
        _need(not cur or cur.get('state') != 'running', site['name'] + ' is already being scanned')
        rs[site['id']] = dict(state='running', started=now, actor=actor, agent=site['agent'], queue=blocks(site['networks']), done=[],
                              job=None, waiting=None, found=0, failed=[])
        disc['runs'] = rs
        hxnetdev.save_discovery(disc, path)
    return rs[site['id']]


def cancel(site_id, path=None):
    with hxnetdev._lock:
        disc = hxnetdev.load_discovery(path); r = runs(disc).get(site_id)
        _need(r and r.get('state') == 'running', 'No scan of this site is running')
        r.update(state='canceled', finished=time.time(), queue=[])
        hxnetdev.save_discovery(disc, path)


def step(sites, job_state, start_scan, now=None, path=None, actor='Schedule'):
    """Move every run forward (hxcommand's network thread calls this about every 20 s, and when a scan finishes).

    job_state(ids) -> {id: state} of command jobs; start_scan(agent, network, ports, actor) -> job id, raising
    hxnetdev.Invalid (or another exception) with a reason when the agent cannot take it now. Scheduled runs that are
    due start here too. Returns the list of things that happened, for the service log."""
    now = time.time() if now is None else now
    log = []
    by_id = {s['id']: s for s in sites}
    with hxnetdev._lock:
        disc = hxnetdev.load_discovery(path); rs = runs(disc)
    # Scheduled runs that are due.
    for s in sites:
        r = rs.get(s['id']) or {}
        due = next_due(s, r.get('started'), now)
        if due is not None and due <= now and r.get('state') != 'running':
            try:
                begin(s, actor, now, path); log.append('scheduled scan of %s started' % s['name'])
            except Invalid:
                pass
    with hxnetdev._lock:
        disc = hxnetdev.load_discovery(path); rs = runs(disc)
    active = {k: r for k, r in rs.items() if r.get('state') == 'running'}
    states = job_state([r['job'] for r in active.values() if r.get('job')]) if active else {}
    plans = []
    for sid, r in active.items():
        s = by_id.get(sid)
        if not s:
            r.update(state='canceled', finished=now, queue=[]); continue
        if now - r.get('started', now) > RUN_LIMIT:
            r.update(state='failed', finished=now, error='Gave up after %d hours' % (RUN_LIMIT // 3600)); continue
        if r.get('job'):
            st = states.get(r['job'], 'gone')
            if st in ('queued', 'dispatched', 'running'):
                continue
            scan = next((x for x in disc['scans'] if x['id'] == r['job']), {})
            r['done'].append(r.pop('current', '')); r['job'] = None
            if st == 'completed':
                r['found'] = r.get('found', 0) + (scan.get('found') or 0)
            else:
                r['failed'].append(scan.get('network') or '')
                r['error'] = scan.get('error') or {'expired': 'Not picked up by the agent in time', 'unknown': 'No result (agent restarted?)'}.get(st, 'Scan ' + st)
        if not r['queue']:
            r.update(state='failed' if r['done'] and len(r['failed']) == len(r['done']) else 'completed', finished=now)
            log.append('scan of %s %s' % (s['name'], r['state'])); continue
        plans.append((sid, s, r))
    with hxnetdev._lock:
        cur = hxnetdev.load_discovery(path)
        mine = runs(cur)
        for k, v in active.items():   # unless it was canceled or restarted meanwhile
            if (mine.get(k) or {}).get('state') == 'running' and mine[k].get('started') == v.get('started'):
                mine[k] = v
        cur['runs'] = mine
        hxnetdev.save_discovery(cur, path)
    for sid, s, r in plans:
        net = r['queue'][0]
        try:
            j = start_scan(s['agent'], net, s['ports'], '%s · %s' % (s['name'], r.get('actor') or actor))
        except Exception as e:
            r['waiting'] = r.get('waiting') or now; r['error'] = str(e)[:200]
            if now - r['waiting'] > WAIT_LIMIT:
                r.update(state='failed', finished=now, queue=[])
                log.append('scan of %s failed: %s' % (s['name'], r['error']))
        else:
            r.update(job=j, current=r['queue'].pop(0), waiting=None, error=None)
        with hxnetdev._lock:
            cur = hxnetdev.load_discovery(path); cur.setdefault('runs', {})
            if (cur['runs'].get(sid) or {}).get('state') == 'running':   # not canceled meanwhile
                cur['runs'][sid] = r
            hxnetdev.save_discovery(cur, path)
    return log


# ---- who manages what ----------------------------------------------------------------------------------------------

def _first(name):
    return (name or '').split('.')[0].strip().lower()


def agent_index(agents):
    """agents: [{'name', 'kind', 'online', 'nics': [{'mac', 'ipv4': ['a.b.c.d/nn']}]}] -> (by_mac, by_ip, by_name)."""
    by_mac, by_ip, by_name = {}, {}, {}
    for a in agents:
        by_name[a['name'].lower()] = a
        for n in a.get('nics') or []:
            if not isinstance(n, dict):
                continue
            mac = hxnetdev.mac_text(n.get('mac'))
            if mac:
                by_mac.setdefault(mac, a)
            for c in n.get('ipv4') or []:
                try:
                    by_ip.setdefault(str(ipaddress.IPv4Interface(c).ip), a)
                except (ValueError, TypeError):
                    pass
    return by_mac, by_ip, by_name


def classify(hosts, agents, devices):
    """Add 'status' (agent, monitored, known or unmanaged), 'agent' or 'device' to each discovered host (in place)."""
    by_mac, by_ip, by_name = agent_index(agents)
    dev_addr = {d['address'].lower(): d for d in devices}
    for h in hosts:
        a = by_mac.get(h.get('mac') or '') or by_ip.get(h['address']) or by_name.get(_first(h.get('name')))
        d = dev_addr.get(h['address']) or (dev_addr.get(h['name'].lower()) if h.get('name') else None)
        h.pop('agent_name', None); h.pop('device', None)
        if a:
            h['status'] = 'agent'; h['agent_name'] = a['name']; h['agent_kind'] = a.get('kind')
        elif d:
            h['status'] = 'monitored'; h['device'] = d['id']
        elif h.get('known'):
            h['status'] = 'known'
        else:
            h['status'] = 'unmanaged'
        if d:
            h['device'] = d['id']
    return hosts


def mark_known(addresses, known, path=None):
    with hxnetdev._lock:
        disc = hxnetdev.load_discovery(path)
        for a in addresses:
            h = disc['hosts'].get(a)
            if h is not None:
                if known:
                    h['known'] = True
                else:
                    h.pop('known', None)
        hxnetdev.save_discovery(disc, path)


def site_of(address, sites):
    try:
        a = ipaddress.IPv4Address(address)
    except ValueError:
        return None
    for s in sites:
        if any(a in ipaddress.IPv4Network(n) for n in s['networks']):
            return s['id']
    return None


# ---- the map -------------------------------------------------------------------------------------------------------

def _ipkey(a):
    try:
        return (0, int(ipaddress.IPv4Address(a)))
    except ValueError:
        return (1, a)


def build(sites, disc, hosts, devices, topo, agents, scope=None):
    """The network map as {'nodes': [...], 'links': [...], 'truncated': bool}.

    hosts: classified discovered hosts; devices: monitored devices (settings merged with their last poll, as the page
    gets them: 'result' holds 'level' and 'system'); topo: {device id: poll_topology()}; agents: as for agent_index.
    scope: a discovery site id to draw only that site, '' for networks outside every site, None for everything.

    Every node has id, type (gateway, network, switch, router, printer, ups, other, host, neighbor), label, status
    (infra, agent, monitored, known, unmanaged), parent (the node above it in the tree, or None) and port (the switch
    port it is plugged into, when known). Links are the tree edges plus LLDP links that the tree does not already
    draw (extra=True)."""
    nodes = {}
    by_mac, by_ip, by_name = agent_index(agents)

    def add(nid, **kw):
        n = nodes.get(nid)
        if n is None:
            n = nodes[nid] = dict(dict(id=nid, parent=None, port=None, site=None), **kw, macs=[])
        else:
            n.update({k: v for k, v in kw.items() if v not in (None, '')})
        return n

    # Networks: the subnets of every discovery site, then every scanned network outside them.
    nets = []
    for s in sites:
        for n in s['networks']:
            nets.append((ipaddress.IPv4Network(n), s['id'], s['name']))
    for scan in disc.get('scans', []):
        try:
            n = ipaddress.IPv4Network(scan.get('network') or '')
        except ValueError:
            continue
        if not any(n.subnet_of(x[0]) or n.overlaps(x[0]) for x in nets):
            nets.append((n, '', ''))
    for h in hosts:
        try:
            n = ipaddress.IPv4Network(h.get('network') or '')
        except ValueError:
            continue
        if not any(n.overlaps(x[0]) for x in nets):
            nets.append((n, '', ''))

    def net_of(address):
        try:
            a = ipaddress.IPv4Address(address)
        except ValueError:
            return None
        best = None
        for n, sid, _ in nets:
            if a in n and (best is None or n.prefixlen > best[0].prefixlen):
                best = (n, sid)
        return best

    for n, sid, sname in nets:
        add('net:' + str(n), type='network', label=str(n), status='infra', site=sid, sub=sname or 'Not in a discovery site', address=str(n))

    # Gateways that agents reported with their scans.
    gw_of = {}
    for scan in disc.get('scans', []):
        for g in scan.get('gateways') or []:
            hit = net_of(g)
            if hit:
                gw_of.setdefault(str(hit[0]), g)

    # Hosts that were discovered, and agents' own addresses that the scans did not see.
    def host_node(address, **kw):
        hit = net_of(address)
        n = add('ip:' + address, address=address, site=hit[1] if hit else '', net='net:' + str(hit[0]) if hit else None, **kw)
        return n
    for h in hosts:
        n = host_node(h['address'], type='host', label=_first(h.get('name')) or h['address'], name=h.get('name') or '', status=h['status'],
                      mac=h.get('mac') or '', ports=h.get('ports') or [], agent=h.get('agent_name'), agent_kind=h.get('agent_kind'),
                      device=h.get('device'), missing=bool(h.get('missing')), last=h.get('last'), first=h.get('first'))
        if h.get('mac'):
            n['macs'].append(h['mac'])
    for a in agents:
        for nic in a.get('nics') or []:
            if not isinstance(nic, dict):
                continue
            mac = hxnetdev.mac_text(nic.get('mac'))
            for c in nic.get('ipv4') or []:
                try:
                    ip = str(ipaddress.IPv4Interface(c).ip)
                except (ValueError, TypeError):
                    continue
                if net_of(ip):
                    n = nodes.get('ip:' + ip) or host_node(ip, type='host', label=a['name'], name=a['name'], status='agent', mac=mac,
                                                          agent=a['name'], agent_kind=a.get('kind'), ports=[], unseen=True)
                    if mac and mac not in n['macs']:
                        n['macs'].append(mac)
    # Monitored devices: merged with the host at their address, or added on their own.
    sysname = {}
    for d in devices:
        r = d.get('result') or {}
        node = nodes.get('ip:' + d['address']) or next((n for n in nodes.values() if n['type'] == 'host' and n.get('name') and n['name'].lower() == d['address'].lower()), None)
        kw = dict(type=d['kind'], label=d['name'], device=d['id'], level=r.get('level') or ('disabled' if not d.get('enabled', True) else 'unknown'),
                  device_status=r.get('status'))
        if node:
            node.update(kw); node['status'] = 'agent' if node.get('agent') else 'monitored'
        else:
            node = add('dev:' + d['id'], status='monitored', address=d['address'], site=None, net=None, **kw)
            hit = net_of(d['address'])
            if hit:
                node.update(site=hit[1], net='net:' + str(hit[0]))
        sysn = _first(((r.get('system') or {}).get('name')))
        for key in {_first(d['name']), sysn} - {''}:
            sysname.setdefault(key, node['id'])
    # IP -> MAC from routers' ARP tables, for hosts the scanning agent could not see on its own network.
    for t in topo.values():
        for ip, mac in (t.get('arp') or {}).items():
            n = nodes.get('ip:' + ip)
            if n is not None and mac and mac not in n['macs']:
                n['macs'].append(mac)
    by_node_mac = {}
    for n in nodes.values():
        for m in n['macs']:
            by_node_mac.setdefault(m, n['id'])
    dev_node = {n['device']: n['id'] for n in nodes.values() if n.get('device')}

    # Gateway nodes: the host at the reported gateway address becomes the router of its network.
    for net, g in gw_of.items():
        n = nodes.get('ip:' + g)
        if n is None:
            n = host_node(g, type='router', label=g, status='unmanaged', ports=[])
        if n['type'] == 'host':
            n['type'] = 'router'
        n['gateway_for'] = sorted(set(n.get('gateway_for', [])) | {net}, key=_ipkey)
        nodes['net:' + net]['gateway'] = n['id']

    # LLDP: links between switches, routers and whatever they see.
    links = []
    switches = [i for i, t in topo.items() if i in dev_node]
    for did in switches:
        a = dev_node[did]
        for nb in topo[did].get('lldp') or []:
            b = by_node_mac.get(nb.get('mac') or '') or sysname.get(_first(nb.get('name'))) or \
                next((n['id'] for n in nodes.values() if n['type'] != 'network' and (_first(n.get('name')) or '-') == _first(nb.get('name'))), None)
            if b is None:
                key = 'lldp:' + (nb.get('mac') or _first(nb.get('name')) or '%s:%s' % (did, nb.get('port')))
                b = add(key, type='neighbor', label=nb.get('name') or nb.get('mac') or 'Neighbour', status='unmanaged', mac=nb.get('mac') or '',
                        address='', site=nodes[a].get('site'), net=None)['id']
                if nb.get('mac'):
                    nodes[b]['macs'].append(nb['mac'])
            if b != a:
                links.append(dict(a=a, b=b, a_port=nb.get('port'), b_port=nb.get('remote_port'), kind='lldp'))

    # Ports: where each MAC address was learned. A port with an LLDP neighbour, or with many addresses, is an uplink.
    uplinks = {(l['a'], l['a_port']) for l in links} | {(l['b'], l['b_port']) for l in links}
    counts = {}
    for did in switches:
        for mac, port in (topo[did].get('fdb') or {}).items():
            counts[(dev_node[did], port)] = counts.get((dev_node[did], port), 0) + 1
    attach = {}
    for n in nodes.values():
        if n['type'] in ('network', 'gateway'):
            continue
        best = None
        for did in switches:
            sw = dev_node[did]
            if sw == n['id']:
                continue
            for m in n['macs']:
                port = (topo[did].get('fdb') or {}).get(m)
                if port is None:
                    continue
                score = ((sw, port) in uplinks, counts.get((sw, port), 1), nodes[sw]['label'])
                if best is None or score < best[0]:
                    best = (score, sw, port)
        if best and not best[0][0]:
            attach[n['id']] = (best[1], best[2])

    # The tree. Roots are gateways and networks without one; switches hang from LLDP and MAC-table links, rooted at
    # the gateway when a switch sees it, else at the network of the switch's own address.
    adj = {}
    for l in links:
        adj.setdefault(l['a'], []).append((l['b'], l['a_port'], l['b_port']))
        adj.setdefault(l['b'], []).append((l['a'], l['b_port'], l['a_port']))
    for child, (sw, port) in attach.items():
        adj.setdefault(sw, []).append((child, port, None))
        adj.setdefault(child, []).append((sw, None, port))
    infra = {n['id'] for n in nodes.values() if n['type'] in ('switch', 'router', 'gateway', 'neighbor') or n.get('gateway_for')}
    placed = set()
    order = sorted((n for n in nodes.values() if n.get('gateway_for')), key=lambda n: _ipkey(n.get('address') or ''))
    order += sorted((n for n in nodes.values() if n['type'] in ('switch', 'router') and n['id'] in adj and n['id'] not in {x['id'] for x in order}),
                    key=lambda n: (-len(adj.get(n['id'], [])), n['label']))
    for root in order:
        if root['id'] in placed:
            continue
        placed.add(root['id']); queue = [root['id']]
        while queue:
            cur = queue.pop(0)
            for nxt, my_port, their_port in sorted(adj.get(cur, []), key=lambda x: (x[0] not in infra, nodes[x[0]]['label'])):
                if nxt in placed:
                    continue
                if nxt not in infra and attach.get(nxt, (None,))[0] != cur:
                    continue   # an end device hangs only from the port it was learned on
                placed.add(nxt); nodes[nxt]['parent'] = cur; nodes[nxt]['port'] = my_port; nodes[nxt]['uplink'] = their_port
                if nxt in infra:
                    queue.append(nxt)
    for n in nodes.values():
        if n['type'] == 'network':
            n['parent'] = n.get('gateway')
        elif n['parent'] is None and n.get('net') and not n.get('gateway_for'):
            n['parent'] = n['net']
    # A gateway is drawn above its networks: never inside one of them.
    for n in nodes.values():
        if n.get('gateway_for') and n['parent'] and nodes[n['parent']]['type'] == 'network':
            n['parent'] = None
    # Break any cycle that is left (a router that is also a gateway below its own network).
    for n in nodes.values():
        seen, cur = set(), n['id']
        while cur is not None:
            if cur in seen:
                n['parent'] = None; break
            seen.add(cur); cur = nodes[cur]['parent']

    # Scope: one discovery site (or the networks outside every site) and everything above it.
    keep = set(nodes)
    if scope is not None:
        keep = {i for i, n in nodes.items() if (n.get('site') or '') == scope and n['type'] != 'neighbor'}
        changed = True
        while changed:
            changed = False
            for i in list(keep):
                p = nodes[i]['parent']
                if p and p not in keep:
                    keep.add(p); changed = True
            for i, n in nodes.items():
                if n['type'] == 'neighbor' and i not in keep and n['parent'] in keep:
                    keep.add(i); changed = True
    out = [n for i, n in nodes.items() if i in keep]
    truncated = len(out) > MAX_NODES
    if truncated:
        rank = {'network': 0, 'router': 0, 'switch': 0, 'gateway': 0}
        out = sorted(out, key=lambda n: (rank.get(n['type'], 1), n['status'] != 'unmanaged', _ipkey(n.get('address') or '')))[:MAX_NODES]
        ids = {n['id'] for n in out}
        for n in out:
            if n['parent'] not in ids:
                n['parent'] = None
    ids = {n['id'] for n in out}
    tree = {(n['id'], n['parent']) for n in out if n['parent']}
    edges = [dict(a=n['parent'], b=n['id'], port=n.get('port'), uplink=n.get('uplink')) for n in out if n['parent']]
    for l in links:
        if l['a'] in ids and l['b'] in ids and (l['a'], l['b']) not in tree and (l['b'], l['a']) not in tree:
            edges.append(dict(a=l['a'], b=l['b'], port=l['a_port'], uplink=l['b_port'], extra=True))
    for n in out:
        n.pop('macs', None); n.pop('net', None)
    out.sort(key=lambda n: (n['type'] != 'network', _ipkey(n.get('address') or n['label'])))
    return {'nodes': out, 'links': edges, 'truncated': truncated}
