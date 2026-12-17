"""HyperX RMM Proxmox: host health checks, ZFS monitoring and cluster analysis with recommendations.

Loaded by hxproxmox.py (init(px) hands over the connector module). Read-only: it only sends GET requests with the
token the connector already holds (Sys.Audit on /, the inventory feature), and looks names and addresses up in DNS from
the HyperX RMM server. Nothing on Proxmox is changed here.

  collect(get)          every API answer the checks need, as one dict (each failed path is listed in 'errors')
  analyze(raw, ...)     the findings: one per check and subject, each with a severity, what was found and what to do
  report(force)         collect + analyze for the connected cluster, cached for CACHE_SECONDS

Severities: critical (act now), warning (fix soon), info (a recommendation), ok (checked and fine). Every finding
names its area: network, dns, cluster, ha, capacity, storage, zfs, disks, updates, certificates, time, backup.
"""
import datetime, ipaddress, re, socket, threading, time

px = None  # the hxproxmox module
CACHE_SECONDS = 300
FORCE_SECONDS = 30          # a forced refresh at most this often
NODE_PARALLEL = 6
DNS_TIMEOUT = 4
MAX_HA_CONFIGS = 60         # HA guests whose disks are checked for local storage
SEVERITIES = ('critical', 'warning', 'info', 'ok')
WEIGHT = {'critical': 15, 'warning': 5, 'info': 1, 'ok': 0}
AREAS = {'network': 'IP addressing', 'dns': 'DNS records', 'cluster': 'Cluster, quorum and corosync', 'ha': 'High availability',
         'capacity': 'Capacity and failover reserve', 'storage': 'Storage', 'zfs': 'ZFS pools', 'disks': 'Physical disks',
         'updates': 'Versions, updates and repositories', 'certificates': 'Certificates', 'time': 'Time synchronization',
         'backup': 'Backup coverage'}
# Proxmox VE end of life per major version (Proxmox VE roadmap). Past this date a major release gets no security updates.
EOL = {5: '2020-07-31', 6: '2022-09-30', 7: '2024-07-31', 8: '2026-08-31'}
SHARED_TYPES = ('rbd', 'cephfs', 'nfs', 'cifs', 'iscsi', 'iscsidirect', 'glusterfs', 'pbs', 'esxi')
DISK_KEY = re.compile(r'(scsi|virtio|sata|ide|efidisk|tpmstate|unused)[0-9]{1,2}\Z|rootfs\Z|mp[0-9]{1,3}\Z')
SCRUB_DATE = re.compile(r'on (\w{3} \w{3} +\d{1,2} \d{2}:\d{2}:\d{2} \d{4})')
REPAIRED = re.compile(r'repaired (\S+)')
LOCK = threading.Lock()
CACHE = {'at': 0, 'report': None, 'forced': 0}


def init(module):
    global px
    px = module


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _txt(v, n=200):
    return ''.join(c for c in str(v if v is not None else '') if c.isprintable())[:n]


def _q(v):
    import urllib.parse
    return urllib.parse.quote(str(v), safe='')


# ---------------------------------------------------------------------------------------------- collect
def collect(get, parallel=NODE_PARALLEL):
    """Read everything the checks look at. get(path) returns the API 'data' or raises. Missing rights or an older
    Proxmox VE only leave a path out (listed in errors); the checks then say they could not check it."""
    raw = {'errors': {}, 'nodes': {}}

    def one(key, path, into=None):
        try:
            (into if into is not None else raw)[key] = get(path)
        except Exception as e:  # noqa: BLE001 - every failure is reported, never raised
            raw['errors'][path] = _txt(e, 200)

    one('version', '/version')
    one('status', '/cluster/status')
    one('resources', '/cluster/resources')
    one('storage', '/storage')
    one('ha_status', '/cluster/ha/status/current')
    one('ha_resources', '/cluster/ha/resources')
    one('replication', '/cluster/replication')
    one('backup_jobs', '/cluster/backup')
    one('not_backed_up', '/cluster/backup-info/not-backed-up')
    status = raw.get('status') if isinstance(raw.get('status'), list) else []
    clustered = any(isinstance(r, dict) and r.get('type') == 'cluster' for r in status)
    if clustered:
        one('corosync_nodes', '/cluster/config/nodes')
        one('totem', '/cluster/config/totem')
        one('qdevice', '/cluster/config/qdevice')
    nodes = [r for r in status if isinstance(r, dict) and r.get('type') == 'node' and isinstance(r.get('name'), str)]

    def node(r):
        name = r['name']
        n = raw['nodes'][name] = {}
        if r.get('online') not in (1, '1', True):
            return
        b = '/nodes/%s' % _q(name)
        before = time.time()
        one('time', b + '/time', n)
        n['time_sampled'] = (before + time.time()) / 2
        for key, path in (('status', '/status'), ('network', '/network'), ('dns', '/dns'), ('hosts', '/hosts'),
                          ('certificates', '/certificates/info'), ('zfs', '/disks/zfs'), ('disks', '/disks/list'),
                          ('apt', '/apt/update'), ('repositories', '/apt/repositories'), ('subscription', '/subscription'),
                          ('replication', '/replication'), ('storage', '/storage')):
            one(key, b + path, n)
        pools = {}
        for p in n.get('zfs') if isinstance(n.get('zfs'), list) else []:
            if isinstance(p, dict) and isinstance(p.get('name'), str):
                d = {}
                one('detail', '%s/disks/zfs/%s' % (b, _q(p['name'])), d)
                pools[p['name']] = d.get('detail')
        n['zfs_detail'] = pools

    for i in range(0, len(nodes), parallel):
        ts = [threading.Thread(target=node, args=(r,), daemon=True) for r in nodes[i:i + parallel]]
        for t in ts:
            t.start()
        for t in ts:
            t.join(90)
    # HA guests: their disks decide whether HA can start them on another node.
    ha = raw.get('ha_resources') if isinstance(raw.get('ha_resources'), list) else []
    guests = {(_txt(g.get('type')), g.get('vmid')): g for g in (raw.get('resources') or []) if isinstance(g, dict) and g.get('type') in ('qemu', 'lxc')}
    raw['ha_configs'] = {}
    for h in ha[:MAX_HA_CONFIGS]:
        sid = _txt(h.get('sid'), 40) if isinstance(h, dict) else ''
        kind, _, vmid = sid.partition(':')
        if not vmid.isdigit():
            continue
        g = guests.get(('qemu' if kind == 'vm' else 'lxc', int(vmid)))
        if g and isinstance(g.get('node'), str):
            d = {}
            one('c', '/nodes/%s/%s/%d/config' % (_q(g['node']), g['type'], int(vmid)), d)
            if isinstance(d.get('c'), dict):
                raw['ha_configs'][sid] = d['c']
    return raw


# ---------------------------------------------------------------------------------------------- DNS
def _bounded(fn, *a):
    out = {}

    def run():
        try:
            out['v'] = fn(*a)
        except (OSError, UnicodeError, ValueError) as e:
            out['e'] = e
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(DNS_TIMEOUT)
    if t.is_alive():
        raise OSError('DNS lookup timed out')
    if 'e' in out:
        raise out['e']
    return out['v']


class Resolver:
    """Forward and reverse lookups from the HyperX RMM server. Tests replace it with a dict-backed one."""

    def forward(self, name):
        rows = _bounded(socket.getaddrinfo, name, None, 0, socket.SOCK_STREAM)
        return sorted({r[4][0] for r in rows})

    def reverse(self, ip):
        return _bounded(socket.gethostbyaddr, ip)[0]


# ---------------------------------------------------------------------------------------------- analyze
class Findings:
    def __init__(self):
        self.rows = []

    def add(self, area, check, severity, subject, title, detail='', fix=''):
        assert severity in SEVERITIES and area in AREAS
        self.rows.append(dict(area=area, check=check, severity=severity, subject=_txt(subject, 120), title=_txt(title, 200),
                              detail=_txt(detail, 600), fix=_txt(fix, 600)))

    def ok(self, area, check, subject, title, detail=''):
        self.add(area, check, 'ok', subject, title, detail)


def _ip(v):
    try:
        return ipaddress.ip_address(str(v).split('%')[0])
    except ValueError:
        return None


def _iface_nets(network):
    """[(iface dict, ip_interface)] for every configured IPv4 and IPv6 address of a node."""
    out = []
    for i in network if isinstance(network, list) else []:
        if not isinstance(i, dict):
            continue
        for addr, cidr, mask in (('address', 'cidr', 'netmask'), ('address6', 'cidr6', 'netmask6')):
            try:
                if i.get(cidr):
                    out.append((i, ipaddress.ip_interface(str(i[cidr]))))
                elif i.get(addr):
                    out.append((i, ipaddress.ip_interface('%s/%s' % (i[addr], i.get(mask) or (32 if addr == 'address' else 128)))))
            except ValueError:
                continue
    return out


def _short(name):
    return str(name or '').split('.')[0].lower()


def _pct(used, total):
    return 100.0 * used / total if _num(used) is not None and _num(total) and total > 0 else None


def _level(p, warn, crit):
    return None if p is None else 'critical' if p >= crit else 'warning' if p >= warn else 'ok'


def _vdevs(detail):
    """Top-level data vdevs of a pool detail answer: [(name, leaf, children)]. Logs, cache and spares are left out."""
    kids = detail.get('children') if isinstance(detail, dict) else None
    kids = kids if isinstance(kids, list) else []
    if len(kids) >= 1 and isinstance(kids[0], dict) and kids[0].get('name') == detail.get('name'):
        kids = kids[0].get('children') or []
    out = []
    for k in kids:
        if isinstance(k, dict) and k.get('name') not in ('logs', 'cache', 'spares', 'special', 'dedup'):
            out.append(k)
    return out


def _walk(tree, depth=0):
    for k in tree if isinstance(tree, list) else []:
        if isinstance(k, dict):
            yield k, depth
            yield from _walk(k.get('children'), depth + 1)


def scrub_info(scan, now):
    """(kind, age in days or None, repaired text or None) from the 'scan' line of zpool status."""
    s = str(scan or '')
    if not s or 'none requested' in s:
        return 'never', None, None
    if 'in progress' in s:
        return 'running', None, None
    if 'resilver' in s and 'scrub' not in s:
        return 'resilver', None, None
    m = SCRUB_DATE.search(s)
    age = None
    if m:
        try:
            when = datetime.datetime.strptime(re.sub(r' +', ' ', m.group(1)), '%a %b %d %H:%M:%S %Y')
            age = max(0, (datetime.datetime.fromtimestamp(now) - when).days)
        except ValueError:
            age = None
    r = REPAIRED.search(s)
    rep = r.group(1) if r and r.group(1) not in ('0', '0B') else None
    return 'scrub', age, rep


def _storages_of(cfg):
    out = set()
    for k, v in cfg.items():
        if DISK_KEY.match(str(k)) and isinstance(v, str) and 'media=cdrom' not in v:
            sid = v.split(',', 1)[0].split(':', 1)
            if len(sid) == 2 and sid[0] and sid[0] != 'none':
                out.add(sid[0])
    return out


def analyze(raw, endpoints=(), now=None, resolver=None, pbs=False):
    now = now or time.time()
    resolver = resolver or Resolver()
    f = Findings()
    err = raw.get('errors') or {}
    status = raw.get('status') if isinstance(raw.get('status'), list) else []
    cluster = next((r for r in status if isinstance(r, dict) and r.get('type') == 'cluster'), None)
    nodes = sorted((r for r in status if isinstance(r, dict) and r.get('type') == 'node' and isinstance(r.get('name'), str)), key=lambda r: r['name'])
    online = [r for r in nodes if r.get('online') in (1, '1', True)]
    resources = raw.get('resources') if isinstance(raw.get('resources'), list) else []
    guests = [g for g in resources if isinstance(g, dict) and g.get('type') in ('qemu', 'lxc') and g.get('template') not in (1, '1', True)]
    nraw = raw.get('nodes') or {}
    storage_cfg = {s.get('storage'): s for s in (raw.get('storage') or []) if isinstance(s, dict)}
    node_names = {r['name'] for r in nodes}

    if not nodes:
        f.add('cluster', 'cluster.status', 'critical', 'Cluster', 'Proxmox VE did not report its nodes',
              err.get('/cluster/status', 'No node in /cluster/status'), 'Check that the token has Sys.Audit on / (the HyperXRMM role).')
        return f.rows

    # ------------------------------------------------------------------ cluster, quorum, corosync
    qdev = raw.get('qdevice') if isinstance(raw.get('qdevice'), dict) and raw.get('qdevice') else None
    cnodes = raw.get('corosync_nodes') if isinstance(raw.get('corosync_nodes'), list) else []
    if cluster is None:
        f.add('cluster', 'cluster.single', 'info', nodes[0]['name'], 'Single node, not in a cluster',
              'Guests cannot move to another node for maintenance or after a failure.',
              'For high availability, add at least two more nodes (or two nodes and a QDevice) and create a cluster: '
              'Proxmox VE > Datacenter > Cluster, or the Cluster wizard in HyperX RMM.')
    else:
        cname = _txt(cluster.get('name'), 63)
        if cluster.get('quorate') in (1, '1', True):
            f.ok('cluster', 'cluster.quorum', cname, 'Cluster is quorate', '%d of %d nodes online' % (len(online), len(nodes)))
        else:
            f.add('cluster', 'cluster.quorum', 'critical', cname, 'Cluster has lost quorum',
                  '%d of %d nodes online. Without quorum /etc/pve is read-only: guests cannot start, migrate or change.' % (len(online), len(nodes)),
                  'Bring the offline nodes back, or check the corosync network (journalctl -u corosync on each node). '
                  'Only as a last resort, and on one node only: pvecm expected 1.')
        count = len(nodes)
        if count == 2 and not qdev:
            f.add('cluster', 'cluster.two_node', 'warning', cname, 'Two-node cluster without a QDevice',
                  'When either node fails, the other loses quorum and HA stops working.',
                  'Add a QDevice on a third machine (any small Debian system): apt install corosync-qnetd there, '
                  'apt install corosync-qdevice on both nodes, then pvecm qdevice setup ADDRESS on one node.')
        elif count >= 4 and count % 2 == 0 and not qdev:
            f.add('cluster', 'cluster.even', 'info', cname, 'Even number of nodes (%d)' % count,
                  'A network split into two equal halves leaves neither half quorate.',
                  'Add one more node, or a QDevice as a tie breaker.')
        elif count >= 3:
            f.ok('cluster', 'cluster.votes', cname, '%d nodes: one node can fail without losing quorum' % count)
        if qdev:
            state = _txt(qdev.get('State') or qdev.get('state') or '', 60)
            if state and state.lower() not in ('connected', 'ok'):
                f.add('cluster', 'cluster.qdevice', 'warning', cname, 'QDevice is %s' % state, 'The tie-breaker vote is not counted.',
                      'Check that corosync-qnetd runs on the QDevice host and that every node can reach it on TCP 5403.')
            else:
                f.ok('cluster', 'cluster.qdevice', cname, 'QDevice connected')
        for r in nodes:
            if r not in online:
                f.add('cluster', 'cluster.node_offline', 'critical', r['name'], 'Node is offline in the cluster',
                      'The cluster has not heard from this node over corosync.', 'Check power, the network links and corosync on the node.')
        if cnodes:
            votes = {_txt(c.get('name') or c.get('node')): c.get('quorum_votes') for c in cnodes if isinstance(c, dict)}
            odd = sorted(n for n, v in votes.items() if str(v or 1) != '1')
            if odd:
                f.add('cluster', 'cluster.quorum_votes', 'info', cname, 'Nodes with more than one vote: ' + ', '.join(odd),
                      'Unequal votes make it harder to reason about which nodes keep quorum.', 'Give every node one vote unless you planned otherwise.')
            single = []
            for c in cnodes:
                if not isinstance(c, dict):
                    continue
                links = [k for k in c if re.fullmatch(r'(ring|link)[0-9]_?(addr)?', str(k))]
                if len(links) < 2:
                    single.append(_txt(c.get('name') or c.get('node')))
            if single:
                f.add('cluster', 'cluster.links', 'warning', cname, 'Only one corosync link',
                      'Nodes with one cluster link: %s. One failed switch port or NIC can fence nodes or cost quorum.' % ', '.join(sorted(single)),
                      'Add a second corosync link on another network: pvecm updatecerts is not needed; edit /etc/pve/corosync.conf '
                      '(ring1_addr per node, a second interface block) and raise config_version, as the Proxmox VE admin guide describes.')
            else:
                f.ok('cluster', 'cluster.links', cname, 'Every node has a redundant corosync link')
            missing = sorted(node_names - set(votes))
            if missing:
                f.add('cluster', 'cluster.config', 'warning', cname, 'Nodes missing from corosync.conf: ' + ', '.join(missing),
                      'The cluster status and the corosync configuration disagree.', 'Check /etc/pve/corosync.conf on a quorate node.')
        elif '/cluster/config/nodes' in err:
            f.add('cluster', 'cluster.config', 'info', cname, 'Could not read the corosync configuration', err['/cluster/config/nodes'],
                  'Give the HyperX RMM token Sys.Audit on / to check corosync links.')
    # HyperX RMM itself should reach every node
    ep_hosts = {str(e).rsplit(':', 1)[0].lower() for e in endpoints or ()}
    ips = {r['name']: _txt(r.get('ip'), 45) for r in nodes}
    absent = [r['name'] for r in nodes if r['name'].lower() not in ep_hosts and _short(r['name']) not in {_short(h) for h in ep_hosts}
              and (ips.get(r['name']) or '').lower() not in ep_hosts]
    if len(nodes) > 1 and absent:
        f.add('cluster', 'cluster.endpoints', 'info', 'HyperX RMM', 'HyperX RMM does not know every node address',
              'Not in the connection list: %s. When the listed nodes are down, HyperX RMM loses the whole cluster.' % ', '.join(absent),
              'Add these nodes under Integrations > Proxmox VE (node addresses).')

    # ------------------------------------------------------------------ per node: addressing, DNS, time, versions
    versions, kernels, tzs, dnsconf = {}, {}, {}, {}
    cluster_ips = {}
    for r in nodes:
        name, ip = r['name'], _ip(r.get('ip'))
        if ip is None:
            f.add('network', 'network.cluster_ip', 'critical', name, 'No valid cluster address',
                  'Proxmox VE reports %r for this node.' % _txt(r.get('ip'), 45), 'Set a static address for the node and make its host name resolve to it.')
            continue
        bad = 'loopback' if ip.is_loopback else 'link-local' if ip.is_link_local else 'unspecified' if ip.is_unspecified else 'multicast' if ip.is_multicast else None
        if bad:
            f.add('network', 'network.cluster_ip', 'critical', name, 'Cluster address %s is %s' % (ip, bad),
                  'The node advertises an address other nodes cannot use. Usually /etc/hosts maps the host name to 127.0.1.1.',
                  'In /etc/hosts, map the host name to the management address (for example 192.0.2.11 %s.example.com %s).' % (name, name))
        else:
            f.ok('network', 'network.cluster_ip', name, 'Cluster address %s is valid' % ip)
        cluster_ips.setdefault(str(ip), []).append(name)
    for ip, owners in cluster_ips.items():
        if len(owners) > 1:
            f.add('network', 'network.duplicate', 'critical', ', '.join(owners), 'Nodes share the address %s' % ip,
                  'Two nodes advertise the same cluster address.', 'Give every node its own static address.')
    subnets = {}
    for r in nodes:
        name, ip = r['name'], _ip(r.get('ip'))
        n = nraw.get(name) or {}
        if r not in online:
            continue
        net = n.get('network')
        if isinstance(net, list) and ip is not None:
            nets = _iface_nets(net)
            mine = [(i, a) for i, a in nets if a.ip == ip]
            if not mine:
                f.add('network', 'network.on_interface', 'warning', name, 'Cluster address %s is not configured on any interface' % ip,
                      'Proxmox VE advertises this address, but /etc/network/interfaces does not hold it.',
                      'Check /etc/hosts and /etc/network/interfaces on the node; the host name must resolve to an address of the node.')
            else:
                i, a = mine[0]
                subnets[name] = a.network
                if str(i.get('method')) == 'dhcp' or str(i.get('method6')) == 'dhcp':
                    f.add('network', 'network.static', 'warning', name, '%s gets its address from DHCP' % _txt(i.get('iface')),
                          'A changed lease breaks the cluster, /etc/hosts and DNS.', 'Configure a static address in System > Network.')
                else:
                    f.ok('network', 'network.static', name, 'Static address on %s (%s)' % (_txt(i.get('iface')), a))
                if i.get('active') not in (None, 1, '1', True):
                    f.add('network', 'network.inactive', 'warning', name, 'Interface %s is not active' % _txt(i.get('iface')), '', 'Apply the network configuration (System > Network > Apply).')
            gws = [i for i in net if isinstance(i, dict) and (i.get('gateway') or i.get('gateway6'))]
            if not gws:
                f.add('network', 'network.gateway', 'warning', name, 'No default gateway', 'The node cannot reach update repositories or time servers outside its subnet.',
                      'Set a gateway on the management bridge.')
            elif len([i for i in gws if i.get('gateway')]) > 1:
                f.add('network', 'network.gateway', 'warning', name, 'More than one IPv4 default gateway',
                      'Interfaces: %s.' % ', '.join(_txt(i.get('iface')) for i in gws if i.get('gateway')), 'Keep one default gateway; use static routes for other networks.')
            pending = [i for i in net if isinstance(i, dict) and any(str(k).startswith('pending') or k == 'changes' for k in i)]
            if pending:
                f.add('network', 'network.pending', 'info', name, 'Network changes not applied yet', 'Interfaces: %s.' % ', '.join(_txt(i.get('iface')) for i in pending),
                      'Review and apply them in System > Network, or revert them.')
        elif '/nodes/%s/network' % _q(name) in err:
            f.add('network', 'network.on_interface', 'info', name, 'Could not read the network configuration', err['/nodes/%s/network' % _q(name)])
        # /etc/hosts on the node: the host name must map to the cluster address
        hosts = n.get('hosts')
        text = hosts.get('data') if isinstance(hosts, dict) else None
        if isinstance(text, str) and ip is not None:
            mapped = []
            for line in text.splitlines():
                parts = line.split('#', 1)[0].split()
                if len(parts) >= 2 and any(_short(p) == name.lower() for p in parts[1:]):
                    mapped.append(parts[0])
            loop = [a for a in mapped if _ip(a) is not None and _ip(a).is_loopback]
            if loop:
                f.add('dns', 'dns.etc_hosts', 'critical', name, '/etc/hosts maps %s to %s' % (name, ', '.join(loop)),
                      'pve-cluster and corosync resolve the node name through /etc/hosts; a loopback entry breaks clustering and migration.',
                      'Replace the line with: %s %s.example.com %s (your management address and domain).' % (ip, name, name))
            elif str(ip) not in mapped:
                f.add('dns', 'dns.etc_hosts', 'warning', name, '/etc/hosts does not map %s to %s' % (name, ip),
                      'Found: %s.' % (', '.join(mapped) or 'no entry for the node name'), 'Add: %s FQDN %s to /etc/hosts on the node.' % (ip, name))
            else:
                f.ok('dns', 'dns.etc_hosts', name, '/etc/hosts maps %s to %s' % (name, ip))
        # node DNS settings
        d = n.get('dns') if isinstance(n.get('dns'), dict) else None
        search = None
        if d is not None:
            servers = [str(d[k]) for k in ('dns1', 'dns2', 'dns3') if d.get(k)]
            search = _txt(d.get('search'), 200) or None
            dnsconf[name] = (tuple(servers), search)
            if not servers:
                f.add('dns', 'dns.servers', 'critical', name, 'No DNS server configured', '', 'Set DNS servers in System > DNS.')
            elif len(servers) == 1:
                f.add('dns', 'dns.servers', 'info', name, 'Only one DNS server (%s)' % servers[0], 'Updates, ACME and time sync stop resolving when it is down.',
                      'Add a second DNS server in System > DNS.')
            else:
                f.ok('dns', 'dns.servers', name, '%d DNS servers' % len(servers))
            if any(_ip(s) is not None and _ip(s).is_loopback for s in servers) and not any(_ip(s) is not None and not _ip(s).is_loopback for s in servers):
                f.add('dns', 'dns.servers', 'info', name, 'Only a local resolver', 'The node relies on a resolver running on itself.', 'Make sure it forwards to reachable servers.')
        # forward and reverse records, as the HyperX RMM server sees them
        if ip is not None and not ip.is_loopback:
            fqdns = [name + '.' + search.split()[0]] if search else []
            fwd, tried = None, None
            for cand in fqdns + [name]:
                try:
                    fwd, tried = resolver.forward(cand), cand
                    break
                except OSError:
                    continue
            if fwd is None:
                f.add('dns', 'dns.forward', 'warning', name, 'No forward DNS record for %s' % (fqdns[0] if fqdns else name),
                      'The HyperX RMM server cannot resolve the node name.', 'Add an A%s record %s -> %s.' % ('AAAA' if ip.version == 6 else '', fqdns[0] if fqdns else name, ip))
            elif str(ip) not in fwd:
                f.add('dns', 'dns.forward', 'warning', name, '%s resolves to %s, not %s' % (tried, ', '.join(fwd[:4]), ip),
                      'The DNS record and the cluster address disagree.', 'Correct the A record of %s to %s.' % (tried, ip))
            else:
                f.ok('dns', 'dns.forward', name, '%s resolves to %s' % (tried, ip))
            try:
                ptr = resolver.reverse(str(ip))
            except OSError:
                ptr = None
            if not ptr:
                f.add('dns', 'dns.reverse', 'warning', name, 'No reverse DNS (PTR) record for %s' % ip, 'Logs, certificates and some tools show the bare address.',
                      'Add a PTR record %s -> %s.' % (ip, fqdns[0] if fqdns else name))
            elif _short(ptr) != name.lower():
                f.add('dns', 'dns.reverse', 'warning', name, 'PTR of %s is %s' % (ip, ptr), 'The reverse record names another host.',
                      'Point the PTR record of %s to %s.' % (ip, fqdns[0] if fqdns else name))
            else:
                f.ok('dns', 'dns.reverse', name, 'PTR of %s is %s' % (ip, ptr))
        if r not in online:
            continue
        # time
        t = n.get('time') if isinstance(n.get('time'), dict) else None
        if t and _num(t.get('time')) is not None:
            drift = abs(t['time'] - (n.get('time_sampled') or now))
            tzs[name] = _txt(t.get('timezone'), 64)
            lvl = 'critical' if drift >= 60 else 'warning' if drift >= 5 else 'ok'
            if lvl == 'ok':
                f.ok('time', 'time.drift', name, 'Clock within %d s of the HyperX RMM server' % max(1, round(drift)))
            else:
                f.add('time', 'time.drift', lvl, name, 'Clock is %d s off' % round(drift),
                      'Corosync, Ceph, TOTP sign-in and certificate checks need synchronized clocks.',
                      'Check chrony on the node: chronyc tracking; make every node use the same time servers.')
        st = n.get('status') if isinstance(n.get('status'), dict) else {}
        pv = re.search(r'pve-manager/([0-9]+(?:\.[0-9]+)*)', str(st.get('pveversion') or ''))
        if pv:
            versions[name] = pv.group(1)
        k = (st.get('current-kernel') or {}).get('release') if isinstance(st.get('current-kernel'), dict) else st.get('kversion')
        if k:
            kernels[name] = _txt(str(k).split(' #')[0], 80)
        # memory, swap, root file system
        mem = st.get('memory') if isinstance(st.get('memory'), dict) else {}
        p = _pct(mem.get('used'), mem.get('total'))
        lv = _level(p, 85, 95)
        if lv == 'ok':
            f.ok('capacity', 'capacity.memory', name, 'Memory %d%% used' % p)
        elif lv:
            f.add('capacity', 'capacity.memory', lv, name, 'Memory %d%% used' % p, 'High memory use leads to swapping, ballooning and OOM kills (ZFS ARC counts as used).',
                  'Move guests to another node, reduce guest memory, or cap the ZFS ARC (zfs_arc_max).')
        sw = st.get('swap') if isinstance(st.get('swap'), dict) else {}
        p = _pct(sw.get('used'), sw.get('total'))
        if p is not None and p >= 50:
            f.add('capacity', 'capacity.swap', 'warning', name, 'Swap %d%% used' % p, 'The node is short of memory.', 'Free memory on the node; consider vm.swappiness=10.')
        rf = st.get('rootfs') if isinstance(st.get('rootfs'), dict) else {}
        p = _pct(rf.get('used'), rf.get('total'))
        lv = _level(p, 80, 90)
        if lv == 'ok':
            f.ok('storage', 'storage.rootfs', name, 'Root file system %d%% used' % p)
        elif lv:
            f.add('storage', 'storage.rootfs', lv, name, 'Root file system %d%% used' % p, 'A full root file system stops pve-cluster, logging and updates.',
                  'Remove old kernels (apt autoremove), ISO images and backups from local storage.')
        # certificates
        certs = n.get('certificates')
        for cert in certs if isinstance(certs, list) else []:
            if not isinstance(cert, dict) or _num(cert.get('notafter')) is None:
                continue
            fn = _txt(cert.get('filename'), 80)
            days = (cert['notafter'] - now) / 86400
            if fn == 'pve-root-ca.pem' and days > 0:
                continue  # the cluster CA lives ten years; only its expiry matters
            if days <= 0:
                f.add('certificates', 'certificates.expiry', 'critical', name, '%s expired' % fn, '', 'Renew it: pvecm updatecerts --force, or order a new ACME certificate.')
            elif days <= 14:
                f.add('certificates', 'certificates.expiry', 'critical', name, '%s expires in %d days' % (fn, days), '', 'Renew it now (ACME: Certificates > Order Certificate).')
            elif days <= 30:
                f.add('certificates', 'certificates.expiry', 'warning', name, '%s expires in %d days' % (fn, days), '', 'Renew it, or check that ACME renewal works.')
            else:
                f.ok('certificates', 'certificates.expiry', name, '%s valid for %d more days' % (fn, days))
        # updates and repositories
        apt = n.get('apt')
        if isinstance(apt, list):
            if len(apt) >= 50:
                f.add('updates', 'updates.pending', 'warning', name, '%d package updates pending' % len(apt), 'The node is far behind on updates.',
                      'Update it with Node maintenance (guests are moved away and back).')
            elif apt:
                f.add('updates', 'updates.pending', 'info', name, '%d package updates pending' % len(apt), '', 'Plan a maintenance run (Virtualization > Node maintenance).')
            else:
                f.ok('updates', 'updates.pending', name, 'No pending updates')
        repos = n.get('repositories') if isinstance(n.get('repositories'), dict) else None
        if repos:
            std = {x.get('handle'): x.get('status') for x in repos.get('standard-repos') or [] if isinstance(x, dict)}
            sub = n.get('subscription') if isinstance(n.get('subscription'), dict) else {}
            active = str(sub.get('status', '')).lower() == 'active'
            pve_on = [h for h, s in std.items() if s in (1, '1', True) and h in ('enterprise', 'no-subscription', 'test')]
            if std.get('enterprise') in (1, '1', True) and not active and sub:
                f.add('updates', 'updates.repository', 'warning', name, 'Enterprise repository enabled without an active subscription',
                      'apt update fails with 401 and the node receives no updates.',
                      'Disable the enterprise repository and enable no-subscription (Updates > Repositories), or add a subscription key.')
            elif not pve_on:
                f.add('updates', 'updates.repository', 'warning', name, 'No Proxmox VE package repository enabled', '',
                      'Enable the enterprise or no-subscription repository in Updates > Repositories.')
            elif 'test' in pve_on:
                f.add('updates', 'updates.repository', 'info', name, 'The pvetest repository is enabled', 'Test packages are not meant for production.', 'Disable pvetest.')
            else:
                f.ok('updates', 'updates.repository', name, 'Proxmox VE repository: %s' % ', '.join(pve_on))
            for info in repos.get('infos') or []:
                if isinstance(info, dict) and info.get('kind') == 'warning':
                    f.add('updates', 'updates.repository', 'info', name, 'Repository warning', _txt(info.get('message'), 300), 'Review Updates > Repositories on the node.')
        # physical disks
        for dsk in n.get('disks') if isinstance(n.get('disks'), list) else []:
            if not isinstance(dsk, dict):
                continue
            dev = _txt(dsk.get('devpath'), 60)
            h = str(dsk.get('health') or '').upper()
            if h and h not in ('PASSED', 'OK', 'UNKNOWN'):
                f.add('disks', 'disks.smart', 'critical', name, '%s SMART health %s' % (dev, h), _txt(dsk.get('model'), 80),
                      'Replace the disk. If it is in a ZFS pool, use zpool replace after fitting the new one.')
            w = dsk.get('wearout')
            if _num(w) is not None and dsk.get('type') in ('ssd', 'nvme'):
                # Proxmox shows the remaining life in percent
                if w <= 10:
                    f.add('disks', 'disks.wearout', 'critical', name, '%s has %d%% life left' % (dev, w), _txt(dsk.get('model'), 80), 'Replace this SSD soon.')
                elif w <= 25:
                    f.add('disks', 'disks.wearout', 'warning', name, '%s has %d%% life left' % (dev, w), _txt(dsk.get('model'), 80), 'Plan to replace this SSD.')
        # replication on this node
        for job in n.get('replication') if isinstance(n.get('replication'), list) else []:
            if isinstance(job, dict) and (job.get('error') or (_num(job.get('fail_count')) or 0) > 0):
                f.add('storage', 'storage.replication', 'warning', name, 'Replication %s failing' % _txt(job.get('id'), 40),
                      _txt(job.get('error'), 300), 'Check free space on the target pool and the job log (Datacenter > Replication).')
        # storage active on this node
        for s in n.get('storage') if isinstance(n.get('storage'), list) else []:
            if isinstance(s, dict) and s.get('enabled') in (1, '1', True) and s.get('active') not in (1, '1', True):
                f.add('storage', 'storage.inactive', 'warning', name, 'Storage %s is not active' % _txt(s.get('storage'), 64),
                      'Guests on it cannot start here.', 'Check the mount, the network share or the pool.')
        # ZFS
        for pool in n.get('zfs') if isinstance(n.get('zfs'), list) else []:
            if isinstance(pool, dict):
                _zfs(f, name, pool, (n.get('zfs_detail') or {}).get(pool.get('name')), now)

    # cluster-wide consistency
    if len(set(versions.values())) > 1:
        f.add('updates', 'updates.versions', 'warning', 'Cluster', 'Nodes run different Proxmox VE versions',
              ', '.join('%s %s' % kv for kv in sorted(versions.items())), 'Bring every node to the same version (Node maintenance, one node at a time).')
    elif versions:
        f.ok('updates', 'updates.versions', 'Cluster', 'Every node runs Proxmox VE %s' % next(iter(versions.values())))
    if len(set(kernels.values())) > 1:
        f.add('updates', 'updates.kernels', 'info', 'Cluster', 'Nodes run different kernels', ', '.join('%s %s' % kv for kv in sorted(kernels.items())),
              'Reboot nodes that installed a new kernel (Node maintenance restarts them one at a time).')
    major = None
    v = raw.get('version') if isinstance(raw.get('version'), dict) else {}
    try:
        major = int(str(v.get('version') or next(iter(versions.values()), '')).split('.')[0])
    except (ValueError, StopIteration):
        pass
    if major is not None and major in EOL:
        end = datetime.datetime.strptime(EOL[major], '%Y-%m-%d').timestamp()
        if now > end:
            f.add('updates', 'updates.eol', 'critical', 'Cluster', 'Proxmox VE %d is end of life since %s' % (major, EOL[major]),
                  'It no longer receives security updates.', 'Upgrade to the current major release (pve%dto%d checklist first).' % (major, major + 1))
        elif end - now < 120 * 86400:
            f.add('updates', 'updates.eol', 'warning', 'Cluster', 'Proxmox VE %d reaches end of life on %s' % (major, EOL[major]), '', 'Plan the major upgrade.')
    if len(set(tzs.values())) > 1:
        f.add('time', 'time.timezone', 'info', 'Cluster', 'Nodes use different time zones', ', '.join('%s %s' % kv for kv in sorted(tzs.items())),
              'Use one time zone on every node so logs and schedules line up.')
    if len({c[0] for c in dnsconf.values()}) > 1 or len({c[1] for c in dnsconf.values()}) > 1:
        f.add('dns', 'dns.consistent', 'info', 'Cluster', 'Nodes use different DNS servers or search domains',
              '; '.join('%s: %s%s' % (k, ', '.join(v[0]) or 'none', ' (search %s)' % v[1] if v[1] else '') for k, v in sorted(dnsconf.items())),
              'Use the same DNS servers and search domain on every node.')
    if len(set(str(s) for s in subnets.values())) > 1:
        f.add('network', 'network.subnet', 'info', 'Cluster', 'Cluster addresses are in different subnets',
              ', '.join('%s %s' % (k, v) for k, v in sorted(subnets.items())), 'Corosync works best on one flat, low-latency network.')

    _capacity(f, nodes, online, guests, resources)
    _ha(f, raw, guests, storage_cfg)
    _backup(f, raw, guests, pbs)
    return f.rows


def _zfs(f, node, pool, detail, now):
    name = _txt(pool.get('name'), 64)
    subj = '%s / %s' % (node, name)
    health = str(pool.get('health') or (detail or {}).get('state') or '').upper()
    if health == 'ONLINE':
        f.ok('zfs', 'zfs.health', subj, 'Pool is ONLINE')
    else:
        f.add('zfs', 'zfs.health', 'critical' if health in ('FAULTED', 'UNAVAIL', 'SUSPENDED', 'REMOVED') else 'warning', subj, 'Pool is %s' % (health or 'in an unknown state'),
              _txt((detail or {}).get('status'), 400), _txt((detail or {}).get('action'), 400) or 'Run zpool status -v %s on %s and replace the failed device.' % (name, node))
    p = _pct(pool.get('alloc'), pool.get('size'))
    lv = _level(p, 80, 90)
    if lv == 'ok':
        f.ok('zfs', 'zfs.capacity', subj, '%d%% allocated' % p)
    elif lv:
        f.add('zfs', 'zfs.capacity', lv, subj, '%d%% allocated' % p, 'ZFS slows down sharply when a pool is nearly full, and snapshots stop working when it is full.',
              'Delete old snapshots, move guests, or add a vdev of the same layout.')
    frag = _num(pool.get('frag'))
    if frag is not None and frag >= 50:
        f.add('zfs', 'zfs.fragmentation', 'warning' if frag >= 70 else 'info', subj, '%d%% free-space fragmentation' % frag,
              'Writes get slower as free space fragments.', 'Keep the pool below 80% full; fragmentation only falls when data is rewritten.')
    dedup = _num(pool.get('dedup'))
    if dedup is not None and dedup > 1.0:
        f.add('zfs', 'zfs.dedup', 'info', subj, 'Deduplication is in use (ratio %.2f)' % dedup, 'The dedup table needs a lot of RAM.', 'Make sure the node has memory for the DDT.')
    if not isinstance(detail, dict):
        return
    errs = str(detail.get('errors') or '')
    if errs and 'No known data errors' not in errs:
        f.add('zfs', 'zfs.errors', 'critical', subj, 'Data errors reported', _txt(errs, 300), 'Run zpool status -v %s; restore the listed files from backup, then zpool clear.' % name)
    bad = [(k, d) for k, d in _walk(detail.get('children')) if any((_num(k.get(x)) or 0) > 0 for x in ('read', 'write', 'cksum'))]
    if bad:
        f.add('zfs', 'zfs.device_errors', 'warning', subj, 'Device errors on %s' % ', '.join(_txt(k.get('name'), 60) for k, _ in bad[:4]),
              ', '.join('%s read %s write %s checksum %s' % (_txt(k.get('name'), 60), k.get('read'), k.get('write'), k.get('cksum')) for k, _ in bad[:4]),
              'Check the cable and the disk (SMART). If the errors come back after zpool clear, replace the disk.')
    vdevs = _vdevs(detail)
    plain = [v for v in vdevs if not re.match(r'(mirror|raidz|draid)', str(v.get('name')))]
    if vdevs and plain:
        f.add('zfs', 'zfs.redundancy', 'warning', subj, 'No redundancy' if len(plain) == len(vdevs) else 'Part of the pool has no redundancy',
              'Single-disk vdevs: %s. One failed disk loses the pool.' % ', '.join(_txt(v.get('name'), 60) for v in plain[:4]),
              'Attach a second disk to each single disk to make mirrors: zpool attach %s EXISTING NEW.' % name)
    elif vdevs:
        f.ok('zfs', 'zfs.redundancy', subj, 'Redundant layout (%s)' % ', '.join(sorted({re.sub(r'-[0-9]+$', '', str(v.get('name'))) for v in vdevs})))
    kind, age, rep = scrub_info(detail.get('scan'), now)
    if kind == 'never':
        f.add('zfs', 'zfs.scrub', 'warning', subj, 'Never scrubbed', 'Silent corruption is found only by a scrub.',
              'Run zpool scrub %s; Debian schedules one every second Sunday of the month (zfsutils-linux cron).' % name)
    elif kind == 'scrub' and age is not None and age > 35:
        f.add('zfs', 'zfs.scrub', 'warning', subj, 'Last scrub %d days ago' % age, '', 'Check the monthly scrub schedule (/etc/cron.d/zfsutils-linux) or run zpool scrub %s.' % name)
    elif kind == 'scrub':
        f.ok('zfs', 'zfs.scrub', subj, 'Scrubbed %s' % ('%d days ago' % age if age is not None else 'recently'))
    if rep:
        f.add('zfs', 'zfs.scrub', 'warning', subj, 'The last scrub repaired %s' % rep, 'A disk returned bad data.', 'Check device errors and SMART for this pool.')
    action = _txt(detail.get('action'), 300)
    if health == 'ONLINE' and 'zpool upgrade' in action:
        f.add('zfs', 'zfs.features', 'info', subj, 'New ZFS features are available', action,
              'zpool upgrade %s enables them. Do it only after every node runs the same ZFS version; on a boot pool with GRUB, check the Proxmox VE notes first.' % name)


def _capacity(f, nodes, online, guests, resources):
    nres = {r.get('node'): r for r in resources if isinstance(r, dict) and r.get('type') == 'node'}
    if len(online) < 2:
        return
    running = [g for g in guests if g.get('status') == 'running']
    need_mem = {}
    for g in running:
        need_mem[g.get('node')] = need_mem.get(g.get('node'), 0) + (_num(g.get('maxmem')) or 0)
    worst = None
    for r in online:
        name = r['name']
        load_mem = need_mem.get(name, 0)
        spare = 0
        for o in online:
            if o['name'] == name:
                continue
            x = nres.get(o['name']) or {}
            total, used = _num(x.get('maxmem')) or 0, _num(x.get('mem')) or 0
            spare += max(0, total * 0.9 - used)
        if load_mem > spare:
            worst = (name, load_mem, spare) if worst is None or load_mem - spare > worst[1] - worst[2] else worst
    if worst:
        g = 1024 ** 3
        f.add('capacity', 'capacity.failover', 'warning', worst[0], 'The cluster cannot absorb the loss of %s' % worst[0],
              'Its running guests are given %.0f GiB of memory; the other nodes have about %.0f GiB free.' % (worst[1] / g, worst[2] / g),
              'Keep enough free memory on the other nodes for the largest node (N+1), or add a node.')
    else:
        f.ok('capacity', 'capacity.failover', 'Cluster', 'Any one node can fail: the others have the memory for its guests')
    for r in online:
        x = nres.get(r['name']) or {}
        cores = _num(x.get('maxcpu'))
        vcpu = sum(_num(g.get('maxcpu')) or 0 for g in running if g.get('node') == r['name'])
        if cores and vcpu / cores > 4:
            f.add('capacity', 'capacity.vcpu', 'info', r['name'], '%d vCPUs on %d threads (%.1f:1)' % (vcpu, cores, vcpu / cores),
                  'High CPU overcommit adds latency when guests are busy.', 'Spread guests across nodes or lower vCPU counts.')
    for s in resources:
        if not isinstance(s, dict) or s.get('type') != 'storage' or s.get('status') != 'available':
            continue
        p = _pct(s.get('disk'), s.get('maxdisk'))
        lv = _level(p, 85, 95)
        if lv in ('warning', 'critical') and s.get('plugintype') != 'zfspool':  # ZFS pools are checked as pools
            f.add('storage', 'storage.usage', lv, '%s / %s' % (s.get('node'), s.get('storage')), 'Storage %d%% full' % p, '',
                  'Free space or extend the storage before guests stop on write errors.')


def _ha(f, raw, guests, storage_cfg):
    st = raw.get('ha_status') if isinstance(raw.get('ha_status'), list) else []
    res = raw.get('ha_resources') if isinstance(raw.get('ha_resources'), list) else []
    if not res:
        if len([g for g in guests if g.get('status') == 'running']) and len(raw.get('nodes') or {}) >= 3:
            f.add('ha', 'ha.none', 'info', 'Cluster', 'No guest is managed by HA',
                  'After a node failure its guests stay down until someone starts them elsewhere.', 'Add important guests to HA (Datacenter > HA > Add).')
        return
    master = next((x for x in st if isinstance(x, dict) and x.get('type') == 'master'), None)
    if not master or 'active' not in str(master.get('status')):
        f.add('ha', 'ha.manager', 'warning', 'Cluster', 'The HA manager is not active', _txt((master or {}).get('status'), 200), 'Check pve-ha-crm on the nodes.')
    else:
        f.ok('ha', 'ha.manager', 'Cluster', 'HA manager active')
    for x in st:
        if isinstance(x, dict) and x.get('type') == 'service' and str(x.get('state')) in ('error', 'fence', 'recovery'):
            f.add('ha', 'ha.resource', 'critical' if x.get('state') == 'error' else 'warning', _txt(x.get('sid'), 40), 'HA resource is in state %s' % x.get('state'),
                  _txt(x.get('status'), 200), 'Fix the cause in the task log, then set the resource to disabled and back to started.')
    reps = {str(j.get('guest')) for j in (raw.get('replication') or []) if isinstance(j, dict)}
    for sid, cfg in (raw.get('ha_configs') or {}).items():
        local = []
        for s in _storages_of(cfg):
            c = storage_cfg.get(s) or {}
            if not (c.get('shared') in (1, '1', True) or c.get('type') in SHARED_TYPES):
                local.append(s)
        vmid = sid.partition(':')[2]
        if not local:
            continue
        if all((storage_cfg.get(s) or {}).get('type') == 'zfspool' for s in local) and vmid in reps:
            f.add('ha', 'ha.storage', 'info', sid, 'HA guest on replicated local ZFS', 'After a failover it restarts with the data of the last replication.',
                  'Keep the replication interval short for this guest.')
        else:
            f.add('ha', 'ha.storage', 'warning', sid, 'HA guest uses local storage: ' + ', '.join(sorted(local)),
                  'HA cannot start it on another node when its node fails.', 'Move its disks to shared storage, or use ZFS with a replication job to every other node.')


def _backup(f, raw, guests, pbs):
    nb = raw.get('not_backed_up')
    if isinstance(nb, list):
        names = ['%s %s' % (x.get('vmid'), _txt(x.get('name'), 40)) for x in nb if isinstance(x, dict)]
        if names:
            f.add('backup', 'backup.coverage', 'warning', 'Cluster', '%d guests are in no backup job' % len(names), ', '.join(names[:12]) + (' …' if len(names) > 12 else ''),
                  'Add them to a backup job (Datacenter > Backup), or exclude them on purpose.')
        elif guests:
            f.ok('backup', 'backup.coverage', 'Cluster', 'Every guest is in a backup job')
    jobs = raw.get('backup_jobs')
    if isinstance(jobs, list) and guests and not [j for j in jobs if isinstance(j, dict) and j.get('enabled') not in (0, '0', False)]:
        f.add('backup', 'backup.jobs', 'warning', 'Cluster', 'No enabled backup job', '', 'Create a scheduled backup job, ideally to Proxmox Backup Server.')
    if not pbs and guests:
        f.add('backup', 'backup.pbs', 'info', 'HyperX RMM', 'Proxmox Backup Server is not connected to HyperX RMM',
              'Backup verification and recent-backup checks need it.', 'Connect it under Integrations > Proxmox VE & Backup Server.')


# ---------------------------------------------------------------------------------------------- report
def summarize(rows):
    counts = {s: sum(r['severity'] == s for r in rows) for s in SEVERITIES}
    score = max(0, 100 - sum(WEIGHT[r['severity']] for r in rows))
    areas = []
    for k, label in AREAS.items():
        rs = [r for r in rows if r['area'] == k]
        if rs:
            worst = next((s for s in SEVERITIES if any(r['severity'] == s for r in rs)), 'ok')
            areas.append(dict(key=k, label=label, worst=worst, **{s: sum(r['severity'] == s for r in rs) for s in SEVERITIES}))
    return dict(score=score, counts=counts, areas=areas)


def pools(raw):
    """Every ZFS pool with its layout, for the ZFS page."""
    out = []
    for node, n in sorted((raw.get('nodes') or {}).items()):
        for p in n.get('zfs') if isinstance(n.get('zfs'), list) else []:
            if not isinstance(p, dict):
                continue
            d = (n.get('zfs_detail') or {}).get(p.get('name'))
            tree = []
            for k, depth in _walk(d.get('children') if isinstance(d, dict) else []):
                tree.append(dict(name=_txt(k.get('name'), 80), depth=depth, state=_txt(k.get('state'), 20), read=_num(k.get('read')),
                                 write=_num(k.get('write')), cksum=_num(k.get('cksum')), msg=_txt(k.get('msg'), 120), leaf=bool(k.get('leaf'))))
            out.append(dict(node=node, name=_txt(p.get('name'), 64), health=_txt(p.get('health'), 20), size=_num(p.get('size')), alloc=_num(p.get('alloc')),
                            free=_num(p.get('free')), frag=_num(p.get('frag')), dedup=_num(p.get('dedup')),
                            scan=_txt((d or {}).get('scan'), 300) if isinstance(d, dict) else None,
                            errors=_txt((d or {}).get('errors'), 200) if isinstance(d, dict) else None,
                            status=_txt((d or {}).get('status'), 300) if isinstance(d, dict) else None, tree=tree))
    return out


def build(raw, endpoints=(), now=None, resolver=None, pbs=False):
    now = now or time.time()
    rows = analyze(raw, endpoints, now, resolver, pbs)
    order = {s: i for i, s in enumerate(SEVERITIES)}
    rows.sort(key=lambda r: (order[r['severity']], list(AREAS).index(r['area']), r['subject']))
    status = raw.get('status') if isinstance(raw.get('status'), list) else []
    cl = next((r for r in status if isinstance(r, dict) and r.get('type') == 'cluster'), None)
    nodes = [dict(name=_txt(r.get('name'), 63), ip=_txt(r.get('ip'), 45) or None, online=r.get('online') in (1, '1', True))
             for r in status if isinstance(r, dict) and r.get('type') == 'node']
    return dict(generated=now, cluster=dict(name=_txt(cl.get('name'), 63), quorate=cl.get('quorate') in (1, '1', True)) if cl else None,
                nodes=sorted(nodes, key=lambda n: n['name']), findings=rows, summary=summarize(rows), pools=pools(raw),
                areas=AREAS, unreadable=sorted(raw.get('errors') or {})[:40])


def report(force=False):
    c = px.load()
    px.need(px.configured(c), 'Connect Proxmox VE first')
    now = time.time()
    with LOCK:
        cached = CACHE['report']
        fresh = cached is not None and now - CACHE['at'] < CACHE_SECONDS
        if fresh and not (force and now - CACHE['forced'] >= FORCE_SECONDS):
            return dict(cached, cached=True)
        if force:
            CACHE['forced'] = now
    pve = px.PVE(c, timeout=15)
    raw = collect(lambda path: pve.call('GET', path))
    out = build(raw, c.get('endpoints') or (), time.time(), None, bool(px.pbs_conf(c)))
    with LOCK:
        CACHE.update(at=time.time(), report=out)
    return dict(out, cached=False)
