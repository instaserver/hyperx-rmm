"""HyperX RMM Proxmox management: ZFS pools, VLAN networks (SDN) and cluster wizards.

Loaded by hxproxmox.py (init(px) hands over the connector module).

Two tokens. The connector's everyday token can change nothing on the nodes (see role_privs() in hxproxmox). Changes
run with a second, optional *management token* (user hyperx-rmm-manage@pve, role HyperXRMM-Manage: Sys.Audit,
Sys.Modify, SDN.Audit, SDN.Allocate, Datastore.Allocate, Datastore.Audit), saved in the connector settings under
'manage' and never shown again. Without it every change is refused with the commands that create it.

Every change is a POST from the dashboard that hxrbac classifies as the 'proxmox.manage' permission (Proxmox changes),
which a role may put behind four-eyes approval. The dashboard also asks to type the pool or VNet name. Each change is
checked again here (the disks are unused, the pool holds no guest disks, the VNet carries no guest NIC), runs as a job
and is written to the audit log with its result.

  ZFS      create a pool from unused disks (single, mirror, RAID10, RAIDZ1-3; ashift, compression, add as storage);
           destroy a pool that holds no guest disks (never rpool; Proxmox VE 8 or later)
  VLANs    create a VLAN network as an SDN VNet in a VLAN zone (the zone is created on a bridge when needed) and apply
           SDN; delete a VNet no guest uses. Host interfaces are never edited, so the management network stays up.
  Cluster  read-only wizards: pre-flight checks and the exact commands to create a cluster, join a node and add a
           QDevice. Proxmox VE accepts these only from root on the nodes (no API token can), so HyperX RMM checks and
           prepares, and you paste the commands.
"""
import ipaddress, re, time

px = None
ROLE = 'HyperXRMM-Manage'
USER = 'hyperx-rmm-manage@pve'
TOKEN = USER + '!manage'
PRIVS = ('Sys.Audit', 'Sys.Modify', 'SDN.Audit', 'SDN.Allocate', 'Datastore.Allocate', 'Datastore.Audit')
NEEDED = {'zfs': [('Sys.Modify', '/nodes'), ('Datastore.Allocate', '/storage')], 'vlan': [('SDN.Allocate', '/sdn'), ('SDN.Audit', '/sdn')]}
FORBIDDEN = ('Permissions.Modify', 'User.Modify', 'Realm.Allocate', 'Sys.Console', 'VM.Allocate', 'VM.Console')
POOL = re.compile(r'[a-z][a-z0-9_-]{1,30}\Z')
SDN_ID = re.compile(r'[a-z][a-z0-9]{1,7}\Z')         # Proxmox VE SDN zone and VNet IDs
NODE = re.compile(r'[A-Za-z0-9][A-Za-z0-9.-]{0,62}\Z')
DEV = re.compile(r'/dev/[A-Za-z0-9/_.:-]{1,120}\Z')
HOST = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z')
CLUSTER = re.compile(r'[A-Za-z0-9-]{1,15}\Z')       # pvecm create: at most 15 characters
RAID_MIN = {'single': 1, 'mirror': 2, 'raid10': 4, 'raidz': 3, 'raidz2': 4, 'raidz3': 5}
COMPRESSION = ('on', 'lz4', 'zstd', 'off')
ACTIONS = ('manage_setup', 'manage_forget', 'zfs_create', 'zfs_destroy', 'vlan_create', 'vlan_delete')


def init(module):
    global px
    px = module


def need(ok, msg):
    px.need(ok, msg)


def _q(v):
    return px.q(v)


# ---------------------------------------------------------------------------------------------- management token
def conf(c=None):
    c = c if c is not None else px.load()
    m = c.get('manage')
    return m if isinstance(m, dict) and m.get('token_id') and m.get('secret') else None


def pve(c=None, timeout=60):
    c = c if c is not None else px.load()
    need(px.configured(c), 'Connect Proxmox VE first')
    m = conf(c)
    need(m, 'Changes need the management token: create it with the commands under Proxmox management > Management token')
    return px.PVE(dict(c, token_id=m['token_id'], secret=m['secret']), timeout=timeout)


def commands(token_id=None):
    t = token_id or TOKEN
    user, _, name = t.partition('!')
    return dict(create='\n'.join(['pveum role add %s -privs "%s"' % (ROLE, ','.join(PRIVS)),
                                  'pveum user add %s --comment "HyperX RMM changes"' % user,
                                  'pveum acl modify / -user %s -role %s' % (user, ROLE),
                                  'pveum user token add %s %s --privsep 0 --comment "HyperX RMM changes"' % (user, name)]),
                update='\n'.join(['pveum role modify %s -privs "%s"' % (ROLE, ','.join(PRIVS)),
                                  'pveum acl modify / -user %s -role %s' % (user, ROLE)]),
                remove='pveum user token remove %s %s' % (user, name), role=ROLE, privileges=','.join(PRIVS), user=user, token=t)


def report(perms):
    out = {}
    for k, privs in NEEDED.items():
        out[k] = [p for p, path in privs if not px.has(perms, path, p) and not px.has_any(perms, path, p)]
    return out


def status():
    c = px.load()
    m = conf(c)
    out = dict(configured=bool(m), token_id=(m or {}).get('token_id'), configured_at=(m or {}).get('configured_at'),
               configured_by=(m or {}).get('configured_by'), commands=commands((m or {}).get('token_id')), missing=None, error=None)
    if m and px.configured(c):
        try:
            out['missing'] = report(pve(c, 15).call('GET', '/access/permissions') or {})
        except px.Error as e:
            out['error'] = str(e)
    return out


def setup(d, actor):
    c = px.load()
    need(px.configured(c), 'Connect Proxmox VE first')
    token_id, secret = str(d.get('token_id', '')).strip(), str(d.get('secret', '')).strip()
    need(px.TOKEN_ID.fullmatch(token_id), 'Token ID must look like %s (user@realm!token)' % TOKEN)
    need(not token_id.startswith('root@'), 'Use a dedicated user, not root')
    need(token_id != c.get('token_id'), 'Use a second token, not the everyday HyperX RMM token')
    need(px.SECRET.fullmatch(secret), 'Secret must be the token value Proxmox showed (8-4-4-4-12 hex characters)')
    trial = px.PVE(dict(c, token_id=token_id, secret=secret), timeout=15)
    perms = trial.call('GET', '/access/permissions') or {}
    extra = sorted(p for p in FORBIDDEN if p in px.granted(perms))
    need(not extra, 'This token can do far more than HyperX RMM needs (%s). Use the %s role from the commands.' % (', '.join(extra), ROLE))
    missing = report(perms)
    need(any(not v for v in missing.values()), 'The token has none of the rights for changes yet (%s). Run the commands, then test again.'
         % ', '.join(sorted({p for v in missing.values() for p in v})))
    c['manage'] = dict(token_id=token_id, secret=secret, configured_at=time.time(), configured_by=px.clean(actor, 64))
    px.save(c)
    px.log('Proxmox management token saved token=%s actor=%s' % (token_id, px.clean(actor, 64)))
    px.audit_record('manage_setup', actor, token_id, 'ok', {'missing': missing})
    return dict(ok=True, missing=missing)


def forget(actor):
    c = px.load()
    old = (c.pop('manage', None) or {}).get('token_id')
    px.save(c)
    px.log('Proxmox management token removed actor=%s' % px.clean(actor, 64))
    px.audit_record('manage_forget', actor, old or '', 'ok', {})
    return dict(ok=True, commands=commands(old))


# ---------------------------------------------------------------------------------------------- ZFS
def _online_nodes(api):
    return {r.get('name') for r in api.call('GET', '/cluster/status') or [] if isinstance(r, dict) and r.get('type') == 'node' and r.get('online') in (1, '1', True)}


def unused_disks(api, node):
    rows = api.call('GET', '/nodes/%s/disks/list?include-partitions=0' % _q(node)) or []
    out = []
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict) or not DEV.fullmatch(str(r.get('devpath') or '')):
            continue
        used = str(r.get('used') or '').strip()
        if used and used.lower() != 'unused':
            continue
        if r.get('osdid') not in (None, -1, '-1') or r.get('mounted') in (1, '1', True):
            continue
        out.append(dict(devpath=r['devpath'], size=r.get('size') if isinstance(r.get('size'), int) else None, model=px.clean(r.get('model', ''), 60),
                        serial=px.clean(r.get('serial', ''), 40), type=px.clean(r.get('type', ''), 10), health=px.clean(r.get('health', ''), 20),
                        wearout=r.get('wearout') if isinstance(r.get('wearout'), int) else None))
    return out


def candidates():
    c = px.load()
    need(px.configured(c), 'Connect Proxmox VE first')
    api = px.PVE(c, timeout=20)
    out = {}
    for node in sorted(_online_nodes(api)):
        try:
            pools = [p.get('name') for p in api.call('GET', '/nodes/%s/disks/zfs' % _q(node)) or [] if isinstance(p, dict)]
            out[node] = dict(disks=unused_disks(api, node), pools=pools, error=None)
        except px.Error as e:
            out[node] = dict(disks=[], pools=[], error=str(e))
    return dict(nodes=out, raid=RAID_MIN, compression=COMPRESSION, management=bool(conf(c)))


def check_layout(raid, n):
    need(raid in RAID_MIN, 'Choose a layout: ' + ', '.join(RAID_MIN))
    need(n >= RAID_MIN[raid], '%s needs at least %d disks' % (raid, RAID_MIN[raid]))
    need(raid != 'raid10' or n % 2 == 0, 'RAID10 needs an even number of disks')
    need(raid != 'single' or n == 1, 'A single-disk pool takes one disk (it has no redundancy)')
    need(n <= 32, 'At most 32 disks per pool here')


def zfs_create(d, actor):
    node, name, raid = d.get('node'), d.get('name'), d.get('raidlevel')
    devices, ashift, comp = d.get('devices'), d.get('ashift', 12), d.get('compression', 'on')
    need(isinstance(node, str) and NODE.fullmatch(node), 'Choose a node')
    need(isinstance(name, str) and POOL.fullmatch(name) and name != 'rpool', 'Pool name: 2-31 lower-case letters, digits, - and _, starting with a letter (not rpool)')
    need(d.get('confirm') == name, 'Type the pool name to confirm')
    need(isinstance(devices, list) and devices and all(isinstance(x, str) and DEV.fullmatch(x) for x in devices) and len(set(devices)) == len(devices), 'Choose the disks')
    check_layout(raid, len(devices))
    need(type(ashift) is int and 9 <= ashift <= 16, 'ashift between 9 and 16 (12 for 4K disks)')
    need(comp in COMPRESSION, 'Compression: ' + ', '.join(COMPRESSION))
    api = pve()
    read = px.PVE(px.load(), timeout=20)
    need(node in _online_nodes(read), 'Node %s is not online' % node)
    free = {x['devpath'] for x in unused_disks(read, node)}
    busy = [x for x in devices if x not in free]
    need(not busy, 'Not unused on %s any more: %s' % (node, ', '.join(busy)))
    need(name not in [p.get('name') for p in read.call('GET', '/nodes/%s/disks/zfs' % _q(node)) or [] if isinstance(p, dict)], 'Pool %s already exists on %s' % (name, node))
    form = {'name': name, 'raidlevel': raid, 'devices': ','.join(devices), 'ashift': ashift, 'compression': comp,
            'add_storage': 1 if d.get('add_storage', True) is True else 0}
    detail = dict(node=node, pool=name, raidlevel=raid, devices=devices, ashift=ashift, compression=comp, add_storage=bool(form['add_storage']))

    def run(job):
        job.update(node=node, target=name)
        try:
            upid = api.call('POST', '/nodes/%s/disks/zfs' % _q(node), form)
            api.wait(node, upid, timeout=1800)
        except px.Error as e:
            px.audit_record('zfs_create', actor, '%s/%s' % (node, name), 'failed', dict(detail, error=str(e)))
            raise
        px.audit_record('zfs_create', actor, '%s/%s' % (node, name), 'ok', detail)
        px.log('ZFS pool %s created on %s (%s, %d disks) actor=%s' % (name, node, raid, len(devices), px.clean(actor, 64)))
        _refresh()
    return px.start_job('zfs_create', run)


def _guest_volumes(read, node, pool):
    """Storages that use the pool, and how many guest volumes they hold on the node."""
    found = []
    for s in read.call('GET', '/storage') or []:
        if not isinstance(s, dict) or s.get('type') != 'zfspool':
            continue
        p = str(s.get('pool') or '')
        if p != pool and not p.startswith(pool + '/'):
            continue
        n = 0
        try:
            rows = read.call('GET', '/nodes/%s/storage/%s/content' % (_q(node), _q(s.get('storage'))))
            n = len([r for r in rows or [] if isinstance(r, dict) and r.get('content') in ('images', 'rootdir')])
        except px.Error as e:
            if 'not active' not in str(e) and 'does not exist' not in str(e):
                raise
        found.append((s.get('storage'), n))
    return found


def zfs_destroy(d, actor):
    node, name = d.get('node'), d.get('name')
    need(isinstance(node, str) and NODE.fullmatch(node), 'Choose a node')
    need(isinstance(name, str) and POOL.fullmatch(name), 'Choose a pool')
    need(name != 'rpool', 'The boot pool (rpool) is never destroyed from HyperX RMM')
    need(d.get('confirm') == '%s/%s' % (node, name), 'Type %s/%s to confirm' % (node, name))
    api = pve()
    c = px.load()
    read = px.PVE(c, timeout=20)
    need(px.major_of(c.get('pve_version', '9')) >= 8, 'Destroying a pool through the API needs Proxmox VE 8 or later')
    pools = [p.get('name') for p in read.call('GET', '/nodes/%s/disks/zfs' % _q(node)) or [] if isinstance(p, dict)]
    need(name in pools, 'No pool %s on %s' % (name, node))
    used = _guest_volumes(read, node, name)
    held = [(s, n) for s, n in used if n]
    need(not held, 'Pool %s holds guest disks (%s). Move or delete them first.' % (name, ', '.join('%s: %d' % x for x in held)))
    detail = dict(node=node, pool=name, storages=[s for s, _ in used])

    def run(job):
        job.update(node=node, target=name)
        try:
            upid = api.call('DELETE', '/nodes/%s/disks/zfs/%s?cleanup-config=1&cleanup-disks=1' % (_q(node), _q(name)))
            api.wait(node, upid, timeout=900)
        except px.Error as e:
            px.audit_record('zfs_destroy', actor, '%s/%s' % (node, name), 'failed', dict(detail, error=str(e)))
            raise
        px.audit_record('zfs_destroy', actor, '%s/%s' % (node, name), 'ok', detail)
        px.log('ZFS pool %s destroyed on %s actor=%s' % (name, node, px.clean(actor, 64)))
        _refresh()
    return px.start_job('zfs_destroy', run)


# ---------------------------------------------------------------------------------------------- VLAN networks (SDN)
def vlan_create(d, actor):
    vlan, vnet, alias = d.get('vlan'), d.get('vnet'), str(d.get('alias') or '').strip()
    zone, bridge = d.get('zone'), d.get('bridge')
    need(type(vlan) is int and 1 <= vlan <= 4094, 'VLAN ID must be 1-4094')
    need(isinstance(vnet, str) and SDN_ID.fullmatch(vnet), 'VNet name: 2-8 lower-case letters and digits, starting with a letter')
    need(d.get('confirm') == vnet, 'Type the VNet name to confirm')
    need(not alias or (len(alias) <= 40 and alias.isprintable()), 'Alias: up to 40 characters')
    need(isinstance(zone, str) and SDN_ID.fullmatch(zone), 'Zone name: 2-8 lower-case letters and digits')
    api = pve()
    read = px.PVE(px.load(), timeout=20)
    zones = {z.get('zone'): z for z in api.call('GET', '/cluster/sdn/zones') or [] if isinstance(z, dict)}
    vnets = [v for v in api.call('GET', '/cluster/sdn/vnets') or [] if isinstance(v, dict)]
    need(vnet not in {v.get('vnet') for v in vnets}, 'VNet %s already exists' % vnet)
    same = [v.get('vnet') for v in vnets if v.get('zone') == zone and str(v.get('tag')) == str(vlan)]
    need(not same, 'VLAN %d already has a VNet in zone %s (%s)' % (vlan, zone, ', '.join(same)))
    new_zone = zone not in zones
    if new_zone:
        need(isinstance(bridge, str) and re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{0,15}', bridge), 'Name the bridge the new VLAN zone uses (for example vmbr0)')
        nodes = _online_nodes(read)
        lacking = sorted(n for n in nodes if bridge not in {i.get('iface') for i in read.call('GET', '/nodes/%s/network' % _q(n)) or [] if isinstance(i, dict)})
        need(not lacking, 'Bridge %s is missing on %s' % (bridge, ', '.join(lacking)))
    else:
        need(zones[zone].get('type') in ('vlan', 'qinq'), 'Zone %s is a %s zone; choose a VLAN zone' % (zone, zones[zone].get('type')))
    detail = dict(vlan=vlan, vnet=vnet, zone=zone, alias=alias or None, new_zone=bool(new_zone), bridge=bridge if new_zone else zones[zone].get('bridge'))

    def run(job):
        job.update(target=vnet)
        try:
            if new_zone:
                api.call('POST', '/cluster/sdn/zones', {'zone': zone, 'type': 'vlan', 'bridge': bridge})
            form = {'vnet': vnet, 'zone': zone, 'tag': vlan}
            if alias:
                form['alias'] = alias
            api.call('POST', '/cluster/sdn/vnets', form)
            api.call('PUT', '/cluster/sdn', {})
        except px.Error as e:
            px.audit_record('vlan_create', actor, vnet, 'failed', dict(detail, error=str(e)))
            raise
        if alias:
            try:
                px.NET.set_label({'vlan': vlan, 'label': alias}, actor)
            except px.Error:
                pass
        px.audit_record('vlan_create', actor, vnet, 'ok', detail)
        px.log('SDN VNet %s (VLAN %d, zone %s) created actor=%s' % (vnet, vlan, zone, px.clean(actor, 64)))
        _refresh()
    return px.start_job('vlan_create', run)


def vlan_delete(d, actor):
    vnet = d.get('vnet')
    need(isinstance(vnet, str) and SDN_ID.fullmatch(vnet), 'Choose a VNet')
    need(d.get('confirm') == vnet, 'Type the VNet name to confirm')
    api = pve()
    c = px.load()
    need(vnet in {v.get('vnet') for v in api.call('GET', '/cluster/sdn/vnets') or [] if isinstance(v, dict)}, 'No VNet %s' % vnet)
    read = px.PVE(c, timeout=20)
    users = []
    for vmid, cfg in px.NET.collect(lambda p: read.call('GET', p)).get('configs', {}).items():
        for k, v in cfg.items():
            if px.NET.NET_KEY.fullmatch(str(k)) and px.NET.parse_nic(k, v, 'qemu')['bridge'] == vnet:
                users.append('%s %s' % (vmid, k))
    need(not users, 'VNet %s is used by %s. Move those NICs first.' % (vnet, ', '.join(users[:8])))

    def run(job):
        job.update(target=vnet)
        try:
            api.call('DELETE', '/cluster/sdn/vnets/%s' % _q(vnet))
            api.call('PUT', '/cluster/sdn', {})
        except px.Error as e:
            px.audit_record('vlan_delete', actor, vnet, 'failed', {'error': str(e)})
            raise
        px.audit_record('vlan_delete', actor, vnet, 'ok', {})
        px.log('SDN VNet %s deleted actor=%s' % (vnet, px.clean(actor, 64)))
        _refresh()
    return px.start_job('vlan_delete', run)


def _refresh():
    for m in (px.HEALTH, px.NET):
        with m.LOCK:
            m.CACHE['at'] = 0


# ---------------------------------------------------------------------------------------------- cluster wizards
def _ip(v):
    try:
        return ipaddress.ip_address(str(v))
    except ValueError:
        return None


def plan(d):
    """Pre-flight checks and the commands for create, join or qdevice. Read-only."""
    kind = d.get('kind')
    need(kind in ('create', 'join', 'qdevice'), 'Choose create, join or qdevice')
    rep = px.HEALTH.report(False)
    resolver = px.HEALTH.Resolver()
    nodes, cl = rep['nodes'], rep['cluster']
    checks, cmds = [], []

    def chk(ok, text, fix=''):
        checks.append(dict(ok=bool(ok), text=text, fix='' if ok else fix))

    def blocking(names):
        return [f for f in rep['findings'] if f['severity'] in ('critical', 'warning') and f['area'] in ('network', 'dns', 'time', 'cluster')
                and (f['subject'] in names or not names)]

    def link_args(prefix=''):
        out = []
        for i in (0, 1):
            v = d.get('link%d' % i)
            if v in (None, ''):
                continue
            need(_ip(v), 'link%d must be an IP address' % i)
            out.append('--link%d %s' % (i, v))
        return ' '.join(out)

    if kind == 'create':
        need(cl is None, 'These nodes are already in cluster %s' % (cl or {}).get('name'))
        name = d.get('name')
        need(isinstance(name, str) and CLUSTER.fullmatch(name), 'Cluster name: 1-15 letters, digits and -')
        need(len(nodes) == 1, 'Connect HyperX RMM to the node that creates the cluster')
        n = nodes[0]
        bad = blocking([n['name']])
        chk(not bad, 'Address, DNS and time of %s are healthy' % n['name'], '; '.join(f['title'] for f in bad))
        args = link_args() or ('--link0 %s' % n['ip'] if n.get('ip') else '')
        chk(bool(args), 'Cluster link address chosen', 'Give the address for corosync (link0); a second link on another network is better')
        chk(bool(d.get('link1')), 'A second corosync link (link1) on another network', 'Optional but recommended: give link1 so one failed switch cannot cost quorum')
        cmds.append(dict(where='on %s, as root' % n['name'], text='pvecm create %s %s\npvecm status' % (name, args)))
    elif kind == 'join':
        need(cl is not None, 'Create the cluster first')
        name, addr = str(d.get('node') or '').strip(), str(d.get('address') or '').strip()
        need(HOST.fullmatch(name) and '.' not in name, 'Name of the joining node (its host name, without the domain)')
        need(_ip(addr), 'Address of the joining node')
        need(name.lower() not in {x['name'].lower() for x in nodes}, 'A node named %s is already in the cluster' % name)
        chk(addr not in {x.get('ip') for x in nodes}, 'Address %s is not used by a cluster node' % addr, 'Each node needs its own address')
        online = [x for x in nodes if x['online']]
        chk(len(online) == len(nodes), 'Every cluster node is online', 'Bring all nodes online before adding one')
        chk(cl.get('quorate'), 'Cluster is quorate', 'Fix quorum first')
        same = [x for x in nodes if x.get('ip') and _ip(x['ip']) and _ip(addr) and _ip(x['ip']).version == _ip(addr).version
                and ipaddress.ip_network('%s/24' % x['ip'], strict=False) == ipaddress.ip_network('%s/24' % addr, strict=False)]
        chk(bool(same), 'The address is in the cluster network', 'The joining node should be on the same network as the cluster links')
        try:
            fwd = resolver.forward(name + ('.' + d['domain'] if d.get('domain') else ''))
        except OSError:
            fwd = None
        chk(fwd and addr in fwd, 'DNS: %s resolves to %s' % (name, addr), 'Add an A record for %s -> %s' % (name, addr))
        try:
            ptr = resolver.reverse(addr)
        except OSError:
            ptr = None
        chk(ptr and ptr.split('.')[0].lower() == name.lower(), 'DNS: PTR of %s names %s' % (addr, name), 'Add a PTR record %s -> %s' % (addr, name))
        bad = blocking([x['name'] for x in nodes])
        chk(not bad, 'Address, DNS and time of the cluster nodes are healthy', '; '.join(f['title'] for f in bad[:5]))
        versions = sorted({f['title'].split()[-1] for f in rep['findings'] if f['check'] == 'updates.versions' and f['severity'] == 'ok'})
        target = online[0] if online else nodes[0]
        args = link_args() or '--link0 %s' % addr
        cmds.append(dict(where='on %s, before joining' % name, text='\n'.join([
            '# same Proxmox VE version as the cluster%s; no guests on this node; static address %s' % (' (%s)' % versions[0] if versions else '', addr),
            "grep -E '^%s[[:space:]]' /etc/hosts || echo '%s %s.example.com %s'   # replace example.com with your domain" % (re.escape(addr), addr, name, name),
            'apt update && apt full-upgrade', 'qm list; pct list   # must both be empty'])))
        cmds.append(dict(where='on %s, as root' % name, text='pvecm add %s %s\npvecm status' % (target.get('ip') or target['name'], args)))
    else:
        need(cl is not None, 'A QDevice is for a cluster')
        host = str(d.get('address') or '').strip()
        need(_ip(host) or HOST.fullmatch(host), 'Address of the QDevice host')
        count = len(nodes)
        chk(count % 2 == 0, '%d nodes: a QDevice breaks ties' % count, 'With an odd number of nodes a QDevice does not help; Proxmox advises against it')
        has_q = any(f['check'] == 'cluster.qdevice' for f in rep['findings'])
        chk(not has_q, 'No QDevice configured yet', 'Remove the old one first: pvecm qdevice remove')
        if not _ip(host):
            try:
                ok = bool(resolver.forward(host))
            except OSError:
                ok = False
            chk(ok, 'DNS: %s resolves' % host, 'Use an address, or add a DNS record for the QDevice host')
        chk(cl.get('quorate'), 'Cluster is quorate', 'Fix quorum first')
        cmds.append(dict(where='on the QDevice host (a small Debian system outside the cluster), as root', text='apt update && apt install corosync-qnetd'))
        cmds.append(dict(where='on every cluster node, as root', text='apt update && apt install corosync-qdevice'))
        cmds.append(dict(where='on one cluster node, as root (needs root SSH to the QDevice host once)', text='pvecm qdevice setup %s\npvecm status' % host))
    return dict(kind=kind, checks=checks, ready=all(c['ok'] for c in checks if not c['text'].startswith('A second corosync link')), commands=cmds,
                note='Proxmox VE accepts cluster changes only from root on the nodes, so HyperX RMM checks and prepares them; paste the commands yourself.')


def handle(a, d, actor):
    if a == 'manage_setup':
        return setup(d, actor)
    if a == 'manage_forget':
        return forget(actor)
    if a == 'zfs_create':
        return zfs_create(d, actor)
    if a == 'zfs_destroy':
        return zfs_destroy(d, actor)
    if a == 'vlan_create':
        return vlan_create(d, actor)
    if a == 'vlan_delete':
        return vlan_delete(d, actor)
    raise px.Error('Unknown action')
