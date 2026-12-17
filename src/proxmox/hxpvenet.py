"""HyperX RMM Proxmox: networks, VLANs and guest network identification, cross-checked with UniFi.

Loaded by hxproxmox.py (init(px) hands over the connector module). Read-only towards Proxmox: it reads each node's
interfaces (bridges, VLAN-aware bridges and their VLAN ranges, VLAN interfaces, bonds), the SDN zones and VNets, and
every guest's network devices (MAC, bridge, VLAN tag, trunks, firewall, link state). Running guests' addresses come
from the QEMU guest agent or the container's interfaces when the token may read them.

UniFi Network (an optional appliance integration in Command) hands over its networks and connected clients (names,
VLAN IDs, MAC and IP addresses only, never credentials) through the 'unifi_facts' action; they are kept in
unifi.json next to the connector's settings. The cross-check then names each guest NIC as UniFi sees it (IP, client
name, uplink device) and flags VLANs that one side has and the other lacks.

VLAN labels (names for VLAN IDs, shown everywhere) are saved in the connector settings under 'vlan_labels'. Changing
them needs the Proxmox permission (the dashboard relays the 'net_label' action).
"""
import json, os, re, threading, time

px = None
CACHE_SECONDS = 120
FORCE_SECONDS = 20
PARALLEL = 6
MAX_GUESTS = 1500
UNIFI_STALE = 3600            # UniFi facts older than this are shown as stale
LABEL = re.compile(r'[^\x00-\x1f\x7f]{1,40}\Z')
MAC = re.compile(r'([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})')
NET_KEY = re.compile(r'net[0-9]{1,2}\Z')
PROXMOX_OUI = ('bc:24:11',)   # MAC prefix Proxmox VE gives new virtual NICs
LOCK = threading.Lock()
CACHE = {'at': 0, 'report': None, 'forced': 0}


def init(module):
    global px
    px = module


def _txt(v, n=120):
    return ''.join(c for c in str(v if v is not None else '') if c.isprintable())[:n]


def _q(v):
    import urllib.parse
    return urllib.parse.quote(str(v), safe='')


def _int(v):
    try:
        return int(str(v))
    except (TypeError, ValueError):
        return None


def vid_set(spec, default=None):
    """'2-4094' or '10 20 30-40' (bridge-vids) -> set of VLAN IDs. None/empty -> default."""
    if spec in (None, ''):
        return default
    out = set()
    for part in re.split(r'[\s,;]+', str(spec).strip()):
        a, _, b = part.partition('-')
        a, b = _int(a), _int(b) if b else _int(a)
        if a is not None and b is not None and 1 <= a <= b <= 4094:
            out.update(range(a, b + 1))
    return out


def parse_nic(key, value, kind):
    """One netX line of a guest config -> dict(nic, mac, model, bridge, vlan, trunks, firewall, link_down, ip)."""
    parts = [p for p in str(value).split(',') if p]
    d = {}
    for p in parts:
        k, _, v = p.partition('=')
        d[k.strip()] = v.strip()
    out = dict(nic=key, mac=None, model=None, bridge=d.get('bridge') or None, vlan=_int(d.get('tag')),
               trunks=sorted(vid_set(d.get('trunks', '').replace(';', ' ')) or [])[:64] or None,
               firewall=d.get('firewall') == '1', link_down=d.get('link_down') == '1', name=None, ip=None)
    if kind == 'lxc':
        out.update(mac=(d.get('hwaddr') or '').lower() or None, model='veth', name=d.get('name') or None,
                   ip=[x for x in (d.get('ip'), d.get('ip6')) if x and x not in ('dhcp', 'auto', 'manual')] or None)
    else:
        for model in ('virtio', 'e1000', 'e1000e', 'rtl8139', 'vmxnet3', 'ne2k_pci', 'pcnet', 'i82551', 'i82557b', 'i82559er', 'ne2k_isa'):
            if model in d:
                out['model'] = model
                m = MAC.match(d[model] or '')
                out['mac'] = m.group(1).lower() if m else None
                break
    return out


# ---------------------------------------------------------------------------------------------- UniFi facts
def unifi_file():
    return px.STATE / 'unifi.json'


def unifi_save(d, uid):
    """From Command (root) only: the UniFi networks and clients of one UniFi system."""
    px.need(uid == 0, 'UniFi facts come from the Command service only')
    system = _txt(d.get('system'), 63)
    sites = d.get('sites')
    px.need(system and isinstance(sites, list) and len(sites) <= 50, 'Invalid UniFi facts')
    clean_sites = []
    for s in sites:
        if not isinstance(s, dict):
            continue
        nets = [dict(name=_txt(n.get('name'), 60), vlan=n.get('vlan') if isinstance(n.get('vlan'), int) and 1 <= n['vlan'] <= 4094 else None,
                     enabled=n.get('enabled') is not False) for n in (s.get('networks') or [])[:500] if isinstance(n, dict)]
        cls = []
        for c in (s.get('clients') or [])[:5000]:
            if isinstance(c, dict) and MAC.fullmatch(str(c.get('mac') or '')):
                cls.append(dict(mac=c['mac'].lower(), ip=_txt(c.get('ip'), 45) or None, name=_txt(c.get('name'), 60) or None,
                                type=_txt(c.get('type'), 20) or None, uplink=_txt(c.get('uplink'), 60) or None))
        clean_sites.append(dict(site=_txt(s.get('site'), 60), networks=nets, clients=cls))
    all_ = unifi_load()
    all_[system] = dict(at=time.time(), sites=clean_sites)
    for k in [k for k, v in all_.items() if time.time() - v.get('at', 0) > 7 * 86400]:
        all_.pop(k)
    px.STATE.mkdir(mode=0o700, exist_ok=True)
    t = unifi_file().with_name('unifi.json.tmp')
    fd = os.open(t, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(all_, f)
    os.replace(t, unifi_file())
    with LOCK:
        CACHE['at'] = 0
    return dict(ok=True, sites=len(clean_sites))


def unifi_load():
    try:
        d = json.loads(unifi_file().read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


# ---------------------------------------------------------------------------------------------- collect
def collect(get, parallel=PARALLEL):
    raw = {'errors': {}, 'nodes': {}, 'configs': {}, 'addresses': {}}

    def one(key, path, into):
        try:
            into[key] = get(path)
        except Exception as e:  # noqa: BLE001
            raw['errors'][path] = _txt(e, 200)

    one('status', '/cluster/status', raw)
    one('guests', '/cluster/resources?type=vm', raw)
    one('zones', '/cluster/sdn/zones', raw)
    one('vnets', '/cluster/sdn/vnets', raw)
    status = raw.get('status') if isinstance(raw.get('status'), list) else []
    for r in status:
        if isinstance(r, dict) and r.get('type') == 'node' and isinstance(r.get('name'), str):
            raw['nodes'][r['name']] = {'online': r.get('online') in (1, '1', True)}
    for name, n in raw['nodes'].items():
        if n['online']:
            one('network', '/nodes/%s/network' % _q(name), n)
    guests = [g for g in (raw.get('guests') or []) if isinstance(g, dict) and g.get('type') in ('qemu', 'lxc') and _int(g.get('vmid'))
              and isinstance(g.get('node'), str) and g.get('template') not in (1, '1', True)][:MAX_GUESTS]

    def guest(g):
        vmid, typ, node = _int(g['vmid']), g['type'], g['node']
        if not raw['nodes'].get(node, {}).get('online'):
            return
        b = '/nodes/%s/%s/%d' % (_q(node), typ, vmid)
        box = {}
        one('c', b + '/config', box)
        cfg = box.get('c') if isinstance(box.get('c'), dict) else None
        if cfg is None:
            return
        raw['configs'][vmid] = cfg
        if g.get('status') != 'running':
            return
        if typ == 'qemu' and re.match(r'(1|enabled=1)', str(cfg.get('agent') or '')):
            one('a', b + '/agent/network-get-interfaces', box)
            res = box.get('a')
            res = res.get('result') if isinstance(res, dict) else res
            raw['addresses'][vmid] = agent_addresses(res)
        elif typ == 'lxc':
            one('a', b + '/interfaces', box)
            raw['addresses'][vmid] = lxc_addresses(box.get('a'))

    for i in range(0, len(guests), parallel):
        ts = [threading.Thread(target=guest, args=(g,), daemon=True) for g in guests[i:i + parallel]]
        for t in ts:
            t.start()
        for t in ts:
            t.join(60)
    return raw


def agent_addresses(res):
    """QEMU guest agent network-get-interfaces -> {mac: [ip, ...]} (loopback and link-local left out)."""
    out = {}
    for i in res if isinstance(res, list) else []:
        if not isinstance(i, dict):
            continue
        mac = str(i.get('hardware-address') or '').lower()
        if not MAC.fullmatch(mac) or mac == '00:00:00:00:00:00':
            continue
        ips = []
        for a in i.get('ip-addresses') or []:
            ip = _txt((a or {}).get('ip-address'), 45)
            if ip and not ip.startswith(('127.', '::1', 'fe80:', '169.254.')):
                ips.append(ip)
        out[mac] = ips[:8]
    return out


def lxc_addresses(res):
    out = {}
    for i in res if isinstance(res, list) else []:
        if not isinstance(i, dict):
            continue
        mac = str(i.get('hwaddr') or '').lower()
        if not MAC.fullmatch(mac) or mac == '00:00:00:00:00:00':
            continue
        ips = []
        for k in ('inet', 'inet6'):
            v = i.get(k)
            for ip in (v if isinstance(v, list) else [v] if v else []):
                ip = _txt(str(ip).split('/')[0], 45)
                if ip and not ip.startswith(('127.', '::1', 'fe80:')):
                    ips.append(ip)
        for a in i.get('ip-addresses') or []:
            ip = _txt((a or {}).get('ip-address'), 45)
            if ip and ip not in ips and not ip.startswith(('127.', '::1', 'fe80:')):
                ips.append(ip)
        out[mac] = ips[:8]
    return out


# ---------------------------------------------------------------------------------------------- analyze
def analyze(raw, labels=None, unifi=None, now=None):
    now = now or time.time()
    labels = {int(k): v for k, v in (labels or {}).items() if _int(k)}
    unifi = unifi or {}
    findings = []

    def find(severity, subject, title, detail='', fix=''):
        findings.append(dict(area='network', severity=severity, subject=_txt(subject, 120), title=_txt(title, 200), detail=_txt(detail, 600), fix=_txt(fix, 600)))

    # bridges and VLAN interfaces per node
    bridges, vlan_ifaces, online = [], [], []
    for node, n in sorted(raw.get('nodes', {}).items()):
        if not n.get('online'):
            continue
        online.append(node)
        for i in n.get('network') if isinstance(n.get('network'), list) else []:
            if not isinstance(i, dict):
                continue
            typ = str(i.get('type') or '')
            if typ in ('bridge', 'OVSBridge'):
                aware = i.get('bridge_vlan_aware') in (1, '1', True) or typ == 'OVSBridge'
                bridges.append(dict(node=node, name=_txt(i.get('iface'), 32), type=typ, vlan_aware=aware,
                                    vids=_txt(i.get('bridge_vids') or ('2-4094' if aware and typ == 'bridge' else ''), 120) or None,
                                    ports=_txt(i.get('bridge_ports') or i.get('ovs_ports'), 120) or None, address=_txt(i.get('cidr') or i.get('address'), 50) or None,
                                    comment=_txt(i.get('comments'), 120).strip() or None, active=i.get('active') in (1, '1', True)))
            elif typ in ('vlan', 'OVSIntPort') or re.fullmatch(r'.+\.[0-9]{1,4}', str(i.get('iface') or '')):
                tag = _int(i.get('vlan-id')) or _int(str(i.get('iface') or '').rsplit('.', 1)[-1]) or _int(i.get('ovs_tag'))
                vlan_ifaces.append(dict(node=node, name=_txt(i.get('iface'), 32), vlan=tag, device=_txt(i.get('vlan-raw-device'), 32) or None,
                                        address=_txt(i.get('cidr') or i.get('address'), 50) or None, comment=_txt(i.get('comments'), 120).strip() or None))
    by_bridge = {}
    for b in bridges:
        by_bridge.setdefault(b['name'], {})[b['node']] = b
    for name, per in sorted(by_bridge.items()):
        missing = [x for x in online if x not in per]
        if missing and len(online) > 1:
            find('warning', name, 'Bridge %s is missing on %s' % (name, ', '.join(missing)),
                 'Guests on this bridge cannot migrate or fail over to those nodes.', 'Create %s with the same settings on every node (System > Network), or use an SDN VNet.' % name)
        aware = {b['vlan_aware'] for b in per.values()}
        vids = {b['vids'] for b in per.values() if b['vlan_aware']}
        if len(aware) > 1 or len(vids) > 1:
            find('warning', name, 'Bridge %s is set up differently on the nodes' % name,
                 '; '.join('%s: %s%s' % (k, 'VLAN aware' if v['vlan_aware'] else 'not VLAN aware', ' (VLANs %s)' % v['vids'] if v['vids'] else '') for k, v in sorted(per.items())),
                 'Make the VLAN settings of the bridge the same on every node.')
    # SDN
    vnets = []
    for v in raw.get('vnets') if isinstance(raw.get('vnets'), list) else []:
        if isinstance(v, dict) and v.get('vnet'):
            vnets.append(dict(vnet=_txt(v.get('vnet'), 32), zone=_txt(v.get('zone'), 32), tag=_int(v.get('tag')), alias=_txt(v.get('alias'), 60) or None))
    zones = [dict(zone=_txt(z.get('zone'), 32), type=_txt(z.get('type'), 20), bridge=_txt(z.get('bridge'), 32) or None)
             for z in (raw.get('zones') if isinstance(raw.get('zones'), list) else []) if isinstance(z, dict)]
    zone_bridge = {z['zone']: z['bridge'] for z in zones}
    vnet_by = {v['vnet']: v for v in vnets}
    # UniFi
    u_nets, u_clients, u_sites, u_at = {}, {}, [], None
    for system, rec in sorted(unifi.items()):
        u_at = max(u_at or 0, rec.get('at') or 0)
        for s in rec.get('sites') or []:
            u_sites.append('%s / %s' % (system, s.get('site')))
            for nw in s.get('networks') or []:
                if nw.get('vlan'):
                    u_nets.setdefault(nw['vlan'], []).append(dict(name=nw.get('name'), site=s.get('site'), enabled=nw.get('enabled', True)))
            for c in s.get('clients') or []:
                u_clients[c['mac']] = dict(c, site=s.get('site'))
    # guests
    guests, macs, ips = [], {}, {}
    used = {}   # vlan -> set of guest ids
    rows = {(_int(g.get('vmid'))): g for g in (raw.get('guests') or []) if isinstance(g, dict)}
    vids_of = {(b['node'], b['name']): (b['vlan_aware'], vid_set(b['vids'], set(range(2, 4095)) if b['vlan_aware'] and b['type'] == 'bridge' else None)) for b in bridges}
    for vmid, cfg in sorted((raw.get('configs') or {}).items()):
        g = rows.get(vmid) or {}
        typ = g.get('type') or ('lxc' if 'hostname' in cfg else 'qemu')
        name = _txt(g.get('name') or cfg.get('name') or cfg.get('hostname'), 64)
        addrs = (raw.get('addresses') or {}).get(vmid) or {}
        nics = []
        for k in sorted(cfg, key=lambda k: _int(k[3:]) or 0):
            if not NET_KEY.fullmatch(str(k)):
                continue
            nic = parse_nic(k, cfg[k], typ)
            br = nic['bridge']
            vnet = vnet_by.get(br)
            if vnet and nic['vlan'] is None and vnet['tag']:
                nic['vlan'] = vnet['tag']
                nic['vnet'] = vnet['vnet']
            nic['vlan_label'] = labels.get(nic['vlan']) if nic['vlan'] else None
            if nic['mac']:
                ip_list = list(addrs.get(nic['mac']) or [])
                if not ip_list and nic.get('ip'):
                    ip_list = [str(x).split('/')[0] for x in nic['ip']]
                nic['ips'] = ip_list or None
                u = u_clients.get(nic['mac'])
                nic['unifi'] = dict(name=u.get('name'), ip=u.get('ip'), uplink=u.get('uplink'), site=u.get('site'), type=u.get('type')) if u else None
                macs.setdefault(nic['mac'], []).append('%s %s (%s)' % (vmid, name, k))
                for ip in ip_list:
                    ips.setdefault(ip, set()).add('%s %s' % (vmid, name))
                if u and u.get('ip') and ip_list and u['ip'] not in ip_list:
                    find('info', '%s %s' % (vmid, name), '%s: UniFi sees %s, the guest reports %s' % (k, u['ip'], ', '.join(ip_list)),
                         'The address changed recently, or the MAC address is used by another device.', 'Check the guest and the UniFi client list.')
            else:
                nic['ips'] = None
                nic['unifi'] = None
            v = nic['vlan']
            used.setdefault(v or 0, set()).add(vmid)
            node = g.get('node')
            aware, allowed = vids_of.get((node, br), (None, None))
            if br and (node, br) not in vids_of and br not in vnet_by and node in online:
                find('critical' if g.get('status') == 'running' else 'warning', '%s %s' % (vmid, name), '%s uses bridge %s, which %s does not have' % (k, br, node),
                     'The guest cannot start (or lost its network) on this node.', 'Create the bridge on %s or change the NIC to an existing bridge.' % node)
            elif v and aware and allowed is not None and v not in allowed:
                spec = next((b['vids'] for b in bridges if b['node'] == node and b['name'] == br), '') or ''
                find('warning', '%s %s' % (vmid, name), '%s is tagged VLAN %d, outside the VLANs of %s on %s (%s)' % (k, v, br, node, spec),
                     'The bridge drops the guest\'s traffic.', 'Add VLAN %d to bridge-vids of %s, or correct the tag.' % (v, br))
            if nic['link_down'] and g.get('status') == 'running':
                find('info', '%s %s' % (vmid, name), '%s is disconnected (link_down)' % k, '', 'Reconnect it in the guest\'s Hardware > Network Device if that is not intended.')
            nics.append(nic)
        guests.append(dict(vmid=vmid, name=name, type=typ, node=g.get('node'), status=_txt(g.get('status'), 20) or None, nics=nics))
    for mac, owners in sorted(macs.items()):
        if len(owners) > 1:
            find('critical', mac, 'MAC address %s is used by more than one NIC' % mac, ', '.join(owners), 'Give each NIC its own MAC address (remove the MAC to let Proxmox generate one).')
    for ip, owners in sorted(ips.items()):
        if len(owners) > 1:
            find('critical', ip, 'Address %s is reported by more than one guest' % ip, ', '.join(sorted(owners)), 'Fix the address conflict; check static addresses and DHCP reservations.')
    # VLAN overview
    vlans = {}

    def vl(v):
        return vlans.setdefault(v, dict(vlan=v, label=labels.get(v), unifi=[], sdn=[], interfaces=[], bridges=set(), guests=0))
    for v, gs in used.items():
        if v:
            vl(v)['guests'] = len(gs)
    for i in vlan_ifaces:
        if i['vlan']:
            vl(i['vlan'])['interfaces'].append('%s %s' % (i['node'], i['name']))
    for vn in vnets:
        if vn['tag']:
            vl(vn['tag'])['sdn'].append(vn['vnet'] + (' (%s)' % vn['alias'] if vn['alias'] else ''))
    for v, nets in u_nets.items():
        vl(v)['unifi'] = ['%s (%s)' % (x['name'], x['site']) if len(u_sites) > 1 else x['name'] for x in nets]
    for gst in guests:
        for nic in gst['nics']:
            if nic['vlan'] and nic['bridge']:
                vl(nic['vlan'])['bridges'].add(nic['bridge'])
    out_vlans = []
    for v, x in sorted(vlans.items()):
        x['bridges'] = sorted(x['bridges'])
        x['name'] = x['label'] or (u_nets.get(v) or [{}])[0].get('name') or next((vn['alias'] or vn['vnet'] for vn in vnets if vn['tag'] == v), None)
        if unifi and x['guests'] and v not in u_nets:
            find('warning', 'VLAN %d' % v, 'VLAN %d is used by %d guest%s but UniFi has no network for it' % (v, x['guests'], '' if x['guests'] == 1 else 's'),
                 'Switch ports that only carry UniFi networks will not pass this VLAN.', 'Create a network with VLAN ID %d in UniFi, or retag the guests.' % v)
        if unifi and v in u_nets and x['label'] and x['label'].strip().lower() != (u_nets[v][0].get('name') or '').strip().lower():
            find('info', 'VLAN %d' % v, 'Label "%s" differs from the UniFi network name "%s"' % (x['label'], u_nets[v][0].get('name')), '', 'Use one name in both places.')
        out_vlans.append(x)
    untagged = len(used.get(0, ()))
    # Proxmox-made MACs that UniFi sees but no guest here owns
    if u_clients:
        mine = set(macs)
        strays = [c for m, c in u_clients.items() if m.startswith(PROXMOX_OUI) and m not in mine]
        if strays:
            find('info', 'UniFi', '%d Proxmox virtual NIC%s on the network that belong to no guest of this cluster' % (len(strays), '' if len(strays) == 1 else 's'),
                 ', '.join('%s %s%s' % (c['mac'], c.get('ip') or '', ' (%s)' % c['name'] if c.get('name') else '') for c in strays[:10]),
                 'They belong to another Proxmox VE host or cluster that HyperX RMM does not know, or to a guest that was copied.')
    order = {'critical': 0, 'warning': 1, 'info': 2}
    findings.sort(key=lambda f: (order[f['severity']], f['subject']))
    return dict(generated=now, bridges=bridges, vlan_interfaces=vlan_ifaces, sdn=dict(zones=zones, vnets=vnets), vlans=out_vlans, untagged_guests=untagged,
                guests=guests, findings=findings, labels={str(k): v for k, v in sorted(labels.items())},
                unifi=dict(connected=bool(unifi), at=u_at, stale=bool(u_at and now - u_at > UNIFI_STALE), sites=u_sites,
                           clients=len(u_clients), networks=sum(len(v) for v in u_nets.values())),
                counts=dict(guests=len(guests), nics=sum(len(g['nics']) for g in guests), vlans=len(out_vlans), bridges=len(by_bridge),
                            identified=sum(1 for g in guests for n in g['nics'] if n.get('ips') or n.get('unifi'))),
                unreadable=sorted(raw.get('errors') or {})[:40])


# ---------------------------------------------------------------------------------------------- actions
def report(force=False):
    c = px.load()
    px.need(px.configured(c), 'Connect Proxmox VE first')
    now = time.time()
    with LOCK:
        cached = CACHE['report']
        if cached is not None and now - CACHE['at'] < CACHE_SECONDS and not (force and now - CACHE['forced'] >= FORCE_SECONDS):
            return dict(cached, cached=True)
        if force:
            CACHE['forced'] = now
    pve = px.PVE(c, timeout=15)
    out = analyze(collect(lambda p: pve.call('GET', p)), c.get('vlan_labels') or {}, unifi_load(), time.time())
    with LOCK:
        CACHE.update(at=time.time(), report=out)
    return dict(out, cached=False)


def set_label(d, actor):
    c = px.load()
    px.need(px.configured(c), 'Connect Proxmox VE first')
    v = d.get('vlan')
    px.need(type(v) is int and 1 <= v <= 4094, 'VLAN ID must be 1-4094')
    label = d.get('label')
    px.need(label is None or (isinstance(label, str) and (label.strip() == '' or LABEL.fullmatch(label.strip()))), 'A label has 1-40 characters')
    labels = dict(c.get('vlan_labels') or {})
    if label is None or not label.strip():
        labels.pop(str(v), None)
    else:
        px.need(str(v) in labels or len(labels) < 500, 'At most 500 VLAN labels')
        labels[str(v)] = label.strip()
    c['vlan_labels'] = labels
    px.save(c)
    with LOCK:
        if CACHE['report'] is not None:
            CACHE['at'] = 0
    px.log('VLAN label %d=%r actor=%s' % (v, labels.get(str(v)), px.clean(actor, 64)))
    return dict(ok=True, labels=labels)
