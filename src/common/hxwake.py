"""HX REMOTE EXTRAS 1.0.0: Wake-on-LAN through a peer agent on the same network.

A sleeping or powered-off device cannot be reached by the server, but another online agent on its network can send
the magic packet. Every heartbeat (Linux and Windows agents) reports the device's network adapters: MAC address and
IPv4 networks. To wake HOST, HyperX RMM picks an online, ready agent that has an address in one of HOST's last
reported IPv4 networks and sends it a signed command job

    wake_on_lan:<12 hex MAC>:<IPv4 broadcast address of that network>

The agent checks that the broadcast address belongs to one of its own networks before sending (UDP ports 9 and 7).
The device itself must have Wake-on-LAN turned on in its firmware and network adapter settings.

Turned off for the whole server by creating /etc/hyperx-rmm/command/wake-on-lan.disabled.
"""
import ipaddress, pathlib, re, sys

DISABLED = pathlib.Path('/etc/hyperx-rmm/command/wake-on-lan.disabled')
WIRE = re.compile(r'wake_on_lan:([0-9a-f]{12}):((?:[0-9]{1,3}\.){3}[0-9]{1,3})\Z')
MAC = re.compile(r'[0-9a-f]{2}(?::[0-9a-f]{2}){5}\Z')
SENTINEL = '/opt/hyperx-rmm/ops/sentinel'


def enabled(disabled=None):
    return not (DISABLED if disabled is None else disabled).exists()


def nics(host):
    """The adapters in HOST's last stored heartbeat (kept while the device is offline)."""
    if SENTINEL not in sys.path:
        sys.path.insert(0, SENTINEL)
    import protocol
    r = protocol.report(host, 'heartbeat') or {}
    rows = r.get('nics')
    return rows if isinstance(rows, list) else []


def networks(rows):
    """[(network, mac)] for every usable IPv4 network on these adapters (/8 to /30)."""
    out = []
    for n in rows or []:
        if not isinstance(n, dict) or not isinstance(n.get('mac'), str) or not MAC.fullmatch(n['mac']):
            continue
        for c in n.get('ipv4') or []:
            try:
                net = ipaddress.IPv4Interface(c).network
            except (ValueError, TypeError):
                continue
            if 8 <= net.prefixlen <= 30 and not net.is_loopback and not net.is_link_local:
                out.append((net, n['mac']))
    return out


def plan(host, peers, lookup=None):
    """Pick the agent that sends the packet. peers: online, ready agents (dicts with 'name' and 'kind').

    Returns {'peer', 'peer_kind', 'mac', 'broadcast', 'network'} or {'reason'}."""
    lookup = lookup or nics
    mine = networks(lookup(host))
    if not mine:
        return {'reason': host + ' has not reported its network adapters yet. Update its agent and let it come online once.'}
    for net, mac in mine:
        # Prefer Linux peers (always on, servers), then Windows; then by name for a stable choice.
        for p in sorted((p for p in peers if p.get('name') != host), key=lambda p: (p.get('kind') != 'linux', p.get('name'))):
            try:
                theirs = networks(lookup(p['name']))
            except Exception:
                continue
            if any(n == net for n, _ in theirs):
                return {'peer': p['name'], 'peer_kind': p.get('kind'), 'mac': mac, 'broadcast': str(net.broadcast_address),
                        'network': str(net)}
    nets = ', '.join(sorted({str(n) for n, _ in mine}))
    return {'reason': 'No online agent on the same network as ' + host + ' (' + nets + ').'}


def wire(mac, broadcast):
    w = 'wake_on_lan:' + mac.replace(':', '').lower() + ':' + str(ipaddress.IPv4Address(broadcast))
    if not WIRE.fullmatch(w):
        raise ValueError('Invalid wake request')
    return w


def packet(mac):
    """The magic packet: six 0xFF bytes, then the MAC sixteen times."""
    raw = bytes.fromhex(mac.replace(':', ''))
    if len(raw) != 6:
        raise ValueError('Invalid MAC address')
    return b'\xff' * 6 + raw * 16
