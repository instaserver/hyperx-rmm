# Network discovery and the network map

**Devices → Network discovery** scans the subnets of each site from one of its Linux agents, lists the devices that
have no agent and are not monitored, and draws how everything is connected. Like
[Network devices](NETWORK-DEVICES.md), it only reads: the agents ping, open and close TCP connections and read their
own ARP table, and switches and routers are only read over SNMP. Nothing is changed on the network and no passwords
are tried.

## Discovery sites

A discovery site is one location: its subnets, the enrolled Linux agent there that scans them, and a schedule.

| Field | Meaning |
| --- | --- |
| Name | Shown on the map and in the host list, for example *Head office* |
| Clients & sites | Optional: the site in **Devices → Clients & sites** this location belongs to |
| Scanned by | An enrolled Linux agent on these subnets (or routed to them). MAC addresses, and so the switch ports on the map, are only known for hosts on the agent's own subnets |
| Subnets | Private IPv4 networks (10.x, 172.16-31.x, 192.168.x), each /22 or smaller, at most 16 blocks of 256 addresses per site. Subnets of two sites may not overlap |
| TCP ports | The ports to try. Empty: the default list of Network devices (22, 80, 443, 445, 3389, 9100) |
| Schedule | Only when you press **Scan now**, every day, or every week, at the hour you choose (server time) |

A run scans one block of 256 addresses after the other, through the same signed, read-only `net_scan` command as a
single scan; each block takes up to a minute and the agent runs no other command meanwhile. When the agent is offline
or busy, the run waits up to 30 minutes for it. **Stop** ends a run after the block that is being scanned. Scans need
Command execution to be on (Command Center).

**Scan one network now** still scans a single network from any Linux agent, without a discovery site. Its hosts are
listed under *Networks outside the sites*.

## Unmanaged devices

Every discovered host is matched against:

1. the enrolled agents (Windows, Linux and macOS): the MAC and IPv4 addresses of their network adapters, which they
   report with every heartbeat, and their names (the first part of the host's DNS name);
2. the monitored network devices, by address.

A host that matches neither is **Unmanaged**, unless you mark it as known. For each one choose:

- **Add an agent**, which opens **Devices → Add a device**,
- **Monitor**, to read it as a network device over SNMP or ping,
- **Mark as known**, for devices that will never be managed (phones, TVs, guests). **Not known any more** undoes it.

The host list shows unmanaged hosts first; switch to *All hosts*, *With an agent*, *Monitored* or *Marked as known*.
Hosts that did not answer a later scan stay, marked *Not in last scan*; **Forget selected** removes them.

## The network map

The map is drawn from what HyperX RMM already knows:

- **Gateways.** Agents report their default gateway with each scan. The host at that address is drawn as the router
  above its subnets.
- **Subnets.** Each subnet of a discovery site, and each network scanned outside them.
- **Switch ports.** Switches and routers under **Network devices**, read over SNMP, are also read every 15 minutes for
  the map: their LLDP neighbours (LLDP-MIB), the MAC addresses learned on each port (BRIDGE-MIB and Q-BRIDGE-MIB) and
  their ARP table (IP-MIB). A device is drawn under the switch port its MAC address was learned on. A port with an
  LLDP neighbour is an uplink, and of several switches that learned an address, the port with the fewest addresses
  wins, so a device hangs from its access port rather than from an uplink.
- **Switch links.** Switches are linked to each other through LLDP. A neighbour HyperX RMM does not know (an access
  point, an unmanaged switch) is drawn as *?*. LLDP links that the tree does not already show are dashed.
- **Agents** whose adapters are on a subnet are drawn even when a scan did not see them (a firewall that drops ping).

Without SNMP-read switches, the map still shows every subnet under its gateway with the devices on it; add your
switches and routers (type *Switch* or *Router or firewall*) under **Network devices** to see the ports.

Colours: green has an agent, blue is a monitored network device, amber is unmanaged and grey is marked as known.
Monitored devices with a warning or critical state get an amber or red ring. Faded devices were not in the last scan.
Drag to pan, scroll or use **+** and **−** to zoom, **Fit** to see everything, and type in **Find** to highlight a
name, address or MAC. Click a device for its details and actions. **Show** draws one discovery site, every network,
or the networks outside the sites.

## Who can do what

Administrators add, edit, run and delete discovery sites, scan, and mark hosts as known. Read-only users see the page
and the map without these controls. The page shows the whole server, so a role limited to clients cannot open it.

## Files

| Path | Contents |
| --- | --- |
| `/etc/hyperx-rmm/integrations/network-sites.json` | Discovery sites (root, 0600). Format at the top of `src/common/hxnetmap.py` |
| `/var/lib/hyperx-rmm/command/network-discovery.json` | Scans, runs and discovered hosts (root, 0600) |
| `/var/lib/hyperx-rmm/sentinel-state/network-topology.json` | LLDP, MAC and ARP tables read from switches and routers (root, 0600) |

Gateways are reported by the agent of the HyperX RMM release that includes this page. Older agents scan as before;
their subnets are drawn without a gateway until they update.
