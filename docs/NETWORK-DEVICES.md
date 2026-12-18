# Network devices

**Devices → Network devices** covers devices that cannot run an agent: switches, routers, printers, UPS and anything
else with an IP address. HyperX RMM reads them over SNMP v2c or v3, or only pings them, and raises Sentinel incidents
and notifications like it does for agents. **Devices → Network discovery** finds them with read-only scans from your
Linux agents and draws them on the network map ([details](NETWORK-DISCOVERY.md)).

Everything here only reads. HyperX RMM never sends SNMP SET requests, never logs in to a device and never tries
passwords. Give it a read-only community or a read-only SNMP v3 user.

## Monitored devices

Add a device with **Add a device**, or pick a host from **Network discovery** and choose **Monitor**.

| Field | Meaning |
| --- | --- |
| Type | **Switch** (every port's state; watched ports alert), **Router or firewall** (every port's state), **Printer** (supplies, faults, page count), **UPS** (power source, battery, charge, runtime, load), **Other device** (name, description and uptime only) |
| Read with | **SNMP v2c** (community), **SNMP v3** (user, authentication MD5, SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512, privacy AES-128 or none), or **Ping only** |
| Check every | 1, 5, 15 or 60 minutes. A device that fails, or has an open incident, is checked on every Sentinel run (about every 30 seconds) |
| Watched ports | Switches: interface names as the switch reports them (`Gi1/0/1`). A watched port that goes down raises an incident; a port an administrator turned off does not |

**Test now** reads the device once from the server and shows what HyperX RMM sees, without saving. Communities and
passwords are stored on the server only (`/etc/hyperx-rmm/integrations/network-devices.json`, root, mode 0600) and are
never sent back to the browser; leave the field empty when editing to keep the stored one. They are also removed from
the audit log record of the change.

What is read:

- All devices: `sysName`, `sysDescr`, `sysUpTime`, `sysLocation`, `sysContact` (SNMPv2-MIB).
- Switches and routers: `ifDescr`, `ifName`, `ifAlias`, `ifAdminStatus`, `ifOperStatus`, `ifHighSpeed` (IF-MIB), up to
  512 ports. For the network map, every 15 minutes: LLDP neighbours (LLDP-MIB), the MAC address table (BRIDGE-MIB and
  Q-BRIDGE-MIB) and the ARP table (IP-MIB `ipNetToMediaTable`).
- Printers: `hrPrinterStatus`, `hrPrinterDetectedErrorState`, `hrDeviceStatus` (HOST-RESOURCES-MIB), supply levels and
  the page counter (Printer-MIB, RFC 3805).
- UPS: the standard UPS-MIB (RFC 1628). Most UPS network cards offer it, sometimes as an option to turn on. A UPS
  that is read through Network UPS Tools belongs on **Integrations → UPS** instead, which also runs the shutdown plan.

DES privacy and AES-192/256 are not offered. Use AES-128, or a separate management network for devices that only
support DES.

## SNMP traps

Polling finds a problem at the next check; a trap reports it the moment it happens. **SNMP traps** under the device
list turns on a receiver on this server (the `hyperx-rmm-snmptrap` service, which idles while traps are off).

1. Tick **Receive SNMP traps**, enter a community (a long random word, different from the read communities), and
   press **Save trap settings**. By default the receiver listens on UDP port 162 on every address of this server; set
   **Listen on address** to one address to limit it. The receiver starts listening within a minute.
2. Allow UDP 162 from the device network to this server in any firewall between them.
3. On each device, add a trap destination (sometimes called *trap receiver* or *notification host*): this server's
   address, port 162, SNMP v2c (or v1), and the community from step 1. Informs (acknowledged traps) work too.

Only monitored devices are heard: a trap from another address is ignored unless **Accept traps from addresses that
are not monitored devices** is ticked. A device added by name is matched by the addresses its name resolves to. Traps
with another community are ignored as well; the page counts both.

Every accepted trap is listed with its time, device, name and details (the last 500 are kept, in
`/var/lib/hyperx-rmm/ops/snmp-traps.json`, without the community). Well-known traps get a name and a severity:

| Trap | Severity |
| --- | --- |
| Link down (IF-MIB), with the port name | Warning |
| Link up, cold start, warm start | Info |
| Authentication failure (someone used a wrong community on the device) | Warning |
| UPS on battery, UPS alarm raised (UPS-MIB) | Warning |
| UPS alarm cleared, UPS self-test completed | Info |
| Anything else (shown with its trap OID) | Info |

**Notify for** sends a notification through the notification channels for warnings and critical traps (the default),
every trap, critical only, or never. The same trap from the same device and port notifies at most once every 10
minutes, and the receiver sends at most 30 notifications an hour, so a flapping port cannot flood anyone.

SNMP v3 traps are not accepted: they need a user and an engine ID per device. The SNMP v3 settings of a device are
used for polling.

## Alerts

The conditions and their levels are in **Settings → Warnings & thresholds**, group *Network devices*:

| Condition | Default |
| --- | --- |
| A network device does not answer (SNMP or ping) | critical |
| A watched switch port goes down | warning |
| A printer reports a fault (paper jam, no paper, door open, offline, no toner, service requested) | warning |
| A printer supply is down to 10 % | warning |
| A UPS runs on battery | warning |
| A UPS battery charge is down to 30 %, or the UPS reports a low or depleted battery | critical |
| A UPS load reaches 90 % | warning |

Set a condition to *off* to only show it. As with every Sentinel incident, a condition must be seen twice in a row
before an incident opens or closes, and incidents go to the channels in **Administration → Notifications**. When a
device stops answering, its other incidents (a port down, a battery low) stay open until it answers again. Deleting or
pausing a device closes its incidents without a notification.

## Network scans

Scans are on **Devices → Network discovery** ([details](NETWORK-DISCOVERY.md)). Under **Scan one network now**, choose an enrolled Linux agent, a private IPv4 network of at most 256 addresses (for example
`172.16.10.0/24`) and the TCP ports to try. The agent:

1. sends one ICMP echo to every address (a second one to those that did not answer),
2. opens a TCP connection to each listed port and closes it at once, without sending anything,
3. reads its own ARP table for the MAC addresses of the hosts on its network,
4. looks up reverse DNS names.

It then sends the hosts that answered back over its usual signed command channel. Choose an agent that is on the
network you scan: MAC addresses are only known for hosts on the agent's own network, and hosts that drop ping are still
found through ARP. A scan takes up to a minute; the agent cannot run other commands meanwhile. Scans need Command
execution to be on (Command Center).

Hosts that did not answer a later scan stay in the list, marked *Not in last scan*; **Forget selected** removes them.
The default port list (22, 80, 443, 445, 3389, 9100) can be changed with **Save these ports as the default**.

Scans need the agent of the HyperX RMM release that includes this page. An older agent answers that the scan is not
supported; it updates itself with the next release.

## Who can do what

Administrators add, edit, test and delete devices and start scans. Read-only users see the page without these
controls.

## Files

| Path | Contents |
| --- | --- |
| `/etc/hyperx-rmm/integrations/network-devices.json` | Devices, SNMP settings and secrets (root, 0600). Format at the top of `src/common/hxnetdev.py` |
| `/var/lib/hyperx-rmm/command/network-discovery.json` | Scans and discovered hosts (root, 0600) |
| `/var/lib/hyperx-rmm/ops/network-devices.json` | Last poll of every device for the page, without secrets |
| `/var/lib/hyperx-rmm/sentinel-state/network-devices.json` | Sentinel's own poll state |
| `/var/lib/hyperx-rmm/ops/snmp-traps.json` | The last 500 SNMP traps and the receiver's counters, without communities |
