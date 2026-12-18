# Proxmox VE and Proxmox Backup Server

The Proxmox integration is optional. HyperX RMM installs and runs without it; connect it at any time from
**Integrations › Proxmox VE & Backup Server** (also linked from the getting-started page). **Administration › Proxmox
status** shows the same connection read-only: versions, nodes, token rights and whether the connector is running.
**Virtualization → Hosts** lists every node next to the VMware and Hyper-V hosts; its **Add host** wizard opens the
Proxmox wizard too.

## What it adds

| Feature | Where |
| --- | --- |
| Virtualization hosts overview: nodes, cluster quorum, HA, replication, ZFS and node graphs | Ops dashboard and host pages |
| VM card on every agent that runs as a Proxmox VM: status, snapshots, recent backups | All Devices › host |
| Snapshots: take, delete, delete all; automatic snapshot before patching and clean-up after | VM card, Patch Center |
| Backup now to Proxmox Backup Server | VM card |
| Verify Backup Now: verify the newest backup when Proxmox Backup Server never verified it | VM card |
| Open-snapshot badge in All Devices, refreshed about every 12 seconds | All Devices |
| Proxmox VMs without the HyperX Agent, with **Install Agent** through the QEMU guest agent | All Devices |
| Backup compliance: last good backup of each VM and container, failed backup tasks of the last 7 days | Backups › VM & container backups |
| Rolling node maintenance: update and restart the nodes one at a time while the guests keep running | Virtualization › Node maintenance |


## One token for Proxmox VE, one for Proxmox Backup Server

The wizard asks once for each. It shows the commands for the version you pick (CLI tab) and the same steps in the web
interface (GUI tab), tests the token before saving, and then lists which features work.

Proxmox VE 9 (on Proxmox VE 8 the wizard uses `VM.Monitor` instead of the two `VM.GuestAgent.*` privileges):

```
pveum role add HyperXRMM -privs "Sys.Audit,VM.Audit,VM.Snapshot,VM.Backup,Datastore.Audit,Datastore.AllocateSpace,VM.GuestAgent.Audit,VM.GuestAgent.Unrestricted,VM.Migrate,SDN.Audit"
pveum user add hyperx-rmm@pve --comment "HyperX RMM"
pveum acl modify / -user hyperx-rmm@pve -role HyperXRMM
pveum user token add hyperx-rmm@pve rmm --privsep 0 --comment "HyperX RMM"
```

| Privilege | Used for |
| --- | --- |
| Sys.Audit, VM.Audit | Nodes, cluster, HA, replication, VM list and status |
| VM.Snapshot | Snapshots |
| VM.Backup, Datastore.Audit, Datastore.AllocateSpace | Backup now, recent backups, backup compliance |
| VM.GuestAgent.Audit, VM.GuestAgent.Unrestricted | Install Agent (runs the installer inside the VM through the guest agent) |
| VM.Migrate | Rolling node maintenance |
| SDN.Audit | Networks & VLANs: SDN zones and VNets (optional) |

The wizard refuses a token with more than it needs (for example `Sys.Modify`, `VM.PowerMgmt` or `VM.Allocate`).

Proxmox Backup Server (read-only, built-in `Audit` role):

```
proxmox-backup-manager user create hyperx-rmm@pbs --comment "HyperX RMM"
proxmox-backup-manager acl update / Audit --auth-id hyperx-rmm@pbs
proxmox-backup-manager user generate-token hyperx-rmm@pbs rmm
proxmox-backup-manager acl update / Audit --auth-id 'hyperx-rmm@pbs!rmm'
```

Optional, for **Verify Backup Now** on the VM card: Proxmox VE cannot start a verification, so the backup server token
does it and needs `Datastore.Verify` on the datastore (or its namespace). The smallest built-in role with it is
`DatastoreReader`, which can also read (restore) backups, so it is not part of the setup above. When the newest backup
of a VM was never verified and the token lacks the privilege, the card names it and shows the two commands, for
example:

```
proxmox-backup-manager acl update /datastore/store1 DatastoreReader --auth-id hyperx-rmm@pbs
proxmox-backup-manager acl update /datastore/store1 DatastoreReader --auth-id 'hyperx-rmm@pbs!rmm'
```

The button appears only for the newest backup of a VM, only while it has no verification result, and only for people
whose role includes the **Proxmox** permission (Read-only users do not see it). The click is recorded in the audit log
as `proxmox.verify` and the result as `backup.verify` (service `proxmox`). The VM is not touched while it runs.

Backup storages configured in Proxmox VE (type `pbs`) are matched to the connected backup server by address; storages
that point at another backup server are listed but not checked.

## How it runs

- `hxproxmox.service` (user `hxproxmox`) holds the tokens in `/var/lib/hyperx-rmm/proxmox` (mode 0600) and is the
  only process that talks to Proxmox. It pins each server's certificate fingerprint, confirmed in the wizard.
- Ops reaches it through `/run/hyperx-proxmox/control.sock` (group `hxops-proxmox`); the collector (root) reads a
  short allowlist of read-only paths through the same socket for graphs and compliance.
- `hxproxmox-provision.service` (root, no network) registers the identity of an agent installed through
  **Install Agent** in the Sentinel registry and builds that one-time installer. The VM creates its own key; no
  enrollment key or private key is sent to the VM.
- **Disconnect** in the wizard removes the stored token. Delete the user and token in Proxmox as well.

## Rolling node maintenance

**Virtualization › Node maintenance** updates and restarts the nodes of a cluster of two or more nodes one at a time.
It needs the HyperX Linux agent 1.10.0 or later on every node (install it with **Add an agent**; agents update
themselves) and Command execution turned on.

1. **Readiness checks** (read only): quorum and every node online, the token can migrate, an agent on every node,
   node services, ZFS, dpkg and quorum on each node, HA settled, no backup, migration, restore or snapshot task
   running, replication healthy, a good backup of every running guest from the last 26 hours (can be turned off in
   the settings), and room on the other nodes for each node's guests. The page shows what moves where.
2. **Start maintenance** (type `START MAINTENANCE`, within 15 minutes of passing checks). For each node in turn:
   - update plan (`apt-get update`, simulated `dist-upgrade`); a node with nothing to install and no restart pending
     is skipped unless **Restart nodes even without updates** is on;
   - guests move away: HA guests through HA maintenance mode, other VMs by live migration (a VM with local disks
     only to a node that holds a replica, unless **Allow copying local disks** is on), containers by restart migration, and guests listed under **Shut down during maintenance**
     (for example with USB or PCI passthrough) are shut down cleanly;
   - `apt-get dist-upgrade` (never removes packages), restart, wait for the new boot, healthy services and quorum;
   - HA maintenance mode off, guests moved back, shut-down guests started, replication synchronized; then the next
     node starts from fresh readiness checks.
   - **Your own steps around each node**: in Patch management › Patching actions, create an action and add the
     node to its devices (any step type: stop or start Portainer stacks or Docker containers, wait for a TCP port such
     as a file server's SMB port 445, check a mount, start or stop a service, run a saved script, pause). Its
     *Before restart* steps run before the node's guests move; a failed step leaves the node untouched. Its *After
     restart* steps run once the node is back and its guests are restored; a failed step stops the run before the
     next node.
   Example, a large file server that is not replicated and whose shares Portainer stacks use: list the file
   server's VM ID under **Shut down during maintenance**, and create a patching action for its node with *Before
   restart* "Stop Portainer stacks" and *After restart* "Wait for a TCP port" (the file server, 445) then "Start
   Portainer stacks". The node's run is then: stop the stacks, HA guests drain, other guests move, the file server
   shuts down, update, restart, guests come back and the file server starts, port 445 answers, the stacks start.
3. **Abort safely** finishes and restores the node in progress, then stops. Any stop (abort, failure, restart of
   HyperX RMM) needs **Acknowledge** (type `INSPECTED`) after checking the cluster before another run.

A weekly schedule (day, time, start window, nodes) runs the readiness checks and starts only if they pass. Notices
for start, end and stop go through Administration › Notifications. Every step is in the run's activity log.

The agent accepts the node actions only on Proxmox VE hosts, and HyperX RMM sends each one only while a run is
waiting for it. Nothing is rolled back automatically.

## Health & recommendations and ZFS pools

**Virtualization › Health & recommendations** checks every Proxmox VE node and the cluster as a whole, and says
for each finding what was found and how to fix it. **Virtualization › ZFS pools** shows every pool on every node
with its layout (vdev tree), capacity, fragmentation, last scrub and device errors. Both are read-only: the
connector only sends GET requests with the token you already gave it (the inventory feature, `Sys.Audit` on `/`),
and nothing on Proxmox changes. The result is kept for five minutes; **Check again** refreshes it.

| Area | What is checked |
| --- | --- |
| IP addressing | Each node's cluster address is valid (not loopback such as `127.0.1.1`, not link-local), unique, configured on an interface, static (not DHCP); one default gateway; unapplied network changes; nodes in one subnet |
| DNS records | Forward record of the node name (with the node's search domain) points to the cluster address; reverse (PTR) record names the node; `/etc/hosts` maps the node name to the cluster address, not to loopback; DNS servers set, more than one, the same on every node. Lookups are made from the HyperX RMM server |
| Cluster, quorum and corosync | Quorum, offline nodes, two-node clusters without a QDevice, even node counts, QDevice state, quorum votes, redundant corosync links, nodes missing from `corosync.conf`, and whether HyperX RMM knows every node's address |
| High availability | HA manager active, HA resources in error, fence or recovery, HA guests on local storage (and replicated local ZFS), clusters with no HA guests |
| Capacity and failover reserve | N+1: whether the other nodes have the memory for any one node's running guests; memory, swap and vCPU overcommit per node; storage usage |
| ZFS pools | Health, allocation (80% / 90%), fragmentation, deduplication, data and device errors, redundancy of every vdev, scrub age (35 days) and repairs, available pool features |
| Physical disks | SMART health and SSD wear-out |
| Versions, updates, repositories | Same Proxmox VE version and kernel on every node, end-of-life majors, pending updates, enterprise repository without a subscription, pvetest |
| Certificates, time | Node certificates expiring in 30 / 14 days; clocks more than 5 s (warning) or 60 s (critical) off the HyperX RMM server; one time zone |
| Backup coverage | Guests in no backup job, no enabled backup job, Proxmox Backup Server not connected |

Rights that a token lacks, or endpoints an older Proxmox VE does not have, never stop the check: the page lists
what it could not read. Roles limited to clients do not see these pages (they cover whole servers).


![Health & recommendations: health score, nodes and checks by area](assets/screenshot-proxmox-health.png)

## Networks & VLANs

**Virtualization › Networks & VLANs** shows the network side of the cluster:

- **VLANs**: every VLAN in use, with its name. Click **Label** to name a VLAN in HyperX RMM (Proxmox permission;
  saved in the connector settings). Until you do, the UniFi network name or the SDN VNet alias is used. For each
  VLAN: the bridges and VLAN interfaces that carry it, SDN VNets, the UniFi network, and how many guests use it.
- **Bridges and VLAN interfaces** on every node (VLAN aware and its `bridge-vids`, ports, address, comment), and
  SDN VNets (needs `SDN.Audit`, part of the HyperXRMM role; run the wizard's "Fix the role" command on older roles).
- **Guest network devices**: every NIC of every guest with MAC, model, bridge, VLAN (and its label), addresses
  (QEMU guest agent, or the container's interfaces), firewall, disconnected link and trunks. Filter by VLAN.

Findings: a bridge missing on some nodes (guests cannot migrate there), bridges set up differently per node, a NIC on
a bridge its node does not have, a VLAN tag outside a VLAN-aware bridge's `bridge-vids`, duplicate MAC addresses,
the same address on two guests, disconnected NICs on running guests.

**UniFi cross-check.** When UniFi Network is set up (Integrations › UniFi Network), Command also reads its networks
(VLAN IDs and names) and connected clients (MAC, IP, name, uplink device) and hands those facts, never the API key,
to the Proxmox connector. Each guest NIC then shows how UniFi sees it, and the page flags VLANs that guests use but
UniFi has no network for, labels that differ from the UniFi name, addresses UniFi and the guest disagree on, and
Proxmox virtual NICs on the network that belong to no guest of this cluster. UniFi facts older than an hour are
marked stale.

## Proxmox management: ZFS pools, VLAN networks and cluster wizards

**Virtualization › Proxmox management** makes changes on Proxmox VE. HyperX RMM's everyday token cannot change
anything on the nodes, so changes run with a second, optional **management token** (tab *Management token*):

```
pveum role add HyperXRMM-Manage -privs "Sys.Audit,Sys.Modify,SDN.Audit,SDN.Allocate,Datastore.Allocate,Datastore.Audit"
pveum user add hyperx-rmm-manage@pve --comment "HyperX RMM changes"
pveum acl modify / -user hyperx-rmm-manage@pve -role HyperXRMM-Manage
pveum user token add hyperx-rmm-manage@pve manage --privsep 0 --comment "HyperX RMM changes"
```

The wizard refuses root, the everyday token, and tokens that can manage users, permissions, consoles or VMs.

| Tab | What it does | Safety checks |
| --- | --- | --- |
| ZFS pools | Create a pool from unused disks: single, mirror, RAID10, RAIDZ1-3, ashift, compression, optionally added as storage. Destroy a pool (Proxmox VE 8 or later) | Only disks Proxmox reports as unused; the layout matches the disk count; the name is typed to confirm; rpool is never destroyed; a pool holding guest disks is refused |
| VLAN networks | Create a VLAN network as an SDN VNet with a VLAN tag (a VLAN zone on a VLAN-aware bridge is created when needed), apply SDN, and label the VLAN. Delete a VNet | Host interfaces are never edited, so node connectivity stays up; the bridge must exist on every node; a VNet used by any guest NIC is refused; the name is typed to confirm |
| Cluster wizards | Create a cluster, join a node, add a QDevice: pre-flight checks (names and addresses free, forward and reverse DNS, same network, quorum, node health, even node count for a QDevice) and the exact commands in order | Read-only. Proxmox VE accepts cluster changes only from root on the nodes, so you paste the commands |

Every change needs the **Proxmox changes** permission (Users › Roles), which can require four-eyes approval:
the first click files an approval request, and once someone else with the same permission approves it on
Approvals, the same change runs when you repeat it. Each change runs as a job, and its request and result are in
the audit log. Scrubs and disk replacement have no Proxmox VE API; ZFS pools shows the commands' results.


![Proxmox management: create a ZFS pool from unused disks, destroy a pool](assets/screenshot-proxmox-management.png)
