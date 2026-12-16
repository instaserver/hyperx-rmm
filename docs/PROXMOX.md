# Proxmox VE and Proxmox Backup Server

The Proxmox integration is optional. HyperX RMM installs and runs without it; connect it at any time from
**Integrations › Proxmox VE & Backup Server** (also linked from the getting-started page). **Administration › Proxmox
status** shows the same connection read-only: versions, nodes, token rights and whether the connector is running.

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
| Backup compliance: last good backup of each VM and container, failed backup tasks of the last 7 days | Protection › Patch & backup compliance |
| Rolling node maintenance: update and restart the nodes one at a time while the guests keep running | Virtualization › Node maintenance |


## One token for Proxmox VE, one for Proxmox Backup Server

The wizard asks once for each. It shows the commands for the version you pick (CLI tab) and the same steps in the web
interface (GUI tab), tests the token before saving, and then lists which features work.

Proxmox VE 9 (on Proxmox VE 8 the wizard uses `VM.Monitor` instead of the two `VM.GuestAgent.*` privileges):

```
pveum role add HyperXRMM -privs "Sys.Audit,VM.Audit,VM.Snapshot,VM.Backup,Datastore.Audit,Datastore.AllocateSpace,VM.GuestAgent.Audit,VM.GuestAgent.Unrestricted,VM.Migrate"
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
