# Microsoft Hyper-V

An optional, **read-only** view of every Hyper-V host that runs the HyperX Windows agent. There is nothing to set up
and no credential to store: the agent on a Hyper-V host (Windows Server, or Windows 10 or 11 with Hyper-V) reports
its VMs itself. It has a card on **Integrations** and its own page in the Integrations menu (**Hyper-V**).
Each Hyper-V host is also listed on **Virtualization → Hosts**; **Add host** there, then **Microsoft Hyper-V**,
explains how to add one.

## What the agent reports

Where the Hyper-V PowerShell module exists, the agent adds a VM list to its heartbeat at most every 15 minutes
(report mode `hyperv`). It only reads, with `Get-VM`, `Get-VMNetworkAdapter`, `Get-VMSnapshot` and the KVP exchange
(`root\virtualization\v2`, `Msvm_KvpExchangeComponent`):

| Per VM | From |
| --- | --- |
| Name, state, vCPUs, memory, uptime, generation and configuration version | `Get-VM` |
| Guest heartbeat (healthy, lost communication, no contact) and replication health | `Get-VM` |
| Number of checkpoints and the oldest one's date | `Get-VMSnapshot` |
| The guest's host name | KVP exchange (`FullyQualifiedDomainName`), needs the guest's integration services |
| IP addresses | `Get-VMNetworkAdapter` |

At most 300 VMs per host. The server checks every field (`src/ops/sentinel/protocol.py`) and drops a row it does not
accept. HyperX RMM never starts, stops, checkpoints, moves or changes a VM.

## VMs and agents

Each VM is linked to the HyperX agent that runs inside it with the rules every hypervisor integration shares
(`src/common/hxhypervisors.py`): the guest's host name first, then the VM
name, and never a guess between two VMs that fit equally well.

## Problems and alerts

| Level | When |
| --- | --- |
| Critical | Replication health Critical |
| Warning | A VM with a HyperX agent that is not running, a running VM without a guest heartbeat, replication health Warning, a Hyper-V host that has not reported its VMs for an hour |
| Note | Checkpoints older than 7 days, running VMs without a HyperX agent |

A monitor in `hxcommand` reads the reports every five minutes and sends a notification (from **Administration ›
Notifications**) when a new warning or critical problem appears. **Alerts on / off** on the card needs the
**Settings** permission and is in the Activity and audit logs. Settings are kept in
`/etc/hyperx-rmm/integrations/hyperv.json`, the last state in `/var/lib/hyperx-rmm/command/hyperv.json`.

Agents get the Hyper-V report with the release that carries this change; until they update, the card says that no
Hyper-V host has reported yet.
