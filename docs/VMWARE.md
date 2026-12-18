# VMware vSphere (vCenter)

An optional, **read-only** integration for VMware vSphere. It has a card on **Integrations**, its own page in the
Integrations menu (**VMware vSphere**) and the same five-step wizard as the [appliance integrations](APPLIANCES.md),
with a **GUI** tab (vSphere Client) and a **CLI** tab (`govc`). HyperX RMM installs and runs without it.

Every ESXi host of each connected vCenter is also listed on **Virtualization → Hosts**, next to the Proxmox VE
and Hyper-V hosts. **Add host** there, then **VMware vSphere**, opens this wizard.

| What HyperX RMM reads | Account it asks for | API |
| --- | --- | --- |
| ESXi hosts and their connection state, datastores and their capacity, every VM (power state, vCPU, memory) and, where VMware Tools runs, the guest's host name, operating system and IP address | A vCenter Single Sign-On user (for example `hx-rmm@vsphere.local`) with the built-in **Read-only** role on the vCenter object, propagated to its children | vSphere Automation REST API (vCenter Server 7.0 Update 2 and later): `POST /api/session`, `GET /api/vcenter/host`, `/api/vcenter/vm?hosts=…`, `/api/vcenter/datastore`, `/api/vcenter/vm/{vm}/guest/identity`, `/api/appliance/system/version` (optional), then `DELETE /api/session` |

HyperX RMM never powers, snapshots, migrates, reconfigures or deletes a VM, and never calls anything that changes
vCenter. A standalone ESXi host has no REST API, so the integration needs vCenter.

## VMs and agents

Each VM is linked to the HyperX agent that runs inside it, with the rules every hypervisor integration shares
(`src/common/hxhypervisors.py`):

1. The guest's host name, as VMware Tools reports it, is the agent's host name (`fs01.example.com` matches `FS01`).
2. Otherwise the VM's name is the agent's host name.
3. When two VMs fit equally well, none is linked: HyperX RMM never guesses.

The VM table on the card has a **HyperX agent** column, and the card counts the running VMs that have no agent yet,
so you can see what still needs one.

## Readings and alerts

The reading runs every five minutes and at once with **Check now**, like the appliance integrations, and keeps the
last result (without credentials) in `/var/lib/hyperx-rmm/command/appliances.json`.

| Level | When |
| --- | --- |
| Critical | An ESXi host disconnected or not responding, a datastore 90 % full |
| Warning | A datastore 80 % full, a VM that runs a HyperX agent and is not powered on |
| Healthy | Nothing above. Notes (running VMs without guest tools or without a HyperX agent, a host in standby, data the account may not read) are listed but do not raise the level |
| Not read | The last reading failed; the card shows why |

Notifications and **Alerts on / off** work as described in [APPLIANCES.md](APPLIANCES.md#readings-and-alerts).

## Security

- **HTTPS only**, and vCenter's certificate (usually signed by its own VMCA) is compared and pinned in step 5.
- **The password stays on the server**, in `/etc/hyperx-rmm/integrations/appliances.json` (root only, 0600). It is
  sent again only to the same address for the same user; change either and the wizard asks for it again.
- **A session per reading.** Each reading signs in, reads, and deletes its session, so no vCenter session stays open.
- **Settings permission** to add, check, change alerts or remove; every change is in the Activity and audit logs.
