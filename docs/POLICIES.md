# Policies and maintenance windows

A **policy** bundles the settings that usually differ between customers or kinds of device, so you set them once and
assign them, instead of changing every device. A **maintenance window** mutes alerts while planned work is going on.

Open **Administration › Policies & maintenance**. Everyone who sees every client can read the page; changes need
the **Settings** permission (Administrators have it). Roles limited to clients do not see the page.

![Policies & maintenance: four policies and two maintenance windows](assets/screenshot-policies.png)

## What a policy sets

| Section | What it does | Without a policy |
| --- | --- | --- |
| **Monitors** | Its own severity and threshold for CPU, memory and disk use (warning and critical) and for how long an agent may stay silent. Set a rule to *off* to stop it raising anything on these devices | Settings › Warnings & thresholds |
| **Patching** | The Patch Center ring the devices follow, with that ring's install window, delay and restart policy | The ring chosen on Patch management, or none |
| **Alert routing** | Which notification channels hear about these devices' incidents, and from which severity on. Each channel keeps its own quiet hours and digest. Tick no channel to show the incidents without notifying anyone (a lab, a customer who is not under contract) | Every channel, by its own routing (Administration › Notifications) |
| **Workflows** | An automation workflow can be limited to the devices a policy covers: on the Automation page, add the condition **Policy covers the device** | Workflows use their own conditions |

To apply a policy by a custom field (for example every client whose *Contract tier* is *Gold*), make a rule-based
device group on that field and assign the policy to the group ([GROUPS.md](GROUPS.md)).

A section a policy leaves alone is inherited from the level above. Nothing in a policy runs anything on a device:
patch installs still follow the ring's window and approvals, and workflows still ask an administrator before a
script, patch or snapshot runs.

## Where a policy applies, and which one wins

Assign a policy to **every device**, to **clients**, to **sites** or to **device groups** (static or rule-based). One
policy may name several. Each device's settings are worked out **setting by setting**, from the general to the
specific:

```
All devices  <  client  <  site  <  device group
```

The most specific policy that sets something wins for that setting only. For example:

| Policy | Applies to | Sets |
| --- | --- | --- |
| Baseline | All devices | CPU warning at 75 %, agent offline after 10 minutes, ring *Broad* |
| Example Dental | Client *Example Dental* | Alerts to Teams from *warning* on |
| File servers | Group *File servers* | Disk warning at 90 %, ring *Critical servers* |

`FS01` (a file server at Example Dental) gets CPU 75 % and 10 minutes from Baseline, Teams routing from Example
Dental, and the 90 % disk warning and the *Critical servers* ring from File servers. `DC01` at the same client keeps
ring *Broad*.

When two policies at the same level apply to a device (it is in two groups with a policy each), the one with the
**higher priority** (1 to 100) wins. A policy that is turned off applies nowhere.

A ring chosen for a device on **Patch management** itself always wins over a policy, so one device can still be moved
by hand. Patch management shows *(policy)* next to a ring that came from a policy. A policy that names a ring Patch
Center does not have is ignored.

**Effective settings of a device** at the bottom of the page shows, for one device, the policies that apply in order
and where each setting comes from. On the server:

```
sudo python3 /opt/hyperx-rmm/common/hxpolicies.py device FS01
sudo python3 /opt/hyperx-rmm/common/hxpolicies.py list
```

## Maintenance windows

While a window is open, Sentinel opens no incidents and sends no notifications about its devices: offline agents,
CPU, memory, disk, services, checks and patch state alike. An incident that was already open stays open (and resolves
by itself once the device is healthy again after the window). Devices in an open window are marked *maintenance* in
Sentinel health, and the page shows how many devices are muted.

- **Mute now**: pick devices, a device group or a client and a length (30 minutes to 24 hours). The window starts at
  once; **End now** closes it early.
- **Plan a window**: one-off (a start and an end in your browser's time, up to 14 days) or weekly (weekdays, a start
  time and a length, in the server's time zone, like Patch Center rings; a window may run past midnight). It applies
  to every device, clients, sites, device groups or devices you name.

Ended one-off windows are removed after 30 days. On the server: `sudo python3 /opt/hyperx-rmm/common/hxpolicies.py windows`.

## Audit and storage

Every change is in the audit log (service *ops*, route `/api/policies`, with the request) and in **Recent changes** on
the page. Policies and windows live in the device groups database, `/var/lib/hyperx-rmm/groups/groups.sqlite3`
(tables `policies` and `windows`), which is part of the nightly self-backup. Sentinel, Patch Center and the automation
engine read it; only the dashboard writes it.

Limits: 100 policies, 200 maintenance windows, 500 named devices per window.
