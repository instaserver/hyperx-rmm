# Warnings & thresholds

**Administration → Settings → Warnings & thresholds** decides what raises a warning or a critical alert in every part
of HyperX RMM, and at which threshold. Read-only users can see the settings but not change them.

Each condition raises **Critical**, **Warning** or **Don't warn**. "Don't warn" still shows the condition (for example
"Updates available" on the compliance page), but it counts as healthy: no warning on the dashboard, no Sentinel
incident and no notification. Notifications use the same critical and warning levels.

| Area | Conditions (default) |
| --- | --- |
| Replication | job fails (critical) · last replication older than 45 min (warning) · templates: older than 48 h (warning) · HA guest without a replication job (critical) |
| Backups | task fails (critical) · verification fails (critical) · newest backup older than 26 h (warning) · overdue after 48 h (critical) · no backup (warning) |
| Snapshots | open Proxmox snapshot older than 0 days, i.e. any (warning badge on All devices) |
| Certificates | expires within 30 days (warning) · within 7 days (critical) · expired (critical) |
| Patching | updates available (warning) · restart required (warning) |
| Device resources | CPU 75 % / 90 % · memory 80 % / 90 % · disk 80 % / 90 % (warning / critical) |
| Agents | not reported for 4 minutes (critical) · older agent version than the release (warning) |
| Storage | ZFS, Proxmox Backup Server and Synology volumes full to 80 % / 90 % (warning / critical) |
| Synology | drive warning (warning) · drive failing or crashed (critical) |
| Cluster | HA in maintenance or a transitional state (warning) |
| Network devices | device does not answer (critical) · watched switch port down (warning) · printer fault (warning) · printer supply at 10 % (warning) · UPS on battery (warning) · UPS battery at 30 % or reported low (critical) · UPS load 90 % (warning) |
| Learned baselines | CPU 25 points above the device's normal for the hour (warning) · memory 20 points above normal (warning) · a disk will be full within 7 days at its recent growth (warning). See [Smart alerting](SMART-ALERTING.md) |

The defaults are the values HyperX RMM used before this setting existed. Changes apply at the next collection
(about a minute; certificates and backups within 5 minutes). Restore defaults resets every condition and keeps the VM
replication intervals.

**Smart alerting** (below the rules) sets the sensitivity of the learned baselines, the days of history they need,
when an incident counts as flapping and how many agents going offline together become one notice. See
[Smart alerting](SMART-ALERTING.md).

Until the settings are first saved, Sentinel keeps the thresholds and heartbeat in `/etc/hyperx-rmm/ops/sentinel.json`.
After that, this page is the one place for them.

## A VM's own replication interval

On **Virtualization → Cluster & replication**, the **Expected** column shows how old each VM's last replication may get
before HyperX RMM warns. **Change** sets a VM's own interval: every day, week, month (31 days), 3 months, any number of
hours, or **Never warn about its age** for templates and VMs replicated by hand. A failed replication job still alerts.
The VM names link to the device page of the VM's agent; a VM without the agent links to its row in "Proxmox VMs
without the HyperX Agent" on All devices.

## Where it is stored

`/etc/hyperx-rmm/alerts.json` (root, mode 0644, no secrets), written by Update Center:

```json
{
  "schema": 1,
  "rules": {"backup.aging": {"severity": "warning", "value": 26}, "patch.pending": {"severity": "off"}},
  "replication_vms": {"105": {"hours": 744, "note": "Replicated monthly"}, "9000": {"hours": 0, "note": "Template"}}
}
```

A missing or damaged file means the defaults. The rule list is in `src/common/hxalerts.py`.
