# Smart alerting

Fixed thresholds catch a full disk, but they miss a server that idles at 5 % CPU and suddenly runs at 60 % all night,
and they shout about a build server that is busy every afternoon. Smart alerting adds three things on top of the
[warnings and thresholds](WARNINGS.md): each device's learned normal, grouping so one problem is one notice, and
auto-fix playbooks that try the usual fix before anyone is paged.

## Learned baselines

Sentinel learns what is normal for every device from its own history (the hourly averages of the last 28 days):

| Check | Incident | When |
| --- | --- | --- |
| CPU vs normal | `<device>:baseline:cpu` | The average of the last 15 minutes is above the device's normal **for this hour of the day** by more than the sensitivity allows and by at least the rule's points (default 25) |
| Memory vs normal | `<device>:baseline:memory` | The same for memory (default 20 points) |
| Disk growth | `<device>:forecast:<mount>` | At the growth of the last 7 days the filesystem will be full within the rule's days (default 7) |

Being quieter than usual is never an alert. A device needs 7 days of history (Smart alerting › *Days of history*)
before its normal is used; until then its checks show **Learning** and never open an incident. Disk growth needs a
day of history.

The rules are under **Learned baselines** in Settings › Warnings & thresholds, like every other rule: severity
(warning by default, or off) and the threshold. **Sensitivity** sets how unusual a value must be: low is 4 standard
deviations, normal 3, high 2. Sentinel's device cards show the learned range for the current hour and when each
growing disk will be full.

A baseline incident works like any other: it opens after two unusual checks in a row, resolves after two normal ones,
triggers workflows ("A Sentinel incident opens" mentioning `vs normal` or `growth`) and goes to the notification
channels.

## Grouping, flapping and storms

Sentinel's notices are grouped:

- **By device or area.** A notice lists its changes under the device (`FS01 (2)`) or, for incidents that are not about
  one device, under Backups, Certificates, Network devices and so on. The Incident center has a *Group* column.
- **Related incidents.** When a device's agent goes offline (or a network device stops answering) in the same run as
  other incidents of that device, the notice shows the cause once with "+N related". Turn this off with
  *Fold the incidents of an offline device*.
- **Storms.** When 5 agents or more go offline in the same run (a site, switch or host lost power), the notice says so
  in one line with their names. The number is a setting.
- **Flapping.** An incident that opened 3 times within 60 minutes is flapping. One notice says so; its further opens and
  resolves are held until it is stable again (fewer opens in the window and no change for 10 minutes), and one more
  notice says in which state it ended. A flapping incident does not start workflows again and again.
- **Acknowledge.** An open incident can be acknowledged (with a note) through `POST /api/incidents`. Its further changes
  are held from notices until it resolves; the resolve is still sent. The acknowledgement covers that occurrence only.
- **Snooze.** **Acknowledge…** on the Alerts page asks for an optional note and how long: until it resolves, or a
  snooze of 1, 4 or 8 hours, 1 day or 3 days. When a snooze ends, the incident is unacknowledged again by itself and
  its changes notify as usual. **End snooze** ends it early.

Webhooks, the SIEM export and the audit trail still get every single change. Only the notification channels get the
grouped notice.

`GET /api/incidents` returns the open incidents in groups, worst first:

```
{"schema": 1, "sampled": 1800000000, "stale": false, "groups": [
  {"group": "FS01", "device": "FS01", "worst": "critical", "count": 2, "incidents": [
    {"key": "FS01:baseline:cpu", "subject": "FS01 cpu vs normal", "level": "warning",
     "message": "CPU 64% for 15 minutes, normally 5-20% at this hour", "first": 1799999000, "last": 1800000000,
     "observation": "current", "cause": null, "flapping": false,
     "ack": {"by": "admin @ 192.0.2.10", "at": 1799999500, "note": "Backup job"}}]}]}
```

`POST /api/incidents` with `{"action": "ack" | "unack", "key": "...", "note": "...", "hours": 4}` (`hours` is optional:
1, 4, 8, 24 or 72 makes it a snooze; same-origin, header
`X-HX-Incidents: 1`) acknowledges one. An incident about a device needs the role permission *Device commands* on that
device; other incidents need *Settings*. Client-limited roles see only their clients' devices.

## Auto-fix playbooks

A playbook is up to five steps that a [workflow](AUTOMATION.md) starts on one device:

| Step | What it does |
| --- | --- |
| Restart a service | `systemctl restart` (Linux) or `Restart-Service` (Windows), then waits until it runs. The agent and SSH services cannot be restarted |
| Run a script | A Script Library script, with a time limit |
| Clean up temporary files | Windows: files older than N days in the Windows and user temp folders. Linux: `/tmp` and `/var/tmp`, the journal and the package cache |
| Wait | 1 to 10 minutes |

Steps run in order; the first that fails stops the rest. They run through the Script Library's audited path (operator
`Auto-fix: <playbook>`), so they are in its run history and the session audit, and a server with script runs turned
off runs none.

After the steps, the playbook checks that the problem is gone (after 10 minutes by default): the Sentinel incident that
started the workflow resolved, or the metric is back under the workflow's threshold. Then:

- **Fixed:** recorded, and an info notice if the playbook asks for one.
- **Not fixed, or a step failed:** a notice at the playbook's severity (critical by default) with the steps and their
  output, and an automation incident until an administrator closes it.

**When a playbook may run by itself.** Each playbook either asks for approval every time (the default) or is
automatic. An automatic playbook runs without asking only while **auto-fix is turned on for the server** (Automation ›
Auto-fix playbooks, off on a new install). While it is off, automatic playbooks ask for approval too. Turning it off
also cancels automatic runs that have not started. An approved or queued run keeps a copy of the playbook as it was,
so a later edit never changes what was approved. A playbook runs at most *max runs* times per device in 24 hours
(default 3), never twice at once on one device, and never on a device of the wrong platform.

Example: an *Incident* workflow mentioning `Spooler`, with the playbook *Restart a service: Spooler*, fixes a stopped
print spooler on any Windows server and tells you only if the restart did not help.

## On the server

- Baselines: tables `baselines`, `baseline_hosts` and `growth` in `/var/lib/hyperx-rmm/sentinel-state/history.sqlite3`,
  learned again once an hour by the Sentinel collector (`src/common/hxbaselines.py`).
- Grouping: table `flapping` in the same database (`src/common/hxcorrelate.py`); acknowledgements in the automation
  store.
- Playbooks and their runs: `/var/lib/hyperx-rmm/automation/automation.sqlite3`. The steps run on
  `hyperx-rmm-autofix.timer` (`hxautomation fixes`, root, every minute); the automation engine checks the result and
  escalates. `hxautomation playbooks` lists playbooks, the server switch and recent runs.
- Audit: `automation.fix_queued`, `automation.fix_run` and `automation.fix_result` (service `automation`).
