# Automation workflows

**Automation › Workflows** reacts to what HyperX RMM sees. A workflow is a trigger, optional conditions and up to five
actions. Workflows tell people, record what happened and prepare the next step. A script, a patch install or a
snapshot runs only when an administrator approves the request. The one exception is an
[auto-fix playbook](SMART-ALERTING.md#auto-fix-playbooks) that an administrator made automatic while auto-fix is
turned on for the server.

![The Automation page with a workflow waiting for approval and the run history](assets/screenshot-automation.png)

## Templates

**Start from a template…** next to **New workflow** fills in the editor with a ready-made workflow: device offline
(ticket and notice), patch run failed, certificate about to expire, threat found by Anti-Virus, help request becomes a
ticket, new device enrolled, disk almost full, and known exploited vulnerability (asks to install updates). Change
what you like; nothing is saved until **Save workflow**.

## Triggers

| Trigger | Fires when |
| --- | --- |
| Incident | A Sentinel incident opens at warning or critical (or critical only), optionally only when its text mentions a word |
| Metric threshold | CPU, memory or the fullest disk of a device stays above (or below) a percentage for a number of minutes. It fires once per streak |
| Device joins a group | A device becomes a member of a static or rule-based [device group](GROUPS.md) |
| Schedule | Hourly at a minute, or daily at a time on chosen weekdays, in the workflow's time zone. Optionally once for each device of a group |
| New vulnerability finding | A new [vulnerability finding](VULNERABILITIES.md) on a device at or above a risk level, optionally known exploited only. Accepted risks are ignored |
| Something happens on the server | A device goes offline, a new device enrolls, a patch run finishes (by default only failed, partial or timed-out runs), a user asks for help, a certificate is about to expire, a certificate renewal or install fails, or HyperX Anti-Virus finds a threat. These are the same events [webhooks](API.md#webhooks) send; a workflow sees them whether or not a webhook receiver is set up |

When a workflow is turned on (or its trigger changes) the first run only takes note of what already exists: old
incidents, findings, group members and server events do not fire. A schedule fires at most 30 minutes late, for example after a
restart, never for older times.

## Conditions

Device is or is not in a group, has or lacks a tag, platform, name pattern (`FS*`, `DC0?`), severity at least, time
of day (`22:00-06:00` spans midnight) and weekday, in the workflow's time zone, and whether a
[policy](POLICIES.md) covers the device. All or any must hold. A condition about
the device is false when the event has no device (a cluster or certificate incident, a schedule without a group);
"is not in", "does not have" and "does not match" are true then.

## Actions

| Action | What it does |
| --- | --- |
| Send a notification | Through the [notification channels](NOTIFICATIONS.md), with a severity (info, warning, critical) that each channel's routing respects. Optional extra text |
| Open an incident | An automation incident, also shown in Sentinel's Incident center, until an administrator closes it on the Automation page |
| Tag the device | Adds a tag (created if needed). This is HyperX RMM data, not a change on the device |
| Add to a static group | Adds the device to a static group |
| Run a read-only check | Device health from Sentinel (status, CPU, memory, fullest disk, open incidents), or an [uptime probe](UPTIME-PROBES.md) run now |
| Ask for approval | An approval request to run a Script Library script, install the approved pending updates (Patch management) or take a Proxmox snapshot of the device |
| Run an auto-fix playbook | Restart a service, run a script or clean up temporary files on the device, then check that the problem is gone and escalate if not. Asks for approval unless the playbook is automatic and auto-fix is on. See [Smart alerting](SMART-ALERTING.md#auto-fix-playbooks) |
| Open a ticket | A [ticket](PSA.md) for the device's client, with a priority and an optional subject (by default, what happened). While a ticket with the same device and subject is still open, no second one is opened |

Actions run in order. The result of a check, an incident or an approval request is added to a later notification in
the same workflow, so "check device health, then notify" sends the health with the notice.

A quiet period (minutes, per device, default 60) stops one workflow from acting on the same device again too soon. A
workflow acts on at most 20 events per run; more matches are noted in its run history.

**Test now** in the editor shows what the workflow would act on with the current data. It changes nothing and sends
nothing. Server events have nothing to show here: they start a workflow as they happen.

## Approvals

Approval requests wait on the Automation page. Each one says exactly what will run and on which device, which
workflow asked and why, and when it expires (1 to 168 hours, default 24). An identical request for the same device is
not repeated while one is waiting.

**Approve and start** records the decision and then starts the step from your browser with your account, through the
same call and checks as its own page: Script Library (`/updates/remote/scripts/api/run`, with the parameter values and
version saved in the action, see [Script Library](SCRIPTS.md#automation)), Patch management
(`/updates/command/patches/api/install`, which installs only updates already approved there) or the Proxmox snapshot
on the device page. Its outcome is recorded on the request. **Reject** closes it. A request nobody decides expires.

Read-only users see workflows, requests, incidents and the history, and get no change controls; the server refuses
their changes.

## Audit

Every workflow run (trigger, device, each action and its result) is written to the [audit log](AUDIT.md) as service
`automation`, action `automation.run`; expired requests as `automation.approval_expired`. Saving, turning on or off,
deleting workflows, approving, rejecting and closing incidents are recorded with the administrator who did it
(`ops`, `automation.*`). The approved step itself is recorded by Script Library, Patch management or Proxmox as usual.

## On the server

- Engine: `hyperx-rmm-automation.timer` runs `hxautomation.py run` every minute as root (the notification settings are
  root only).
- Store: `/var/lib/hyperx-rmm/automation/automation.sqlite3`, shared with the dashboard through the
  `hxops-automation` group. Runs, decided requests and closed incidents are kept for 90 days.
- `hxautomation list` lists workflows and their last run; `hxautomation approvals` lists waiting requests;
  `hxautomation playbooks` lists auto-fix playbooks and their runs.
- Server events: every event is kept for seven days in the webhook store (`/var/lib/hyperx-rmm/webhooks`, root only),
  and each workflow remembers the last one it read.
- Auto-fix steps: `hyperx-rmm-autofix.timer` runs `hxautomation.py fixes` every minute as root.
