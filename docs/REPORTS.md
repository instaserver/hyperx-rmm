# Scheduled reports

**Administration › Reports** makes PDF and CSV reports from what HyperX RMM already knows, and e-mails them every week
or every month. Nothing on a device changes.

| Report | What it shows |
| --- | --- |
| Patch compliance | Per device: up to date, updates pending (with their names), restart required, last scan. Share of compliant devices |
| Vulnerabilities | Devices ranked by risk score, open findings (CVE, level, device, package, installed and fixed version, fix-by date), overdue findings, accepted risks with who accepted them, why and until when, findings fixed in the period and the mean time to fix |
| Hardware & software inventory | Per device: operating system, vendor, model, serial number, CPU, memory, number of programs or packages, last inventory; devices per operating system |
| Backups | VMs and containers with their newest Proxmox Backup Server backup, age and verification, failed backup tasks in the period, and the HyperX RMM self-backup |
| Security posture | Per device: antivirus, firewall, encryption, Secure Boot, administrators and automatic updates, and how many devices fail each check |
| Uptime | Per device: availability in the period, state now, running since and last heartbeat; uptime probes and their availability |
| Warranties & licenses | Warranties expired, ending soon or not recorded, with coverage and supplier; licenses with seats, installs or assigned devices, expiry and renewal cost ([LIFECYCLE.md](LIFECYCLE.md)) |
| Hardware age & refresh plan | Average age, devices past their lifespan or due within the planning window, devices to replace per year with estimated costs, the age distribution, and every device with its replace-by date |
| Custom fields | Every device with its client, site and custom field values, and every client with its client field values (as they are now). The CSV has one column per field (`field.<key>`, `client_field.<key>`) |

A **PDF** holds every report of a schedule, each with its figures first and then its tables (up to 600 rows per table).
A **CSV** has every row, one file per report, in UTF-8 with a header row; a cell that starts with `=`, `+`, `-` or `@`
is prefixed with `'` so a spreadsheet never runs it as a formula.

![Reports page](assets/reports-page.png)

## Download a report now

Everyone who can open the dashboard, the Read-only role included, can download a report: choose the reports, every
device or one device group, the last 7 or 30 days, and **Download PDF** or **Download CSV** (a ZIP with one CSV per
report when you chose more than one).

## Schedules

Administrators, and custom roles with the *Settings* permission ([ROLES.md](ROLES.md)), add schedules with
**New schedule**:

- **Reports**: one or more of the eight above.
- **Devices**: every device, or one [device group](GROUPS.md). For reports per site, make a group per site (static,
  or a rule on a *Site* custom field) and one schedule per group. VMs and containers in the backup report are matched
  to the group by name. Uptime probes are not tied to devices, so they appear only in reports for every device.
- **When**: weekly on a day of the week, or monthly on a day from 1 to 28, at a time. Times use the time zone set
  under Administration › Notifications, or the server's own when it is blank.
- **Format**: PDF, CSV or both.
- **Recipients**: up to 20 addresses, or none to use the recipients of the E-mail channel.

A **weekly** report covers the seven days before it is sent; a **monthly** report covers the previous calendar month
(the report sent on 1 January covers December). Figures that describe the current state, such as pending updates
or open findings, are as of the moment the report is made. Availability, findings fixed, the mean time to fix and
failed backup tasks are counted over the period. Proxmox keeps seven days of the task history HyperX RMM reads, so a
monthly report lists the failed backup tasks of its last week.

**Send now** sends a schedule within a minute, whether it is paused or not. **Pause** stops a schedule without
deleting it. Every change and every send is listed on the page, and changes are written to the
[audit log](AUDIT.md).

The Read-only role, and any role without the *Settings* permission, sees the schedules, the recent sends and the
changes, and can download reports, but cannot add, change, pause, send or delete a schedule: the page hides those
controls and the server refuses them.

## E-mail

Reports go out through the **E-mail** channel of Administration › Notifications, which must be turned on (its
mail server, sender and TLS settings are used). Reports are sent whatever the channel's severity, quiet hours and
digest settings. The message lists the headline figures of each report and carries the PDF and CSV files (at most
20 MB in total). A send that fails is tried again after 30 minutes, up to three times; then the schedule waits for
its next period. The reason shows next to the schedule, for example *Turn on the E-mail channel under
Administration › Notifications to send reports* or *The mail server refused the user name or password*.

## How it works

| | |
| --- | --- |
| Schedules | `/var/lib/hyperx-rmm/reports/reports.sqlite3` (group `hxops-reports`, written by the dashboard) |
| Sending | `hyperx-rmm-reports.timer` runs `hxreports.py run` every minute as root: it works out each schedule's next send time, builds the reports that are due and e-mails them |
| Data | The dashboard's own files in `/var/lib/hyperx-rmm/ops` (patch scans, backups, vulnerabilities, inventory, posture, Sentinel, metric history), the vulnerability store for the mean time to fix and the self-backup status |
| Device availability | The share of minutes in the period with an agent heartbeat (one sample a minute in the metric history). A device enrolled during the period counts from its first heartbeat |
| PDF | Written by `src/common/hxpdf.py` with the standard Helvetica fonts; no extra packages |

### Commands

```
hyperx-rmm-reports list                                # schedules and their next send time
hyperx-rmm-reports send 3                              # send schedule 3 now
hyperx-rmm-reports build patch,vulnerabilities pdf /tmp/report.pdf --group "Site A" --monthly
journalctl -u hyperx-rmm-reports.service
```
