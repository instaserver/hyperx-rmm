# Scheduled reports

**Reports** (in the sidebar) makes PDF and CSV reports from what HyperX RMM already knows, and e-mails them every week
or every month. **Client reports** send every client its own branded monthly PDF. Nothing on a device changes.

| Report | What it shows |
| --- | --- |
| Health summary | A health score from 0 to 100, devices online, availability, alerts raised in the period and open now, each area (availability, patching, backups, security posture, vulnerabilities, alerts) with its state, the devices that need attention and why, and every alert of the period |
| Patch compliance | Per device: up to date, updates pending (with their names), restart required, last scan. Share of compliant devices |
| Vulnerabilities | Devices ranked by risk score, open findings (CVE, level, device, package, installed and fixed version, fix-by date), overdue findings, accepted risks with who accepted them, why and until when, findings fixed in the period and the mean time to fix |
| Hardware & software inventory | Per device: operating system, vendor, model, serial number, CPU, memory, number of programs or packages, last inventory; devices per operating system |
| Backups | VMs and containers with their newest Proxmox Backup Server backup, age and verification, failed backup tasks in the period, and the HyperX RMM self-backup |
| Tickets | Tickets opened and resolved in the period and open now, the share resolved within their SLA, SLA breaches, the average time to resolve, time worked and billable time, a count per priority and every ticket with its SLA result ([PSA.md](PSA.md)) |
| Security posture | Per device: antivirus, firewall, encryption, Secure Boot, administrators and automatic updates, and how many devices fail each check |
| Uptime | Per device: availability in the period, state now, running since and last heartbeat; uptime probes and their availability |
| Warranties & licenses | Warranties expired, ending soon or not recorded, with coverage and supplier; licenses with seats, installs or assigned devices, expiry and renewal cost ([LIFECYCLE.md](LIFECYCLE.md)) |
| Hardware age & refresh plan | Average age, devices past their lifespan or due within the planning window, devices to replace per year with estimated costs, the age distribution, and every device with its replace-by date |
| Custom fields | Every device with its client, site and custom field values, and every client with its client field values (as they are now). The CSV has one column per field (`field.<key>`, `client_field.<key>`) |

A **PDF** holds every report of a schedule, each with its figures first and then its tables (up to 600 rows per table).
A **CSV** has every row, one file per report, in UTF-8 with a header row; a cell that starts with `=`, `+`, `-` or `@`
is prefixed with `'` so a spreadsheet never runs it as a formula.

![Reports page](assets/reports-page.png)

## Client reports

A client report is a schedule that sends **every client its own report**: one PDF per client that covers only that
client's devices and tickets, e-mailed to that client's contacts.

1. Under **Report branding**, enter your company name and choose a logo (PNG, JPEG, WebP or GIF), an accent colour,
   a footer line (for example your support address and phone number) and, if you like, a note for the cover page.
   **Download a sample PDF** shows the result.
2. Under **Client report contacts**, enter up to 10 addresses for each client.
3. Click **New client report**. It suggests a monthly report on the 1st at 08:00 with the Health summary, Patch
   compliance, Backups and Tickets, as a PDF, for *Each client: its own report*. Change anything, add your own team as
   recipients (up to 10, they receive every client's report) and save.

Each client with at least one device gets one e-mail with its PDF, sent to its report contacts and the schedule's own
recipients; when neither is set, it goes to the E-mail channel recipients. The subject reads *Example IT IT report for
Acme (November 2026)*; the message lists the headline figures, carries no link into HyperX RMM and ends with your
footer line. Clients without devices get nothing.

When some clients' reports fail (a mailbox refuses the message, for example), the schedule shows which ones, and the
retry 30 minutes later sends only those. **Send now** sends every client again.

### Branding

With a company name or a logo saved, every PDF (client reports, other schedules and downloads) starts with a cover
page: your logo and company name at the top, the kind of report (*Monthly IT report*), who it is for, the period, the
reports it holds and the headline figures of the Health summary (or of the first report). The accent colour is used
for the bars, figure tiles and table headers, and the footer line runs along the bottom of every page. Without
branding, PDFs look as before.

The browser turns the logo into a JPEG of at most 900 × 300 pixels on a white background before it is saved, so
transparent PNG logos work. Branding is stored with the schedules and needs the *Settings* permission to change;
everyone who can open Reports sees it.

### The health score

The score is the average of the areas that have data, each from 0 to 100:

| Area | Score |
| --- | --- |
| Availability | Average share of minutes with an agent heartbeat in the period |
| Patching | Share of devices with no pending updates in their last patch scan |
| Backups | Share of VMs and containers with a current backup |
| Security posture | Share of devices without a critical posture finding |

90 or more shows as good, 75 to 89 as a warning, below 75 as critical. Vulnerabilities and alerts are listed next to
the score but do not change it. Alerts are the monitoring incidents opened in the period, read from Sentinel's own
history when the timer sends the report; a report downloaded from the dashboard counts from the 100 most recent
monitoring events and says so.

## Report builder

**Report builder** makes a report of your own: one row per device, with the columns you pick, only the devices that
match your filters, in the order you choose. Press **New custom report**, then:

- **Columns**: device, platform, operating system, client, site, tags, kernel, vendor, model, serial, CPU, cores,
  memory, software entries, last inventory, patch status, pending updates, restart required, last patch scan,
  purchase date, warranty end and status, age, replace-by date, refresh status, and every device custom field.
  *Device* is always the first column.
- **Only devices where**: up to eight filters, all of which must match, such as *Warranty end is less than
  2027-06-30*, *Operating system contains Debian*, *Pending updates is more than 0* or *Owner is empty*. Text compares
  without regard to case; dates are compared as YYYY-MM-DD.
- **Sort by** one of the chosen columns. Devices with an empty value come last either way.

A saved custom report has **PDF** and **CSV** buttons in the list, and appears under **Download a report now**
(unticked) and in the report list of every schedule, so it can go out weekly or monthly like the others, for all
devices, one group or one client. A custom report that a schedule still sends cannot be deleted. Creating, changing
and deleting custom reports needs the same permission as schedules.

## Download a report now

Everyone who can open the dashboard, the Read-only role included, can download a report: choose the reports, every
device or one device group, the last 7 or 30 days, and **Download PDF** or **Download CSV** (a ZIP with one CSV per
report when you chose more than one).

## Schedules

Administrators, and custom roles with the *Settings* permission ([ROLES.md](ROLES.md)), add schedules with
**New schedule**:

- **Reports**: one or more of those above.
- **Devices**: every device, one client, *Each client: its own report* (see Client reports above), or one
  [device group](GROUPS.md). For reports per site, make a group per site (static,
  or a rule on a *Site* custom field) and one schedule per group. VMs and containers in the backup report are matched
  to the group by name. Uptime probes are not tied to devices, so they appear only in reports for every device.
- **When**: weekly on a day of the week, or monthly on a day from 1 to 28, at a time. Times use the time zone set
  under Administration › Notifications, or the server's own when it is blank.
- **Format**: PDF, CSV or both.
- **Recipients**: up to 20 addresses (10 for a client report), or none to use the recipients of the E-mail channel.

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
| Schedules | `/var/lib/hyperx-rmm/reports/reports.sqlite3` (group `hxops-reports`, written by the dashboard), with the branding, the logo and the client report contacts |
| Sending | `hyperx-rmm-reports.timer` runs `hxreports.py run` every minute as root: it works out each schedule's next send time, builds the reports that are due and e-mails them |
| Data | The dashboard's own files in `/var/lib/hyperx-rmm/ops` (patch scans, backups, vulnerabilities, inventory, posture, Sentinel, metric history), the vulnerability store for the mean time to fix and the self-backup status |
| Device availability | The share of minutes in the period with an agent heartbeat (one sample a minute in the metric history). A device enrolled during the period counts from its first heartbeat |
| Tickets | The ticket store `/var/lib/hyperx-rmm/psa/psa.sqlite3`, read only |
| Alerts | Sentinel's incident history `/var/lib/hyperx-rmm/sentinel-state/history.sqlite3` (root only), read only |
| PDF | Written by `src/common/hxpdf.py` with the standard Helvetica fonts and the logo as an embedded JPEG; no extra packages |

### Commands

```
hyperx-rmm-reports list                                # schedules and their next send time
hyperx-rmm-reports send 3                              # send schedule 3 now
hyperx-rmm-reports build patch,vulnerabilities pdf /tmp/report.pdf --group "Site A" --monthly
hyperx-rmm-reports build health,patch,backups,tickets pdf /tmp/acme.pdf --client 2 --monthly
journalctl -u hyperx-rmm-reports.service
```
