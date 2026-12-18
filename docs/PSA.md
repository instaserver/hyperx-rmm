# Tickets, time and SLAs

HyperX RMM has a light service desk built in: tickets per client, the time spent on them, SLA timers, and a monthly
billing summary per client. Open it from **Workspace › Tickets**. The sidebar badge counts tickets that are past an
SLA target.

It is not an invoicing system. HyperX RMM is licensed for non-commercial use, and the billing summary only adds up
the hours and the rates you entered so you can see where the time went.

## Tickets

Press **New ticket**, pick the client (and, if you like, a site and a device), write a subject and choose a priority:
urgent, high, normal or low. Typing a device that belongs to another client switches the client to match; the server
refuses a device that is not the client's.

A ticket moves through five statuses:

| Status | Meaning |
| --- | --- |
| New | Nobody has answered yet |
| Open | Someone is working on it. The first note, time entry or status change moves a new ticket here and counts as the first response |
| Waiting on customer | The resolution clock stops until the status changes again |
| Resolved | The resolution clock stops; reopening the ticket starts it again |
| Closed | Hidden from the list unless you choose *Closed* or *Every ticket* |

Click a ticket to see its details. There you change the status, priority, assignee and external ticket, add notes
and time, and read the history of every change. Each entry has a date (the day the work was done), minutes, a
*Billable* tick and a note. The **+15m**, **+30m** and **+1h** buttons add to the minutes. You can delete your own
entries; an Administrator can delete anyone's.

### Canned replies

At the bottom of **SLA plans and rates**, **Canned replies** keeps up to 200 short texts with a title, such as "Reboot needed" or
"Waiting for the vendor". In a ticket, pick one under **Canned reply** above the note box and it is put into the
note, where you can change it before saving. Adding, changing and deleting canned replies needs the Settings
permission; everyone who works tickets can use them.

### Merging a duplicate

When two tickets describe the same problem, open the duplicate and use **Merge into another ticket**. The list shows
the other open tickets of the same client. Merging moves every note, time entry and client reply to the chosen
ticket, adds the duplicate's description there as a note, and closes the duplicate with *Merged into #N*. A ticket
shared in the portal keeps being shared. Both tickets record the merge in their history, and you need access to
both tickets.

### The client portal

Tick **Share with the client (portal)** on a note and the people at the client read it in the
[client portal](PORTAL.md); the minutes stay internal. Tickets they open in the portal, and their replies, appear here
marked *From the client*; a reply moves a ticket that waits on them (or is resolved) back to *open*. Only an
Administrator can delete a reply from the client.

### Next to Jira, ServiceNow and Zendesk

The [ticketing integrations](ENTERPRISE-INTEGRATIONS.md) keep opening tickets in Jira, ServiceNow, Zendesk or a webhook
from incidents and vulnerability findings. When the conversation with the customer happens there, open a ticket
here too and put the external number (for example `OPS-12`) in **External ticket**: the time you log still adds up per
client, and the number is in the billing CSV.

![Tickets & time with SLA timers per ticket](assets/screenshot-tickets.png)

## SLA timers

Every ticket has two timers:

- **Response**: from opening to the first response. Waiting on the customer does not stop it.
- **Resolution**: from opening to resolved, without the time spent waiting on the customer.

Each timer shows **Running** (with the time it is due), **At risk** (75% of the target used), **Breached**, **Paused**
(waiting on the customer) or **Met**.

The targets come from an **SLA plan**. Open **SLA plans & rates**:

- The **Standard** plan always exists and counts round the clock: urgent 15 minutes to respond and 4 hours to resolve,
  high 1 h and 8 h, normal 4 h and 24 h, low 8 h and 72 h. Change its targets as you like.
- **Add a plan** for other terms, for example business hours only. A business-hours plan counts only the days and the
  hours you tick, in its time zone (an IANA name such as `Europe/Berlin` or `America/New_York`). A ticket opened on
  Friday at 16:30 with a one-hour target in a 08:00 to 17:00 plan is due on Monday at 08:30.
- Under **Clients**, pick each client's plan. A new ticket takes its client's plan and keeps it; changing the priority
  takes that priority's targets from the same plan. A plan that tickets which are not closed still use cannot be
  deleted.

## Billing summary

The **Billing** tab adds up one month (by the date of each entry) per client:

| Column | Meaning |
| --- | --- |
| Billable | Billable time, each entry rounded up to the rounding step (15 minutes unless you change it) |
| Not billable | Time logged with *Billable* unticked |
| Contract | Contract hours included this month, and how many of them were used |
| Charged | Billable time past the contract hours (all of it when the client has no contract hours) |
| Rate / hour | The client's rate, or the default rate |
| Amount | Charged time at the rate |

**Download CSV** gives every entry of the month (client, date, ticket, subject, device, external ticket, technician,
minutes, rounded minutes, note) and the per-client totals. Cells that start with `=`, `+`, `-` or `@` are written as text so a
spreadsheet never runs them.

Set the rates under **SLA plans & rates**: the currency, the default rate per hour and the rounding step under
*Billing*, and per client a rate and contract hours per month under *Clients*.

## Who can do what

| Who | Can |
| --- | --- |
| Everyone who signs in | See tickets. A role limited to clients sees only its clients' tickets; the client switcher in the header narrows the list to one client |
| **Tickets and time** permission | Open and work tickets, change their status, log time. It is a device permission: a role limited to clients holds it for its own clients only, and a role limited to device groups may name only its own devices on a ticket |
| **Settings** permission | Change SLA plans, client rates and contract hours, the currency, default rate and rounding |
| Billing summary | Administrators, Read-only users and custom roles without a client or device-group limit (it shows every client's rates and amounts) |

Every change is in the [audit log](AUDIT.md) (the action, ticket and minutes; the text of notes stays in the tickets
store).

## Where it is stored

`/var/lib/hyperx-rmm/psa/psa.sqlite3`, written by the dashboard (group `hxops-psa`), and in the nightly self-backup.

On the server:

```
sudo python3 /opt/hyperx-rmm/common/hxpsa.py list               # open tickets with their SLA state
sudo python3 /opt/hyperx-rmm/common/hxpsa.py billing 2026-12    # the billing summary of a month, as CSV
```
