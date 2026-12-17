# Clients and sites (multi-tenancy)

One HyperX RMM server can look after several customers, or several departments, while each of them sees only its own
devices. A **client** is a customer and a **site** is one of its locations. Every device belongs to exactly one
client and at most one of its sites.

A server with one customer does not need to do anything. Every device starts in the **Default** client, and the
console looks exactly as before until a second client exists.

![The Clients & sites page with four clients, their sites and the client switcher in the header](assets/screenshot-clients.png)

## Set up clients

Open **All Agents › Clients & sites** as an Administrator.

1. Type a client name (and, if you like, notes such as contract hours) and press **Add client**.
2. On the client's card, press **Change** to rename it, add sites, or delete it. Deleting a client moves its devices
   back to Default; you type the client's name to confirm.
3. In **Devices**, tick devices, choose a client and site, and press **Move**. To move many devices at once, pick
   *every device in* a device group instead of *the selected devices*. Devices that enroll later start in Default.

Only Administrators change clients, sites and assignments. Every change is in the audit log and in **Recent changes**.

## Client custom fields

Fields defined *per client* on Groups & tags (contract tier, backup window, after-hours support) appear on each
client's card. Press **Change** on the card to fill them in. Rule-based device groups can match on them, scripts read
them as `HX_CLIENT_FIELD_<key>`, and the Custom fields report lists them. See [GROUPS.md](GROUPS.md).

## Give a technician one client

On **User Management › Roles**, make a custom role and, under **Clients**, choose **Only these clients**. People with
that role:

- see only those clients' devices on every page they can open: overview, All devices, posture, configuration checks
  and compliance, vulnerabilities, software inventory, groups, documentation, Patch Center, Script Library and
  Approvals. Totals, scores and the compliance evidence are counted again from their devices only;
- can act only on those devices (remote access, scripts, commands, patch installs, restarts), and only with the
  device permissions the role holds;
- do not see whole-server pages: Proxmox, Sentinel health, Settings, notifications, integrations, Update Center,
  API & webhooks, reports and the audit log are refused by the server, and their links are hidden;
- see only themselves in the user list, and only approval requests about their own clients' devices.

A role limited to clients holds device permissions only, like a role limited to device groups. A role can have both
limits; then a device must be in one of the groups *and* one of the clients.

Administrators and Read-only users always see every client.

## The client switcher

When there is more than one client, the header shows a **Client** menu. Choosing a client narrows every page to its
devices, until you choose **All clients** again. It is a view filter kept in your browser (a cookie), not a
permission: it never shows anything your role could not see anyway. People limited to several clients can use it to
switch between their own clients.

## Tokens, webhooks, reports and SIEM

- **REST API tokens and webhook receivers** (Administration › API & webhooks) can be limited to clients: a token then
  reads only those clients' devices, and a receiver gets events only about them.
- **Report schedules** (Administration › Reports) can cover one client: choose *Client: name* under Devices to send
  a customer its own monthly patch, vulnerability and posture report.
- **SIEM export** adds the device's client to every event about a device (`cs6Label=client` in CEF, `client` in
  JSON), so the SIEM can route events per customer. Nothing is added on a server with one client.

## Tickets and billing per client

Workspace › Tickets keeps tickets, time and SLA timers per client, with a monthly billing summary per client. A role
limited to clients sees and works only its own clients' tickets. See [PSA.md](PSA.md).

## IT documentation per client

Workspace › IT documentation keeps documents, checklist runs and passwords per client. A role limited to clients
sees only its own clients' items and the shared knowledge base, never shared passwords. See [IT-DOCS.md](IT-DOCS.md).

## The client portal

The people at a client can sign in to the client portal (`/portal/`) with their own portal account and see that
client's devices and tickets, open tickets and reply. See [PORTAL.md](PORTAL.md).

## Where it is stored

Clients, sites and assignments live in the device groups database,
`/var/lib/hyperx-rmm/groups/groups.sqlite3` (tables `clients`, `sites`, `client_devices`), and roles keep their client
limit in `/var/lib/hyperx-rmm/identity/roles.json`. Both are in the nightly self-backup.

On the server:

```
sudo python3 /opt/hyperx-rmm/common/hxclients.py list          # clients, sites and device counts
sudo python3 /opt/hyperx-rmm/common/hxclients.py device FS01   # the client and site of one device
```
