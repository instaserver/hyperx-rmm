# Client portal and mobile app

Two ways to use HyperX RMM away from the console:

- The **client portal** (`https://ops.example.com/portal/`) is for the people at your clients. They sign in with their
  own portal account and see only their company's devices and tickets. They can open tickets and reply to you.
- **HyperX RMM Mobile** (`https://ops.example.com/m/`) is for your technicians. It is a phone-first app over the same
  servers as the dashboard: devices with quick actions, alerts, approvals, help requests and tickets.

Both install to a phone's Home Screen like an app (they are web apps; there is nothing to download from a store).

## Client portal

### Turn it on

1. Put each client's devices under that client on **Clients & sites** (see [CLIENTS.md](CLIENTS.md)). The portal
   shows a client exactly the devices assigned to it.
2. Open **Workspace › Portal & mobile** as an Administrator, tick **Turn on the client portal**, and fill in the portal
   title, your support phone, e-mail and hours (shown at the bottom of every portal page). Press **Save**.
3. Under **Portal accounts**, pick the client, type the person's name and e-mail address, and press
   **Create and get invitation link**. Copy the link and send it to the person yourself. It works once, for three days,
   and is not shown again: HyperX RMM keeps only a fingerprint of it.
4. The person opens the link, chooses a password (at least 12 characters), scans the QR code with an authenticator app
   (Microsoft Authenticator, Google Authenticator, 1Password, Bitwarden and others) and enters the code it shows. They
   get ten recovery codes and are signed in.

Two-factor sign-in is always on for portal accounts. Every later sign-in asks for the e-mail address, the password
and a code from the app (or one of the recovery codes).

### Who can reach it

A new install serves `/portal/` only to the administrator networks, like the console. To let clients sign in from
their own offices, or from anywhere, change it on the server:

```
sudo hyperx-rmm-networks portal "0.0.0.0/0 ::/0"      # anywhere
sudo hyperx-rmm-networks portal "198.51.100.0/24"     # one client office (several networks: separate them with spaces)
sudo hyperx-rmm-networks portal --admin-only          # back to the administrator networks
sudo hyperx-rmm-networks show                         # what is set now
```

Only the `/portal/` location changes. The console, sign-in, Command, Remote, Update Center, the REST API and every
agent endpoint stay limited to their own networks. The portal service checks the address again itself. The setting is
`portal_networks` in `/etc/hyperx-rmm/rmm.json`; upgrades keep it.

For clients outside your network, the HyperX RMM address must also be reachable from the internet (a port forward of
443 to the server, or a reverse proxy in front of it) and use a certificate their browsers trust (see
[CERTIFICATES.md](CERTIFICATES.md)).

### What a portal account sees

| Page | Shows |
| --- | --- |
| Overview | Devices online and offline, devices that need attention, open tickets and tickets waiting for them, your welcome text |
| Devices | Each of their devices: name, site, operating system, online or offline, last seen, whether its update check works, and the subjects of open alerts. No addresses, agent details, alert details or other clients |
| Tickets | Tickets they opened in the portal, and tickets where a technician shared a note with them. For each: subject, status, priority, device, their own description, shared notes and their replies |
| Recordings | Remote session recordings on their devices that you shared with them (**Security → Session recordings → Share**): device, remote desktop or terminal, when, how long, the technician, your note and until when it is available. **Play** opens the same player you use, without Delete. See [REMOTE-ACCESS.md](REMOTE-ACCESS.md#session-recording) |
| Account | Their details, and a form to change their password (it signs them out everywhere else) |

They never see time entries, billing, assignees, the ticket history, internal notes or the description of a ticket
a technician opened. A portal account cannot reach the console, Script Library, remote access, Command or any agent:
its cookie (`__Host-hxportal`) is checked only by the portal service, and the portal service cannot reach any of
them either.

### Tickets from the portal

- **Open a ticket**: subject, description, urgency (urgent, high, normal, low) and optionally one of their devices.
  It lands on **Tickets** with the client, the portal account's name and the client's SLA plan, like any ticket, and
  the history says *Opened in the client portal*.
- **Reply**: the reply appears in the ticket on **Tickets**, marked *From the client*. A ticket waiting on the client,
  or resolved, goes back to *open*. A reply never counts as your first response, and a closed ticket takes no replies
  (they open a new one).
- **Share a note**: when you add a note on **Tickets**, tick **Share with the client (portal)**. The client reads the
  note (never the time). Notes are internal unless you tick it. A ticket you opened yourself appears in the portal
  only once you share a note on it.

Untick **Portal accounts may open tickets and reply** in the portal settings to make the whole portal read-only, or
press **Read only** on one account.

### Managing accounts

On **Portal & mobile**, each account shows its state (*invited*, *active*, *invite expired*, *disabled*), whether it
may open tickets, its last sign-in and how many sessions are open.

| Button | Does |
| --- | --- |
| New invitation | A new link; resets the password and two-factor and ends their sessions. Use it for a new phone or a forgotten password |
| Read only / Allow tickets | Whether this account may open tickets and reply |
| Sign out | Ends their sessions |
| Turn off / Turn on | A turned-off account cannot sign in; its sessions end |
| Delete | Removes the account (type the e-mail address to confirm). Their tickets stay |

Moving an account to another client also ends its sessions. Turning the portal off signs everybody out. Only
Administrators see the buttons; the server refuses changes from anyone else.

### How it stays safe

- Portal accounts live in their own database (`/var/lib/hyperx-rmm/portal/portal.sqlite3`), separate from HyperX RMM
  users. Passwords are PBKDF2-SHA256 with 600,000 rounds; invitation links, session tokens and recovery codes are kept
  as hashes only.
- Sessions last eight hours, in a `Secure`, `HttpOnly`, `SameSite=Strict` cookie. Every change needs a same-origin
  request with the portal's own header, so another site cannot act for a signed-in person.
- A wrong e-mail address, password or code gets the same answer. Five failures lock the account for 15 minutes, and
  an address with many failures waits a minute.
- `hxportal.service` runs as a dynamic user with a read-only system; it writes only the portal database and the tickets
  database, and reads the device files the dashboard reads. It reads shared recordings only from the copies in
  `/var/lib/hyperx-rmm/shared-recordings`; the recordings folder itself is out of its reach.
- Every sign-in (successful or not), invitation, account change, ticket, reply and recording playback is in the audit
  log (service `portal` for the portal, `ops` for changes on the dashboard).

## HyperX RMM Mobile

Open `https://ops.example.com/m/` on a phone (the **Portal & mobile** page shows a QR code for it) and sign in as
usual. Then add it to the Home Screen:

- **iPhone and iPad**: Share › Add to Home Screen, and open HyperX RMM from there (push needs iOS 16.4 or later).
- **Android**: the browser menu › Install app (or Add to Home screen).

| Tab | Does |
| --- | --- |
| Home | Devices online and offline, open alerts, approvals and help requests waiting, the worst alerts right now, and push on this phone |
| Devices | Search every device you may see; open one for its state, open alerts and help requests, and quick actions: fresh heartbeat, patch scan, diagnostics, agent status |
| Alerts | Open incidents grouped by device, with acknowledge (and a note for the team) |
| Approvals | Requests waiting for you; approving or declining asks for a fresh authenticator code, which counts for five minutes |
| More | Help requests (read, reply, mark resolved), open tickets with their SLA state, the full dashboard, sign out |

The app uses your own sign-in, role and client limit: it can do no more than the dashboard lets you, and every
action is checked by the server and written to the audit log as if you had done it on the dashboard. Quick actions
need the **Device commands** permission and can need four-eyes approval. Turn on push in the app to get alerts and
approval requests on the phone (see [NOTIFICATIONS.md](NOTIFICATIONS.md)).

Like the console, the mobile app is served only to the administrator networks: on a phone, connect to your VPN first.

## Command line

On the server, as root:

```
sudo hxportal list                     # portal accounts, their client, state and last sign-in
sudo hxportal invite jane@example.com  # a new invitation link (resets password and two-factor)
sudo hxportal disable jane@example.com # turn an account off and end its sessions
```
