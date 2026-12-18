# HyperX Help: help requests from the people at your devices

HyperX Help gives the person signed in on a managed device a way to ask IT for help, add a picture of their screen
if they choose, and read your answers. Their request lands on **Help requests** in the dashboard, with a notice on
your notification channels, a `help.requested` webhook event and, if you want, a ticket.

It is **off** on a new installation. Turn it on under **Help requests > Settings > Show the HyperX Help app on every
device with an agent**; devices pick it up within about five minutes and remove it the same way when you turn it off.

## What people see

| | Windows | Linux desktops |
| --- | --- | --- |
| Where | A **?** icon in the notification area, started at every sign-in (scheduled task *HyperX Help*, group Users, no elevation) | **Request IT help** in the application menu (`/opt/hyperx-help/hyperx-help`, `hyperx-help --text` in a terminal) |
| Request help | Subject, description, urgency (Low, Normal, High: I cannot work), optional phone and e-mail, and **Include this picture of my screen** with a preview (all monitors, JPEG, at most 1600 pixels wide) | The same questions through `zenity`, and a screenshot from `grim`, `gnome-screenshot`, `spectacle`, `scrot` or `import` when one is installed |
| Self-service portal | **My requests and answers**: each request with its state and your replies, your company's support phone, e-mail, hours and web page, this computer's name, user, Windows version and addresses with a **Copy** button | **My requests and answers** and **Contact IT support** |
| Notices | A balloon when a new answer arrives | Open the window again to see new answers |

Answers reach the device within a few minutes (at once when the person opens their requests or clicks **Check for
answers**). Internal notes never leave the server.

## How it stays safe

- The app runs as the person, with no rights. It writes the request into a drop folder
  (`C:\ProgramData\HyperXHelp\outbox`, `/var/lib/hyperx-help/outbox`) where everyone may add a file but nobody can
  list or read anyone else's.
- The agent (SYSTEM / root) names the account from **the file's owner**, never from what the file says. Windows
  accepts only user accounts (`S-1-5-21-…`, Entra ID `S-1-12-1-…`); Linux refuses files with more than one name
  (hard links). Each person reads only their own requests (`status\<SID>.json`, `status/<uid>.json`, readable by that
  account alone).
- The request travels over the agent's enrolled SSH identity like any other report. The Sentinel receiver checks
  every field, keeps at most 20 waiting requests per device, and accepts a screenshot only if it is a real JPEG or
  PNG of at most 700 KB. The dashboard shows it as an image from its own address, never as HTML.
- Nothing on the device changes. The app sends text and a picture the person chose to send.

## Answering

**Help requests** lists open requests first, with filters (Open, New, Mine, Resolved, All) and a search. Open one to
see the device details, the message, the screenshot and the conversation, then:

- **Send reply**: shown in the app on that device. A first reply takes the request and marks it *In progress*.
- **Add internal note**: for technicians only.
- **State**: New, In progress, Waiting for the user, Resolved. **Take it** / **Release**.
- **Open ticket**: opens one in the ticketing integration (Integrations › Ticketing: Jira, ServiceNow, Zendesk or a
  webhook) when one is set up, and otherwise on **Workspace › Tickets** for the device's client, with the request's
  urgency as its priority. Turn on **Open a ticket for every new request** to do it automatically.
- **Delete screenshot** or **Delete request**.

Reading needs no permission. Answering needs the **Help requests** permission on the request's device (a device
permission, so a role limited to clients or device groups answers only its own devices). The settings need
**Settings**. Every change is written to the audit log.

Notifications go out at the urgency's level (Low: info, Normal: warning, High: critical), at most ten per device per
hour; more requests are still kept.

## Settings

| Setting | Default | |
| --- | --- | --- |
| Show the app | Off | |
| Company name, welcome text, phone, e-mail, support page, hours | empty | Shown in the app |
| Offer a screenshot | On | Always the person's choice |
| Open a ticket for every request | Off | Integrations › Ticketing when set up, otherwise Workspace › Tickets |
| Delete resolved requests after | 180 days | |
| Delete screenshots after | 30 days | |

## Consent for remote PowerShell

With the app on, `sudo hxremote-session consent windows-terminal on` makes remote PowerShell sessions wait for the
person signed in at the console to click **Allow**, like the existing prompts for Windows remote desktop and Linux
terminals. See [REMOTE-ACCESS.md](REMOTE-ACCESS.md#asking-the-user-first-consent).

## On the server

| | |
| --- | --- |
| `hyperx-rmm-help.timer` | Every 30 seconds, as root: `hxhelp sync` takes new requests from `/var/lib/hxsentinel/inbox/help`, notifies, opens tickets and writes each device's app view to `/var/lib/hxsentinel/help` |
| `/var/lib/hyperx-rmm/help/help.sqlite3` | Requests, screenshots and conversations (group `hxops-help`, shared with the dashboard) |
| `hxhelp list`, `hxhelp show ID` | Open requests, one request with its conversation |

Agents need the release that carries HyperX Help (agent update after 1.3.0); older agents simply never show the app.
