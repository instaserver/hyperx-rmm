# Notifications

HX RMM sends a notice when something needs a person: a Sentinel incident opens, changes or clears, a patching
action fails, or node maintenance starts, finishes or stops. Notices go to any of eight channels. Each channel decides
for itself which severities it sends, whether it stays quiet at night and whether it waits for one daily digest.

Set it up under **Administration → Notifications** (administrators only, from an administrator network). The page
saves `/etc/hxrmm/notify.json` (root only, mode 0600) through Update Center. Passwords, tokens and webhook
addresses are written to the server and never sent back to the browser: the page shows only that one is saved, and
the host name of a saved webhook address. Leave a secret blank to keep the saved one.

Every channel has a **Send test** button. It saves the page first if you changed anything, then sends a test notice
on that channel at once, whatever its routing, and shows the result: "Sent", or why it failed (for example "The
service answered HTTP 401" or "Certificate not trusted"). A channel can be tested before it is switched on.

**Send a test of each severity**, under the channels, sends one info, one warning and one critical test notice through
the normal routing and lists what each channel did with each one: sent, skipped (below its minimum), held for quiet
hours or added to the digest. Use it after changing the routing to see where a real notice would go.

## Channels

| Channel | What you need | Notes |
| --- | --- | --- |
| E-mail | Mail server, port, STARTTLS or SSL/TLS, optional user name and password, sender, up to 20 recipients | TLS is required. A critical notice is marked high importance |
| Microsoft Teams | The address of a Teams workflow "Post to a channel when a webhook request is received" | Adaptive card; the title is coloured by severity |
| ntfy | Server (default `https://ntfy.sh`), topic, optional access token | Severity sets the ntfy priority: info 3, warning 4, critical 5 |
| Gotify | Server and an application token | Severity sets the Gotify priority: info 2, warning 5, critical 8 |
| Discord | A channel webhook address | Mentions such as @everyone in a notice never ping anyone |
| Slack | An incoming webhook address | |
| Pushover | An application API token (create an application at pushover.net) and your user or group key | Severity sets the Pushover priority: info -1 (quiet), warning 0, critical 1 (high). Both keys are kept secret |
| Matrix | Homeserver address, room ID (`!…:example.com`, under Room settings › Advanced) and the access token of an account in the room | Formatted message; the token is needed again when the homeserver changes |
| Signed webhook | Your own HTTPS address and a signing secret (16–256 characters; **Generate** makes one) | JSON, signed with HMAC-SHA256; see below |
| Browser push | Nothing here: each person turns push on in their own browser or phone | Encrypted for each device; see [Browser push and approvals](#browser-push-and-approvals) |

Every address must be `https://` and may not carry a user name or password. Redirects are not followed.

## Severity and routing

Every notice is **info**, **warning** or **critical**:

| Source | Severity |
| --- | --- |
| Sentinel incident changes | The worst change in the batch: critical, else warning, or info when everything recovered |
| Patching action failed | warning |
| Node maintenance started, completed, or stopped by an administrator | info |
| Scheduled node maintenance did not start (readiness failed) | warning |
| Node maintenance stopped on an error | critical |

Sentinel incidents about a device first follow the **alert routing** of the device's [policy](POLICIES.md), when
one sets it: only the policy's channels, and nothing below its lowest severity (a recovery goes where its incident
went). A policy with no channels shows its devices' incidents without notifying anyone, and devices in an open
[maintenance window](POLICIES.md#maintenance-windows) raise no incidents at all.

Each channel then applies, in this order:

1. **Send**: everything, warnings and critical, or critical only. Anything below is dropped for this channel.
2. **Critical** notices go out at once. During quiet hours too, unless you clear *Critical notices still go out during
   quiet hours*.
3. **Daily digest**: info and warning notices wait for one message a day at the digest time (default 08:00).
4. **Quiet hours** (for example 22:00 to 07:00): notices are held and sent as one summary when the quiet hours end.
   A digest that falls inside quiet hours waits for them to end.

Times use the time zone set on the page (an IANA name such as `Europe/London`), or the server's own when it is
blank.

Held notices are kept in `/var/lib/hxrmm/notify/held.json` (root only) and sent by `hxrmm-notify.timer`,
which runs every minute. A summary that fails is tried again five minutes later. Up to 500 notices are held per
channel and none longer than seven days; turning a channel off drops what it held. If a notice cannot be held (for
example the folder is missing), it is sent at once instead of being lost.

## On-call rota

The **On-call rota** card under the channels pages one person directly when something critical happens, even at
night. Fill in:

- **People**, one per line, as `name, e-mail, RMM account`. Give an e-mail address, an account, or both. They take
  turns in the order listed.
- **First shift starts** and **Handover time**: the first person's shift starts then, in the time zone above.
- **Shift length**: 1 to 28 days; 7 gives weekly turns.
- **Overrides**: whole days when someone else covers, such as `2026-02-02 to 2026-02-03 Sam`. The name must be on the
  rota.
- **Page for**: critical notices only (the default), or warnings and critical.

The person on call gets the notice by e-mail through the E-mail channel's server (it needs a server and a sender
address, but the channel itself can be off) and by browser push on the devices where their RMM account turned push
on. Quiet hours and the digest do not apply to paging. When the E-mail channel already sent the notice to the same
address, it is not sent twice. The card shows who is on call now and the next six shifts.

Alerts that a [policy](POLICIES.md) routes to chosen channels only do not page anyone; every other notice does.

## Signed webhook

HX RMM posts JSON to your address:

```json
{"source": "hyperx-rmm", "id": "3f2a9c1d0b7e4a65", "event": "notification", "time": 1765872000,
 "severity": "warning", "subject": "HX Sentinel incident changes", "body": "WARNING | FS01 | ...", "count": 1}
```

`event` is `notification`, `test`, `quiet` (a quiet-hours summary) or `digest`; `count` is how many notices a
summary holds. Three headers come with it:

| Header | Value |
| --- | --- |
| `X-HX-Event` | The same as `event` |
| `X-HX-Timestamp` | Unix time in seconds |
| `X-HX-Signature` | `sha256=` and the hex HMAC-SHA256 of `<timestamp>.<raw body>`, keyed with the signing secret |

Every header is also sent under its HyperX RMM 1.x name (`X-HyperX-Event`, `X-HyperX-Signature`, …), so a receiver set up
before HX RMM 2.0 keeps working. New receivers should read the `X-HX-` names.

Check it before you trust the request, and refuse a timestamp more than five minutes away from your clock:

```python
import hashlib, hmac, time

def verify(secret: bytes, timestamp: str, body: bytes, signature: str) -> bool:
    want = 'sha256=' + hmac.new(secret, timestamp.encode() + b'.' + body, hashlib.sha256).hexdigest()
    return abs(time.time() - int(timestamp)) <= 300 and hmac.compare_digest(want, signature)
```

Answer with any 2xx status.

## The settings file

The page writes this file; you can also write it by hand. Older files with only `smtp` and `teams` keep working
unchanged: a channel without routing settings sends everything at once.

```json
{
  "smtp":    {"enabled": true, "host": "smtp.example.com", "port": 587, "security": "starttls",
              "username": "rmm@example.com", "password": "...", "from": "rmm@example.com", "to": ["ops@example.com"],
              "min_severity": "warning"},
  "teams":   {"enabled": true, "url": "https://example.webhook.office.com/..."},
  "ntfy":    {"enabled": true, "url": "https://ntfy.sh", "topic": "hyperx-alerts", "token": "...",
              "quiet_hours": {"start": "22:00", "end": "07:00"}, "critical_in_quiet_hours": true},
  "gotify":  {"enabled": false, "url": "https://gotify.example.com", "token": "..."},
  "discord": {"enabled": true, "url": "https://discord.com/api/webhooks/...", "digest": true},
  "slack":   {"enabled": false, "url": "https://hooks.slack.com/services/..."},
  "pushover": {"enabled": false, "token": "...", "user": "..."},
  "matrix":  {"enabled": false, "url": "https://matrix.example.com", "room": "!AbCdEf:example.com", "token": "..."},
  "webhook": {"enabled": true, "url": "https://hooks.example.com/hyperx", "secret": "..."},
  "webpush": {"enabled": true, "min_severity": "warning"},
  "digest_time": "08:00",
  "timezone": "Europe/London"
}
```

## Browser push and approvals

HX RMM sends push notifications to phones and computers through the browser's own push service (Google for
Chrome, Edge and Android, Mozilla for Firefox, Apple for Safari, iPhone and iPad, Microsoft for Edge on Windows). There
is no app store app and no account to create.

**Turn it on for a device.** Open HX RMM on the device, go to **Administration → Notifications** (or the
**Approvals** page) and tap **Turn on push on this device**, then **Send a test**. Every signed-in person can do this
for their own devices, Read-only users included. On iPhone and iPad, push works only in the installed app (iOS 16.4 or
later): in Safari tap **Share → Add to Home Screen**, open HX RMM from the Home Screen, and turn push on there.
Administrators see every device with push on and can remove any of them.

**What arrives.**

| Notice | Who gets it | Routing |
| --- | --- | --- |
| Alerts (Sentinel, patching actions, node maintenance, ...) | Every device of an enabled account | The **Browser push** channel on this page: switch it on, then severity, quiet hours and digest apply as for any channel |
| Something waits for approval | Administrators' devices only | Sent at once, whether or not the Browser push channel is on |

**Approvals.** The **Approvals** page (Workspace → Approvals) lists everything waiting for an administrator, newest
first: Patch Center updates that a device needs and that nobody approved or declined (updates the auto-approval
rule covers never wait), and four-eyes requests (an action someone's role may only run after a second person approves
it; approving lets the requester run it once, as on Users → Approvals). A push notification opens it. Each source
checks the decision as usual: approving updates needs the Approve patches permission, and nobody approves their own
four-eyes request. **Approve** or **Decline** asks for the newest
6-digit code from your authenticator app the first time; the code confirms it is you for the next five minutes, so
further decisions take one tap. An account that signs in through Entra ID or OpenID Connect has no code here: a
sign-in in the last ten minutes counts instead. Read-only users see the list but cannot decide.
With more than one request waiting, tick the ones you want and use **Approve selected** or **Decline selected**
(up to 50 at once, after the same code). Each request is still checked and decided on its own; the page says which
ones were decided and why any were not.
Approval requests are pushed to Administrators' devices. Each decision is
written to the audit log (`approvals.decide`, with what was decided and that it was confirmed), and each code check
too (`step-up`).

The notification itself never approves anything: approving needs the code, and the code is entered in HX RMM.
The device must reach HX RMM as usual to approve (an administrator network, for example over your VPN); the
notification itself arrives anywhere.

**How it is protected.**

- The server's push key (VAPID, RFC 8292) is made on first use in `/etc/hxrmm/webpush/vapid.json` (root only,
  mode 0600). Its public half identifies HX RMM to the push services; the private half never leaves the server.
- Each message is encrypted for one device (RFC 8291): the push service carries it but cannot read it.
- The devices are kept in `/var/lib/hxrmm/notify/webpush.json` (root only). The server only ever posts to the
  push services listed above, and drops a device when its push service says it is gone.
- Browser push needs the Debian package `python3-cryptography`. A new install gets it; an upgrade adds it, and if
  that is not possible the Notifications page says so (`sudo apt install python3-cryptography`).

## On the server

```
sudo python3 /opt/hxrmm/common/hxnotify.py status          # channels on, notices held
sudo python3 /opt/hxrmm/common/hxnotify.py test ntfy       # a test notice on one channel
sudo python3 /opt/hxrmm/common/hxnotify.py flush           # send what is due now
sudo hxrmm-push status                                     # browser push: key and devices
sudo hxrmm-push test [USER]                                # a test push to every device (or one account's)
sudo hxrmm-push rotate-keys --confirm                      # new push key; every device turns push on again
journalctl -u hxrmm-notify.service -n 50                   # what the timer sent
journalctl -u hxupdate-center -g Notifications                  # who saved or tested the channels
```
