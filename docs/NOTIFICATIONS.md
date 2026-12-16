# Notifications

HyperX RMM sends a notice when something needs a person: a Sentinel incident opens, changes or clears, a patching
action fails, or node maintenance starts, finishes or stops. Notices go to any of seven channels. Each channel decides
for itself which severities it sends, whether it stays quiet at night and whether it waits for one daily digest.

Set it up under **Administration → Notifications** (administrators only, from an administrator network). The page
saves `/etc/hyperx-rmm/notify.json` (root only, mode 0600) through Update Center. Passwords, tokens and webhook
addresses are written to the server and never sent back to the browser: the page shows only that one is saved, and
the host name of a saved webhook address. Leave a secret blank to keep the saved one.

Every channel has a **Send test** button. It saves the page first if you changed anything, then sends a test notice
on that channel at once, whatever its routing, and shows the result: "Sent", or why it failed (for example "The
service answered HTTP 401" or "Certificate not trusted"). A channel can be tested before it is switched on.

## Channels

| Channel | What you need | Notes |
| --- | --- | --- |
| E-mail | Mail server, port, STARTTLS or SSL/TLS, optional user name and password, sender, up to 20 recipients | TLS is required. A critical notice is marked high importance |
| Microsoft Teams | The address of a Teams workflow "Post to a channel when a webhook request is received" | Adaptive card; the title is coloured by severity |
| ntfy | Server (default `https://ntfy.sh`), topic, optional access token | Severity sets the ntfy priority: info 3, warning 4, critical 5 |
| Gotify | Server and an application token | Severity sets the Gotify priority: info 2, warning 5, critical 8 |
| Discord | A channel webhook address | Mentions such as @everyone in a notice never ping anyone |
| Slack | An incoming webhook address | |
| Signed webhook | Your own HTTPS address and a signing secret (16–256 characters; **Generate** makes one) | JSON, signed with HMAC-SHA256; see below |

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

Each channel then applies, in this order:

1. **Send**: everything, warnings and critical, or critical only. Anything below is dropped for this channel.
2. **Critical** notices go out at once. During quiet hours too, unless you clear *Critical notices still go out during
   quiet hours*.
3. **Daily digest**: info and warning notices wait for one message a day at the digest time (default 08:00).
4. **Quiet hours** (for example 22:00 to 07:00): notices are held and sent as one summary when the quiet hours end.
   A digest that falls inside quiet hours waits for them to end.

Times use the time zone set on the page (an IANA name such as `Europe/London`), or the server's own when it is
blank.

Held notices are kept in `/var/lib/hyperx-rmm/notify/held.json` (root only) and sent by `hyperx-rmm-notify.timer`,
which runs every minute. A summary that fails is tried again five minutes later. Up to 500 notices are held per
channel and none longer than seven days; turning a channel off drops what it held. If a notice cannot be held (for
example the folder is missing), it is sent at once instead of being lost.

## Signed webhook

HyperX RMM posts JSON to your address:

```json
{"source": "hyperx-rmm", "id": "3f2a9c1d0b7e4a65", "event": "notification", "time": 1765872000,
 "severity": "warning", "subject": "HyperX Sentinel incident changes", "body": "WARNING | FS01 | ...", "count": 1}
```

`event` is `notification`, `test`, `quiet` (a quiet-hours summary) or `digest`; `count` is how many notices a
summary holds. Three headers come with it:

| Header | Value |
| --- | --- |
| `X-HyperX-Event` | The same as `event` |
| `X-HyperX-Timestamp` | Unix time in seconds |
| `X-HyperX-Signature` | `sha256=` and the hex HMAC-SHA256 of `<timestamp>.<raw body>`, keyed with the signing secret |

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
  "webhook": {"enabled": true, "url": "https://hooks.example.com/hyperx", "secret": "..."},
  "digest_time": "08:00",
  "timezone": "Europe/London"
}
```

## On the server

```
sudo python3 /opt/hyperx-rmm/common/hxnotify.py status          # channels on, notices held
sudo python3 /opt/hyperx-rmm/common/hxnotify.py test ntfy       # a test notice on one channel
sudo python3 /opt/hyperx-rmm/common/hxnotify.py flush           # send what is due now
journalctl -u hyperx-rmm-notify.service -n 50                   # what the timer sent
journalctl -u hxupdate-center -g Notifications                  # who saved or tested the channels
```
