# Licensing

HX RMM is licensed per managed device. A new server starts a **30-day trial for up to 100 devices** on its own, at its
first license check-in. After the trial the **free tier** applies: 50 devices, every feature. A paid license sets its
own limit ([pricing](https://hxrmm.app/pricing.html)). The license is checked on the server itself, so HX RMM keeps
working when the license server cannot be reached.

Your **HX RMM account** at [account.hxrmm.app](https://account.hxrmm.app/) holds your keys, device usage, invoices,
server transfers and offline license files. License holders get help in the support portal at
[support.hxrmm.app](https://support.hxrmm.app/), with the same sign-in.

The page is **Administration › License**. Every signed-in user can see it; administrators change the license, and
anyone with the Settings permission can check in, send feedback or change the improvement program.

## What counts as a device

An agent (Windows, Linux or macOS) that checked in during the last 30 days, plus agents that enrolled and have not sent
their first heartbeat yet. Proxmox and VMware hosts, network devices and uptime probes are free.

## What happens at the limit, and when a license ends

| Situation | What changes | What never changes |
|---|---|---|
| 90% of the limit in use | A banner shows the count | |
| Over the limit | A banner; new devices can still enroll for 14 days, then enrollment stops until the license covers them or devices are removed | Existing devices keep working |
| The license ends (end of term, cancelled, revoked, or no check-in until the lease runs out) | New devices enroll only below the free tier (50), and the release server stops offering updates | Monitoring, alerts, patching, scripts and remote access on existing devices |
| 45 days after it ended | The free tier applies (50 devices) | Existing devices still keep working |

An RMM that stopped managing machines over a billing problem would be a safety risk, so HX RMM never cuts off
devices that are already enrolled.

## Start a trial, enter a key, move to another server

- **Trial:** a new server starts it by itself. To start it by hand (for example on a server that was offline at its
  first check-in), enter an e-mail address under *Change the license* and choose **Start 30-day trial**; the key is
  also e-mailed. One trial per address and per server. A trial key can also be requested on the
  [download page](https://hxrmm.app/download.html#trial).
- **Paid key:** buy in your [HX RMM account](https://account.hxrmm.app/), then enter the key from your purchase e-mail (`HX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX`) and choose **Use this key**.
- **Moving HX RMM to another server:** choose **Release the key from this server**, then enter it on the new server.
  You can also release it in your [HX RMM account](https://account.hxrmm.app/).

From a shell on the server:

```
hxrmm-license status                 # the license, devices and banners
hxrmm-license activate HX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX
hxrmm-license trial admin@example.com
hxrmm-license checkin                # check in now
hxrmm-license deactivate             # release the key
hxrmm-license instance               # this server's instance id
```

## Servers without internet

Download an offline license file (`.hxlicense`) for the server's instance id from your
[HX RMM account](https://account.hxrmm.app/), then load it under
**Administration › License** (or `hxrmm-license import FILE`). It is valid for up to a year; a banner shows 30 days
before it runs out. A server on an offline license does not check in by itself.

## What is sent to the license server

Once a day `hxrmm-license.timer` checks in with `license.hxrmm.app` over HTTPS and sends only:

- the license key and the server's instance id (a random id made at install);
- the HX RMM version;
- the number of devices in use.

No host names, IP addresses, device names or customer data leave the server. Update Center also sends the instance id and
the signed lease (not the key) to `releases.hxrmm.app`, so the release server can offer this server its releases.

### Customer improvement program (opt-in)

Off unless an administrator turns it on under **Administration › License**. Then the daily check-in also carries:
the HX RMM version, device counts by operating system, the server's OS and Python version, uptime, total size and use
of the root, data and backup disks, the names of HX RMM services that failed, and whether the nightly self-backup
works. Turning it off stops it at the next check-in, and the license server keeps server health only while the program is on.

### Feedback

**Send feedback** on the License page sends the message, a category (idea, problem or other) and, if you give one, an
e-mail address for an answer, with the server's license key and instance id.

## How it works

`src/licensing/hxlicense.py` (installed in `/opt/hxrmm/licensing`, command `hxrmm-license`):

- Keeps the instance id, the license key and the current lease in `/etc/hxrmm/license/` (root, 0600).
- The license server signs a **lease** with Ed25519: `hxl1.<base64url payload>.<base64url signature>`, the signature
  over `hxrmm-license-lease\n` + the payload. The public keys ship in each release (`KEYS` in `hxlicense.py`); a lease
  signed by any other key is refused and the free tier applies. A lease is valid for 3 days and renewed daily; an
  offline license file is the same token with `kind: offline`, valid for up to a year.
- The lease names the plan, status, device limit, license end, the free tier limit, the 45-day grace period, the
  14-day over-limit grace, the instance it belongs to and whether updates are included.
- Clock changes: turning the clock back does not extend a lease or a trial (the module keeps the latest time it has
  seen), and a clock far behind the license server's is corrected to the lease's issue time. A banner says so.
- `hxrmm-license.timer` runs every 15 minutes: it checks in when due (daily, sooner when the lease ends within 36 hours,
  failures retried hourly), counts devices from the Agent Fleet snapshot, and writes the enrollment decision to
  `/var/lib/hxsentinel/license.json`. The Sentinel receiver, which has no network access, reads it when a new agent
  enrolls; a missing file never blocks enrollment, and agents already enrolled are never refused.
- Update Center serves `/updates/api/license` for the License page and the banners.

### License API (version 1)

All requests are `POST` JSON to `https://license.hxrmm.app/v1/` with `User-Agent: HX-RMM/<version>`; each answer is a
JSON object, errors are `{"error": "<code>", "message": "<text>"}`.

| Call | Body | Answer |
|---|---|---|
| `register` | `instance_id`, `version`, `devices` | `license_key`, `license_id`, `lease` (free tier) |
| `trial` | the same, plus an optional `email` | the same (30 days, 100 devices); `409 trial_used` once used |
| `activate` | `license_key`, `instance_id`, `version`, `devices` | `license_id`, `lease`; `409 bound_elsewhere` if another server uses it |
| `lease` | `license_key`, `instance_id`, `version`, `devices`, `telemetry_opt_in`, `telemetry` | `lease` |
| `deactivate` | `license_key`, `instance_id` | `ok` |
| `feedback` | `license_key`, `instance_id`, `category`, `message`, `contact_email` | `ok` |

Other error codes: `unknown_key` (404), `revoked` (403), `invalid_request` (400), `rate_limited` (429),
`unavailable` (503). On any error the current lease keeps working until it runs out.
