# REST API and webhooks

HX RMM has a small REST API at `https://<your HX RMM address>/api/v1/` for reporting tools, ticket systems
and scripts, and outbound webhooks that push alerts, device changes, vulnerability findings and patch runs to your own
services.
Both are set up in **Administration › API & webhooks**.

The API can read, and it can ask. It can never change a device, a setting, a user or a token by itself: the only
write endpoint creates an approval request, and nothing happens until an administrator approves it in the console.
Nothing is ever fixed automatically.

## Tokens

Make a token in **Administration › API & webhooks › New token**. Tokens and webhooks are for Administrators only;
other roles can look at the page but not change it ([ROLES.md](ROLES.md)).

| Setting | Meaning |
| --- | --- |
| Access | **Read**: the read endpoints. **Read and request approval**: also `POST /api/v1/requests`. |
| Devices | Every device, or the devices of one or more device groups ([GROUPS.md](GROUPS.md)). Groups are resolved on every call: a device that joins or leaves a group is in or out of the token's view at once. |
| Allowed from | The networks the token may be used from. The default is the administrator networks; the API location in Nginx Proxy Manager also only answers the administrator networks. |
| Expires after | 1 to 365 days. |

The token (`hxr_<id>_<secret>`) is shown **once**, when it is made. Only its SHA-256 is stored, so it cannot be shown
again; make a new one if it is lost. **Revoke** stops it at once and cancels its waiting requests. On the server,
`hxrmm-api tokens` lists tokens and `hxrmm-api revoke <id>` revokes one.

Send the token in a header. The sign-in cookie is never accepted by the API (the proxy does not even pass it on).

```sh
curl -H "Authorization: Bearer hxr_0123456789ab_..." https://ops.example.com/api/v1/devices
```

Every call, allowed or refused, is a record in the audit log ([AUDIT.md](AUDIT.md)) with the service `api`, the
token's name and id (`token:Reporting (hxr_0123456789ab)`), the workstation address, the endpoint and the HTTP status.
A token can make 600 calls a minute; an address that sends 30 refused tokens in a minute is paused for a minute.

## Read endpoints

Lists take `limit` (1 to 1000, default 500) and `offset`, and answer `{"total", "offset", "limit", "items"}`.
Everything is limited to the token's devices.

| Endpoint | Answer |
| --- | --- |
| `GET /api/v1/` | The token itself (name, access, devices, expiry) and the list of endpoints |
| `GET /api/v1/openapi.json` | The OpenAPI 3.1 description of this API, for client generators and API tools. The same document is in [openapi.json](openapi.json) |
| `GET /api/v1/devices` | Devices: platform, operating system, online, agent version, last seen, patch status, groups, tags, custom fields, and `client` (id, name and the client's custom fields) |
| `GET /api/v1/devices/{name}` | One device |
| `GET /api/v1/devices/{name}/inventory` | Its software inventory: operating system, hardware, hotfixes, packages |
| `GET /api/v1/devices/{name}/alerts` | Its open alerts (as `/api/v1/alerts` below) |
| `GET /api/v1/alerts` | Open alerts, as on the **Alerts** page: device, group, level, message, when it opened, flapping, the root cause it points at, and the acknowledgement (who, when, note). Worst and newest first, with counts of `critical` and `unacknowledged` alerts. Filters: `level` (`warning`, `critical`: that level and above), `device`, `acknowledged` (`true`/`false`), `maintenance=true` to include devices in a maintenance window. A token limited to some devices sees only alerts about its devices. An acknowledgement shows here after the next Sentinel run (within a minute) |
| `GET /api/v1/clients` | Clients with their custom fields, sites and the token's devices in each |
| `GET /api/v1/groups` | Device groups (id, name, static or dynamic, description) with the token's devices among their members |
| `GET /api/v1/vulnerabilities` | Open CVE findings with the affected devices and the proposed fix. Filters: `host`, `level` (`low`, `medium`, `high`, `critical`: that level and above) |
| `GET /api/v1/patches` | Patch management: devices with pending and approved updates, the pending updates with their approval, and recent runs (refreshed every minute) |
| `GET /api/v1/incidents` | Open Sentinel incidents and recent incident changes. A token limited to device groups sees only incidents about its devices |
| `GET /api/v1/requests` | This token's approval requests (filter: `state`) |
| `GET /api/v1/requests/{id}` | One of them |


A small read-only client in Python (standard library only) is in [tools/hxrmm_api.py](../tools/hxrmm_api.py):

```sh
export HXRMM_URL=https://ops.example.com HXRMM_TOKEN=hxr_...
python3 hxrmm_api.py devices                    # every device, one JSON line each (all pages)
python3 hxrmm_api.py alerts --level critical    # any endpoint, with its filters as --name value
```

## Approval requests

With **Read and request approval**, a token can ask for the actions that already need an administrator's
confirmation in Patch management:

| `kind` | `params` |
| --- | --- |
| `patch.approve` | `{"ids": ["<update id>", ...]}`: approve updates (ids from `/api/v1/patches`) |
| `patch.install` | `{"hosts": ["FS01"], "updates": null or ["<id>", ...], "reboot": "ring" \| "if_required" \| "never"}`: install approved updates |
| `patch.reboot` | `{"host": "FS01"}`: restart a device through Patch management |

```sh
curl -H "Authorization: Bearer hxr_..." -H "Content-Type: application/json" \
     -d '{"kind": "patch.reboot", "params": {"host": "FS01"}, "reason": "Change 1234"}' \
     https://ops.example.com/api/v1/requests
```

The answer is `202 Accepted` with the request in state `pending`. It appears under **Waiting for approval** in
Administration › API & webhooks (and as an `approval.requested` webhook, for receivers that cover every device). A
person approves or rejects it, with an optional note. Deciding needs the permission of the action itself for the
request's devices (Patch approval, Patch install or Restart), and a role that needs four-eyes approval for that
permission gets it here too. An approved request runs at once, as that administrator,
through Patch management's own checks (a run already in progress, nothing approved to install, and so on); if Patch
management refuses, the request ends as `failed` with the reason. The devices are checked against the token's groups
again at that moment. States: `pending`, `approved`, `rejected`, `failed`, `expired` (after 7 days), `canceled` (the
token was revoked).

## Webhooks

**Administration › API & webhooks › Webhooks** adds receivers: an `https://` address, the events it wants and the
devices it covers (every device, or device groups). Each receiver gets its own signing secret, shown once when it is
made (or when you choose **Make a new signing secret**). The address is kept on the server and never shown again.

| Event | Sent when |
| --- | --- |
| `incident.opened`, `incident.changed`, `incident.resolved` | A Sentinel incident opens, changes severity or resolves (two checks in a row, as on the Sentinel page) |
| `alert.acknowledged` | A person acknowledges an open alert on the Alerts page (sent within a minute, once per acknowledgement) |
| `device.offline`, `device.online` | A device's agent stops reporting, or reports again (its `agent:<name>` incident opens or resolves) |
| `device.enrolled`, `device.removed` | A device joins HX RMM, or is removed from it. Counted from the moment the first receiver is added, so existing devices are not announced |
| `finding.opened`, `finding.resolved` | Vulnerability Intelligence finds a CVE on a device, or no longer finds it |
| `patch_run.queued`, `patch_run.finished` | A Patch management install or restart run is queued, or ends (succeeded, partial, failed, ...) |
| `approval.requested` | An API token asks for an action (receivers that cover every device only; queued by HX Command within a minute) |
| `help.requested` | A person sends a help request from the [HX Help app](HELP.md) on a device |
| `ping` | The **Test** button |

An event about a device goes only to receivers whose devices include it; an event about no device (a cluster
incident, an approval request) goes only to receivers that cover every device.

Each event is a `POST` with this body:

```json
{"id": "5f0c...", "event": "incident.opened", "created": 1765900000, "server": "https://ops.example.com",
 "data": {"key": "agent:FS01", "device": "FS01", "subject": "FS01", "level": "critical", "message": "Opened: Agent offline"}}
```

and these headers:

| Header | Value |
| --- | --- |
| `X-HX-Event` | the event name |
| `X-HX-Delivery` | the event id, the same on every retry: use it to ignore duplicates |
| `X-HX-Timestamp` | Unix time of this attempt |
| `X-HX-Signature` | `sha256=` + hex HMAC-SHA256 of `<timestamp>.<raw body>` with the signing secret |

Every header is also sent under its HyperX RMM 1.x name (`X-HyperX-Event`, `X-HyperX-Signature`, …), so a receiver set up
before HX RMM 2.0 keeps working. New receivers should read the `X-HX-` names.

This is the same signature as the notification webhook ([NOTIFICATIONS.md](NOTIFICATIONS.md)). Check it, and reject a
timestamp more than five minutes old:

```python
import hashlib, hmac, time
def valid(secret, headers, body):
    ts = headers['X-HX-Timestamp']
    want = 'sha256=' + hmac.new(secret.encode(), ts.encode() + b'.' + body, hashlib.sha256).hexdigest()
    return abs(time.time() - int(ts)) <= 300 and hmac.compare_digest(want, headers['X-HX-Signature'])
```

Delivery: `hxrmm-webhooks.timer` sends what is due every minute. Any answer other than 2xx is retried with a
growing pause (30 seconds up to 3 hours) for 24 hours; redirects are not followed. The address must not resolve to a
loopback, link-local, multicast, unspecified or cloud metadata address; this is checked on every attempt and the
connection goes to the address that was checked. Only the status code of the answer is kept, never its body.
`hxrmm-webhooks status` shows the receivers and what is waiting.

A delivery that gave up stays in **Recent deliveries** for 7 days with its last answer. **Retry** next to it sends it
again on the next run, and **Retry N failed** next to a receiver does that for all of its failed deliveries (for
example after the receiver was down for a day). A retry starts a fresh 24-hour budget and keeps the same
`X-HX-Delivery` id.

## How it is built

| Part | Where |
| --- | --- |
| `hxapi.service` | `/opt/hxrmm/ops/api/hxapi_server.py` on `127.0.0.1:8450`, a dynamic user in groups `hxapi`, `hxaudit` and `hxops-groups`. Reads the files the dashboard reads; writes only `/var/lib/hxrmm/api` (folder `root:hxapi` 2770). Cannot read the webhook secrets. |
| Tokens and requests | `/var/lib/hxrmm/api/api.sqlite3` (`hxapi.py`): token hashes, approval requests |
| Patch summary | `/var/lib/hxrmm/api/patches.json`, written by HX Command every minute |
| Console | HX Command, `/updates/command/api-access/` (tokens, decisions, webhooks); every change is in the audit log, without token secrets or webhook addresses |
| Webhooks | `/var/lib/hxrmm/webhooks/webhooks.sqlite3` (root only, `hxwebhooks.py`): receivers, secrets and the outbox. Sentinel, Vulnerability Intelligence, the Help service and Command queue events; `hxrmm-webhooks.timer` delivers them |
| Proxy | `location ^~ /api/v1` in the HX RMM proxy host (`packaging/npm/api.conf.tmpl`), administrator networks only, cookies removed |

Upgrades add the `/api/v1` location to Nginx Proxy Manager automatically (`hxrmm-networks publish`, which keeps
the networks already in use). If Nginx Proxy Manager was not reachable during the upgrade, run that command again.
