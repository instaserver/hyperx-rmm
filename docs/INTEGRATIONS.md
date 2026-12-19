# Integrations: Portainer, Docker hosts, Synology, the package mirror and UPS

Integrations are optional. HyperX RMM installs and runs without them. The **Integrations** menu (below
Administration) has one page per integration (Proxmox VE & Backup Server, Portainer, Docker hosts, Synology, Package
mirror, UPS) and **All integrations**, which shows them together. Open the page of the one to add. Each one has a wizard that explains every step, with a **GUI** tab (do it in a web page) and a **CLI** tab (do it
from a terminal) wherever both are possible.

**Single sign-on (OpenID Connect)** also has a card there. Its wizard lives in **Users & roles › OpenID Connect**,
next to Active Directory and Entra ID; see [DIRECTORY.md](DIRECTORY.md).

**SIEM export**, **Ticketing** (Jira, ServiceNow, Zendesk, webhook) and **Intune & Entra ID** device sync have their own
pages too; see [ENTERPRISE-INTEGRATIONS.md](ENTERPRISE-INTEGRATIONS.md).

**Home Assistant**, **OPNsense and pfSense**, **UniFi Network** and **TrueNAS** are read-only monitoring integrations
with a card and a page each; see [APPLIANCES.md](APPLIANCES.md).

**VMware vSphere** reads ESXi hosts, datastores and VMs through vCenter with a Read-only account and links each VM to
the HyperX agent inside it; see [VMWARE.md](VMWARE.md).

**Hyper-V** lists the VMs of every Hyper-V host that runs the HyperX Windows agent, with no setup and no credentials,
and links each VM to the HyperX agent inside it; see [HYPERV.md](HYPERV.md).

**Cloudflare Tunnel** opens the dashboard and the client portal to the internet without opening a port, for
everyone or only for people Cloudflare Access lets in; agents keep their own connection. See
[CLOUDFLARE-TUNNEL.md](CLOUDFLARE-TUNNEL.md).

**Microsoft 365 tenant health** reads licences, MFA registration and risky sign-ins of one or more tenants through
Microsoft Graph, read only; see [M365.md](M365.md).

Patching actions use them for four extra steps:

| Step | Needs | What it does |
| --- | --- | --- |
| Stop Portainer stacks | Portainer | Records whether each stack was running and how many containers each service ran, stops the running stacks through the Portainer API and waits until none of their containers is left. |
| Start Portainer stacks | Portainer | Starts the stacks again (by default only those that were running before) and waits until every service runs at least as many containers as before. |
| Stop Docker containers | A Docker host | Records which containers were running, stops them (`docker stop -t 30`) and checks that they are stopped. Containers can be named one by one or as a whole Compose project. |
| Start Docker containers | A Docker host | Starts them again (by default only those that were running before) and waits until they run, and are healthy when they have a health check. |

Steps that stop something work like the service steps: if a before step fails, the device is not restarted, and the
after steps run anyway so whatever was already stopped is started again.

## Portainer

**What you need:** Portainer CE or Business 2.11 or later, reachable from the RMM server over HTTPS (port 9443 by
default), and a Portainer administrator account (a user that can see the stacks also works).

**What is stored:** the address, one access token and, for a self-signed certificate, its SHA-256 fingerprint. They
live in `/etc/hyperx-rmm/integrations/portainer.json` (root only, mode 0600) on the RMM server. The token is never
sent back to a browser. **Disconnect** deletes the file; delete the token in Portainer too.

The wizard has four steps:

1. **Before you start**: the requirements above.
2. **Portainer address**, for example `https://portainer.example.com:9443` or `https://192.0.2.20:9443`.
3. **Access token**, in either tab:
   - **GUI:** in Portainer, click your user name (top right) → **My account** → **Access tokens** → **Add access
     token**, enter a description such as `HyperX RMM` (newer versions also ask for your password), then copy the
     token. Portainer shows it only once.
   - **CLI:** the wizard shows a script, already filled in with your address, that asks for the Portainer user name
     and password, signs in once, creates the token and prints it. It needs `curl` and `python3` and runs on any Linux
     or macOS computer, the RMM server included. The password is not stored.
4. **Test and save.** The RMM server connects with the token and lists the Docker environments and Compose stacks it
   can see. Nothing is changed in Portainer. If Portainer's certificate is not publicly trusted (Portainer's own
   self-signed certificate, or an internal CA), the wizard shows the certificate's fingerprint, subject, issuer and
   expiry and explains how to read the fingerprint yourself (browser padlock, or
   `openssl s_client -connect HOST:9443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256`). Tick
   **I compared the fingerprint** and test again: from then on only that certificate is accepted. Save is possible
   only after a test that passed.

**Refresh stacks** reads the stacks again, for example after you add a stack in Portainer. Patching actions can only
choose stacks that the last refresh saw; at run time the steps always read the current state from Portainer.

## Docker hosts

A Docker host is an enrolled **Linux** agent that runs Docker. Portainer is not needed. HyperX RMM reaches Docker
through the Script Library's audited path (root SSH with the managed trust): no Docker API port is opened and nothing
is installed on the device. Every check, stop and start shows up in the Script Library run history.

The wizard has three steps:

1. **Before you start**:
   - **CLI:** install Docker on Debian or Ubuntu with `sudo apt-get install -y docker.io docker-compose` (or Docker's
     own packages), check it with `sudo docker version` and `sudo docker ps -a`, and install the HyperX agent from
     **Devices → Add a device** if the device has none.
   - **GUI:** the same in the RMM web pages: add the agent from **Devices → Add a device**, then check that the
     device is listed under **Devices → All devices **, filtered to Linux.
2. **Choose the device** (enrolled Linux agents that are not Docker hosts yet).
3. **Check Docker.** RMM runs a read-only check on the device: Docker and Compose versions and every container with
   its state, image and Compose project. **Add Docker host** saves the list. **Check again** on the Integrations page
   reads it again after you add containers.

The list is stored in `/etc/hyperx-rmm/integrations/docker.json` (root only, mode 0600). **Remove** is refused while a
patching action still has Docker steps on that host.

### Restarting a container

Under each Docker host, **Containers on …** lists its containers. A running container has **Restart** and **Stop**; a
stopped one has **Start**. The action runs `docker restart`, `docker stop` or `docker start` on the device the same
audited way, then reads the host again, so the state shown is the one Docker reports afterwards.

These buttons need the **Device commands** permission on that device. When a role needs four-eyes approval for device
commands, the first press sends an approval request instead; once someone else approves it under **Users ›
Approvals**, press the same button again to run it, once.

With Vulnerability Intelligence on, the images that the containers on each Docker host use are also checked for known
vulnerabilities, read the same way (read only); see
[VULNERABILITIES.md](VULNERABILITIES.md#container-images-on-docker-hosts).

## Synology

Shows the health and capacity of one or more Synology NAS: every volume on **Storage capacity** (status, used and
total space, 30 days of capacity history), a drive-health row per NAS, and one card per NAS on the overview. A
degraded or crashed volume or a failing drive is critical; a volume 80 % full is a warning and 90 % is critical. Read
only: HyperX RMM never changes anything on the NAS. Two-factor sign-in, several NAS and a capacity-alert switch per NAS
are supported. With Vulnerability Intelligence on, each NAS's DSM version is also compared with Synology's security
advisories ([VULNERABILITIES.md](VULNERABILITIES.md#how-a-device-is-checked)).

**What you need:** DSM 6.2 or 7 reachable over HTTPS from the RMM server (port 5001 by default), and **one DSM account
in the administrators group**. DSM gives volume and drive health only to administrators; there is no read-only role.
Use a dedicated account such as `hx-rmm` with **No access** to every shared folder. Two-factor sign-in works: the wizard
asks for one code, DSM then trusts HyperX RMM as a device (DSM's "trusted device" token) and never asks again.

**What is stored:** address, user name, password, trusted-device token and, for DSM's self-signed certificate, its
SHA-256 fingerprint, in `/etc/hyperx-rmm/integrations/synology.json` (root only, 0600). None of them is sent to a
browser. **Remove** deletes the entry; delete the DSM account too.

The wizard (**Integrations › Synology › Add a Synology NAS**) has five steps:

1. **Before you start**: the requirements above.
2. **Create the account**, in either tab:
   - **GUI:** DSM → Control Panel → User & Group → Create: `hx-rmm`, a long random password, *Disallow the user to change
     account password*; join **administrators**; **No access** on every shared folder; then check the HTTPS port under
     Control Panel → Login Portal. If DSM enforces two-factor sign-in for administrators, sign in once as `hx-rmm` and set
     up the authenticator app.
   - **CLI:** over SSH on the NAS:
     ```
     read -rsp 'Password for hx-rmm: ' P; echo
     sudo synouser --add hx-rmm "$P" 'HyperX RMM monitoring' 0 '' 0 && sudo synogroup --memberadd administrators hx-rmm && echo 'hx-rmm created'
     unset P
     synogroup --get administrators | grep -F '[hx-rmm]' && echo 'hx-rmm is an administrator'
     ```
     Shared-folder permissions are set in DSM (GUI), because DSM has no stable command for them.
3. **Name and address**: a short name (`NAS01`) and the DSM HTTPS address (`https://nas01.example.com:5001`).
4. **Sign-in**: user name and password. When signing in again, an empty password keeps the stored one.
5. **Test and save**: the server signs in and lists the model, DSM version, volumes and drives. A self-signed
   certificate is shown with its fingerprint, subject, issuer and expiry to compare and trust (from then on only that
   certificate is accepted). If DSM asks for a two-factor code, a code field appears. The capacity-alert box is ticked
   by default; untick it for a NAS whose volumes run full on purpose (for example a backup target): volume and drive
   health still alert.

The same from a terminal on the RMM server:

| Command | What it does |
| --- | --- |
| `sudo hxsynology add [NAS01]` | Asks the same questions, shows the certificate, asks for a two-factor code when needed, saves |
| `hxsynology list` | Lists the NAS with model, DSM version, volumes and options |
| `sudo hxsynology check NAS01` | Signs in now and prints volumes and drive health |
| `sudo hxsynology alerts NAS01 on\|off` | Capacity alerts on or off |
| `sudo hxsynology remove NAS01` | Removes the NAS and its stored password |

The Ops collector signs in every five minutes (one DSM sign-in and sign-out each time, visible in DSM's connection
log as `hx-rmm` from the RMM server). A NAS that cannot be read shows one grey row with the reason.

## Package mirror

Shows an offline package mirror (for example Proxmox Offline Mirror) on **Patching → Package mirror** (health,
synchronization, schedule and progress), its disk use on **Storage capacity**, and a card on the overview. The status
address is a setting.

HyperX RMM reads one JSON status document over HTTP or HTTPS on every collection (every 15 seconds). It holds no
secrets, so plain HTTP is accepted.

### The mirror status service

Proxmox Offline Mirror has no status API, so HyperX RMM ships one: `src/mirror-status/` (installed on the RMM server in
`/opt/hyperx-rmm/mirror-status/`). It runs **on the mirror host**: a collector every 15 seconds (as root, read only:
`/etc/proxmox-offline-mirror.cfg`, each mirror's `last` snapshot link and its `Release`/`InRelease` validity, the sync
job's systemd state and journal, disk space, a running `proxmox-offline-mirror mirror snapshot create`) and a small
HTTP service on port 61209 that answers only the allowed addresses (the RMM server). Its settings are in
`/etc/hyperx-mirror-status/config.json`.

Install or update it from the RMM server (asks for the SSH password when no key is set up):

```
sudo hxmirror install-status root@mirror01.example.com
sudo hxmirror install-status admin@mirror01.example.com -- --require-mount --sync-unit my-sync.service --sync-timer my-sync.timer
```

Or on the mirror host: `scp -r root@RMM:/opt/hyperx-rmm/mirror-status /tmp/x && sh /tmp/x/install.sh --allow RMM-IP`.
The installer uses `proxmox-mirror-sync.service`/`.timer` and `proxmox-mirror-maintenance.service` when they exist;
without a sync service, the newest snapshot counts as the last success and health does not need a timer. An earlier
status service on the same port (`hyperx-pom-health`) is replaced, keeping its allowed addresses.

### Status format

Any other tool can serve the same document. All fields are optional, but at least one of `health`, `sync`,
`repository_summary` or `storage` is needed:

```json
{"health": "Healthy", "sync": "Idle", "repository_summary": "12 / 12",
 "last_success": "2026-01-01 03:10", "next_sync": "2026-01-02 03:00",
 "progress": {"elapsed": "4 min", "published": "3 / 12", "repository": "debian-security", "activity": "Downloading"},
 "network": {"rx_label": "1.2 MB/s"},
 "storage": {"used_bytes": 512000000000, "total_bytes": 2000000000000, "state": "OK"}}
```

When `repository_count`, `current_count`, `attention_count`, `repositories` and `generated_epoch` are present (the
format the mirror status service writes), the counts must agree and the document must be at most five minutes old;
otherwise health reads Unknown.

The wizard (**Integrations › Package mirror › Connect a package mirror**): 1. install the status service (tabs: one
command on the RMM server, or on the mirror host); 2. name and status
address, with a **GUI** tab (open it in a browser) and a **CLI** tab (a `curl` command to run on the RMM server, to rule
out a firewall); 3. test and save. From a terminal: `sudo hxmirror add`, `hxmirror show`, `sudo hxmirror remove`.
Settings: `/etc/hyperx-rmm/integrations/mirror.json` (root only, 0600).

## UPS (Network UPS Tools)

Shows the power and battery status of one or more UPS (on battery or on line power, battery charge, remaining
runtime, load), sends a notification when something changes, and can shut devices down in order when the power is out
for too long. HyperX RMM is a **NUT client**: it reads the UPS from a NUT server (`upsd`, TCP 3493) that already talks to
the UPS. It only sends `LIST UPS` and `LIST VAR`: it never signs in to the NUT server, never sends a command to the UPS
and never changes a setting, so no NUT password is needed or stored.

**What you need:** a NUT server for the UPS, reachable from the RMM server on TCP 3493, that allows the RMM server.
Synology and QNAP NAS have one built in (the UPS plugged into the NAS by USB), firewalls offer a NUT package, and any
Debian or Ubuntu computer with the UPS on USB can run one.

**What is stored:** the NUT server's address and port and the UPS name, in `/etc/hyperx-rmm/integrations/ups.json`
(root only, 0600), together with the shutdown plan. Nothing secret.

The wizard (**Integrations › UPS › Add a UPS**) has four steps:

1. **Before you start**: what HyperX RMM reads and what it never does.
2. **Set up the NUT server**, in either tab:
   - **GUI (NAS):** Synology DSM → Control Panel → Hardware & Power → UPS: *Enable UPS support* (USB UPS), *Enable
     network UPS server*, *Permitted DiskStation devices* → add the RMM server's IP address. DSM's UPS name is `ups`.
     QNAP: Control Panel → System → External Device → UPS → *Enable network UPS master* and allow the RMM server.
   - **CLI (Linux):** on a Debian or Ubuntu computer with the UPS on USB, as root:
     ```
     apt-get update && apt-get install -y nut-server nut-client
     nut-scanner -U -q
     cat >> /etc/nut/ups.conf <<'HX'
     [ups]
       driver = usbhid-ups
       port = auto
       desc = "UPS"
     HX
     sed -i 's/^MODE=.*/MODE=netserver/' /etc/nut/nut.conf
     grep -q '^LISTEN 0.0.0.0' /etc/nut/upsd.conf || echo 'LISTEN 0.0.0.0 3493' >> /etc/nut/upsd.conf
     systemctl restart nut-driver-enumerator.service nut-server.service
     upsc ups ups.status
     ```
     and allow TCP 3493 from the RMM server in its firewall. From the RMM server, this lists the UPS names without
     installing anything:
     `timeout 5 bash -c 'exec 3<>/dev/tcp/192.0.2.40/3493; printf "LIST UPS\nLOGOUT\n" >&3; cat <&3'`
3. **Name and address**: a short name (`UPS01`), the NUT server's host name or IP address, the port (3493) and the UPS
   name on the NUT server. Leave the UPS name empty: a NUT server with one UPS uses it, one with several lists them.
4. **Test and save**: the RMM server reads the UPS and shows its status, model and the other UPS the NUT server has.

The same from a terminal on the RMM server:

| Command | What it does |
| --- | --- |
| `sudo hxups add [UPS01]` | Asks for the NUT server and UPS name, reads it, saves |
| `sudo hxups list` | Lists the UPS and whether the shutdown plan is armed |
| `sudo hxups status [UPS01]` | Live status from the UPS monitor |
| `sudo hxups check UPS01` | Reads the UPS now, directly from its NUT server |
| `sudo hxups remove UPS01` | Removes the UPS (refused while the shutdown plan watches it) |
| `sudo hxups plan` | Shows the shutdown plan and whether it is armed |
| `sudo hxups arm` / `sudo hxups disarm` | Arms the plan after showing it and asking you to type `ARM`, or disarms it |

### Status and alerts

A UPS monitor inside `hxcommand` reads every UPS every five seconds and keeps the live state in
`/var/lib/hyperx-rmm/command/ups-state.json`. Each UPS gets a card on the overview and its own row on
**Integrations › UPS**; its status changes are listed under **Activity & events** and in the Activity log. On battery,
forced shutdown and output off are critical; overloaded, replace battery and bypass are warnings.

A notification (e-mail and Teams, from **Administration › Notifications**) is sent when a UPS goes on battery, reports
a low battery, orders a forced shutdown, gets mains power back, asks for a new battery, is overloaded, or cannot be read
three times in a row (about 15 seconds), and when it can be read again.

### Shutdown plan

**Integrations › UPS › Create a shutdown plan** shuts devices down step by step: every device of a step at once, then
the plan waits until they are off (or the step's wait time is over) before the next step. For example *Virtual
machines* (wait 180 seconds) and then *Proxmox nodes*. Devices need the HyperX agent; Linux devices power off through
`systemctl poweroff` and Windows devices through `shutdown.exe /s /f` with the "power failure" reason, both through the
Script Library's audited path, so each one is in its run history. A Proxmox VE node stops its own guests before it powers
off, so VMs without the agent are shut down cleanly too. When the RMM server itself is a VM on one of those nodes, it
goes down with the node, so put the nodes in the last step.

The plan starts, **only while the UPS is on battery**, when any ticked condition is met: on battery for a number of
seconds, battery charge at or below a percentage, remaining runtime at or below a number of seconds, or the UPS reports a
low battery. A forced shutdown signal (FSD) always counts. A UPS that cannot be read never starts the plan.

**Approval.** Nothing is shut down without a person's approval:

- A plan that is **not armed** only sends a notification ("shutdown plan needs approval") when its conditions are met,
  once per power cut. An administrator can then click **Run the plan now** and type `SHUT DOWN`.
- An administrator can **arm** the plan (type `ARM`). Arming approves exactly the plan shown: it records a digest of the
  UPS, the conditions and the steps, and saving any change disarms it. An armed plan runs on its own, once per power cut.
- Read-only users can see the plan but not change, arm or run it.
- If mains power comes back while the plan runs, the steps not started yet are not run. Nothing is ever started again
  automatically: devices that were shut down stay off until someone starts them. **Cancel the run** stops the steps not
  started yet.

The NUT server's own shutdown of its host (`upsmon`, or a NAS's safe mode) is separate; keep it.

## Portainer container counts on the dashboard

With Portainer connected, the overview shows a **Containers** card: running and total containers over every Docker
environment, from Portainer's own snapshot of each environment (one API call every five minutes).

## Templates

**Patch management → Patching actions → Start from a template**:

| Template | Before restart | After restart |
| --- | --- | --- |
| File server (Portainer stacks) | Stop Portainer stacks | Wait for the device, wait for TCP 445 (SMB), start the stacks that were running |
| File server (Docker containers) | Stop Docker containers on the first Docker host | Wait for the device, wait for TCP 445, check the mount `/mnt/share` on the Docker host, start the containers that were running |
| Linux service | Stop a service | Wait for the device, start the service if it was running |

A template only fills in the editor. Choose the devices, the stacks or containers and the mount paths, then save.

## Older file-server settings

On its first start, Patch Center turns an existing `/etc/hyperx-rmm/patch-dependencies.json` into the Portainer
connection (when none is set up yet) and a patching action named **File server** for the file's host. This runs once,
and the file is renamed to `patch-dependencies.json.migrated`. The Activity log names the new action.

## Faster patch runs

Patch Center 1.6.0 no longer waits for its 15-second scheduler tick between the steps of a run: every state change and
every agent reply starts the next step at once. While a device is restarting, its status is asked every 10 seconds
instead of every 30, starting once the restart has begun. A status check that went to the agent just as it shut down
is given up after 30 seconds and asked again (it used to block the next check for 2 minutes), so a device that is back
is noticed within about 10 seconds of its agent reconnecting.
