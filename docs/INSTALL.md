# Installing HX RMM

HX RMM installs on a fresh **Debian 13** server (virtual machine or bare metal) with at least 2 CPUs, 4 GB of
memory and 20 GB of disk. The installer needs internet access for Debian packages and the Nginx Proxy Manager image.

### Server size

One server takes up to **2,000 devices**. Every online agent keeps one SSH session open for its command channel
(about 8 MB of memory) and logs in about once a minute with its heartbeat, so size the server by the devices it manages:

| Devices | CPUs | Memory |
|---|---|---|
| up to 100 | 2 | 4 GB |
| up to 500 | 4 | 8 GB |
| up to 1,000 | 6 | 16 GB |
| up to 2,000 | 8 | 32 GB |

Measured with 600 simulated agents over real SSH: the command channels used about 5 GB of memory and under one CPU core;
heartbeats add about one core per 600 devices.

## Before you start

- Pick the **HX RMM URL**, for example `https://rmm.example.com`, and point that DNS name at the server.
- Ports **80, 443 and 81** must be free on the server; Nginx Proxy Manager uses them.
- The URL starts with a self-signed certificate. A trusted one (Let's Encrypt with HTTP or Cloudflare DNS validation,
  or your own) is set up later in Nginx Proxy Manager: see [CERTIFICATES.md](CERTIFICATES.md).
- To reach HX RMM from outside your network without opening a port, set up the
  [Cloudflare Tunnel](CLOUDFLARE-TUNNEL.md) after the install.

## Install

Releases are downloaded from the HX RMM release server, `https://releases.hxrmm.app/v1/files/`. Each release there is
three files: the archive `hxrmm-<VERSION>.tar.gz`, its manifest `hxrmm-<VERSION>-release.json` and
`hxrmm-<VERSION>-SHA256SUMS`. The current release is always on the [download page](https://hxrmm.app/download.html).

1. Sign in to the server as root (or run `su -`). A minimal Debian 13 install may not have `curl` yet:

   ```
   apt-get update && apt-get install -y curl ca-certificates
   ```

2. Install the newest release with the one-line installer:

   ```
   curl -fsSL https://releases.hxrmm.app/install.sh | sh
   ```

   It reads the signed release feed, checks the Ed25519 signature of the newest general release, downloads it,
   checks its size and SHA-256 against the signed manifest, and runs its installer. Add `-s -- <version>` after
   `sh` for a given release, or `-s -- --prerelease` to include pre-releases.

   To download the current release by hand instead:

   <!-- install-command -->
   ```
   curl -fsSLO https://releases.hxrmm.app/v1/files/hxrmm-2.0.3-Build019.tar.gz && tar xzf hxrmm-2.0.3-Build019.tar.gz && ./hxrmm-2.0.3-Build019/installer/install.sh
   ```
   <!-- /install-command -->

   To check the archive before you run it, use these lines instead. `sha256sum` must print `OK` for the archive;
   if it prints `FAILED`, delete the files and download them again.

   <!-- verify-command -->
   ```
   curl -fsSLO https://releases.hxrmm.app/v1/files/hxrmm-2.0.3-Build019.tar.gz
   curl -fsSLO https://releases.hxrmm.app/v1/files/hxrmm-2.0.3-Build019-SHA256SUMS
   sha256sum -c --ignore-missing hxrmm-2.0.3-Build019-SHA256SUMS
   tar xzf hxrmm-2.0.3-Build019.tar.gz && ./hxrmm-2.0.3-Build019/installer/install.sh
   ```
   <!-- /verify-command -->

3. Wait for it to finish. It installs Debian packages and pulls the Nginx Proxy Manager image.
4. The installer prints a setup link such as `https://192.0.2.10:8440/?code=...` and the certificate fingerprint.
   Open it in a browser on your network. The browser warns about the certificate once; the fingerprint shown by the
   installer is how you know it is this server.
5. The wizard asks for the HX RMM URL, the server address, the administrator and agent networks, and the first
   administrator. Press **Set up HX RMM** and watch each step finish.
6. Save the Nginx Proxy Manager login the last page shows.
7. Press **Finish and close setup**, then open HX RMM. The first sign-in sets up two-factor sign-in with an
   authenticator app. Passkeys, security keys and more authenticator apps can be added afterwards: click your name at the top right and
   choose **Security** ([SIGN-IN.md](SIGN-IN.md)).

Lost the setup link? Run `hxrmm-setup-url` on the server.

## License

A new server starts a **30-day trial for up to 100 devices** on its own at its first license check-in. When the trial
ends, the **free tier** applies: up to 50 devices with every feature. A paid license covers more devices
([pricing](https://hxrmm.app/pricing.html)): buy it, see your keys and download offline license files in your HX RMM
account at [account.hxrmm.app](https://account.hxrmm.app/), then enter the key under **Administration › License**.
Devices that are already enrolled are never cut off. Details, and what the daily check-in sends: [LICENSING.md](LICENSING.md).

## What the installer does

| Step | Detail |
| --- | --- |
| Packages | Python 3 with aiohttp, OpenSSH, OpenSSL, SQLite, Docker and Docker Compose from Debian |
| Program | `/opt/hxrmm`, settings in `/etc/hxrmm`, data in `/var/lib/hxrmm` |
| Accounts | System users for each service, and `hxsentinel`, the SSH account agents report to (forced commands only) |
| Keys | Command and release signing keys (RSA 3072), the remote-access SSH key and the agent enrollment key, created once and never replaced |
| Nginx Proxy Manager | Docker Compose project `hxrmm`, host networking, random admin password in `/etc/hxrmm/npm/admin.json` |
| Setup wizard | `hxrmm-setup.service` on port 8440, stopped and disabled for good when setup finishes |
| License | `hxrmm-license.timer`, the daily license check-in with `license.hxrmm.app`; the license and lease in `/etc/hxrmm/license/` |

Running the installer again upgrades the program files and keeps keys, accounts, settings and data.

## Updating

Open **Update Center** in HX RMM and press **Check for updates**. When a release is newer, the page shows every
change since your version and which components it updates. **Install update** backs up the program, installs the
release, checks the services and rolls back by itself if something fails. See [RELEASES.md](RELEASES.md).

### Upgrading from 1.x

HX RMM 2.0 is the next release of HyperX RMM under its new name. The upgrade keeps settings, devices, users and keys
and renames the server in place: `/opt/hxrmm`, `/etc/hxrmm` and `/var/lib/hxrmm`, `hxrmm-*` services and commands,
with links left at the old paths and command names. Agents move to `/opt/hxagent` (Linux and macOS) and
`C:\ProgramData\HXAgent` (Windows) at their next update, and the Windows MSI becomes `HX-Agent.msi` with the same
upgrade code, so Intune and Group Policy deployments carry on. Nothing needs to be redeployed. The full list of names is
in [RELEASES.md](RELEASES.md#from-hyperx-rmm-1x-to-hx-rmm-20). The first license check-in starts the 30-day trial
(see [License](#license)).

- **From 1.12:** Update Center offers 2.0 from the release server. Press **Check for updates**, then
  **Install update**.
- **From 1.11 or older:** Update Center there only looks for GitHub releases. Run the install lines from
  [Install](#install) on the server as root instead: the installer moves the server to the new layout and keeps
  everything, the same as running it again on an existing server.

## After setup

- [Use a trusted certificate](CERTIFICATES.md) (optional).
- Add agents from **Add an agent**: one Windows, Linux or macOS computer with a one-line command, or many Windows
  computers with the MSI through Intune, Group Policy or any msiexec tool ([MASS-DEPLOYMENT.md](MASS-DEPLOYMENT.md)).
- **Getting started** on the dashboard lists the first steps and ticks them off as they are done ([ONBOARDING.md](ONBOARDING.md)).
- The console has a dark and a light theme. The sun/moon button in the header switches them;
  **Administration › Settings › Appearance** offers Dark, Light or System (the same as your operating system). The
  choice is kept in each browser.
- Help: the [documentation](https://docs.hxrmm.app/), and for license holders the support portal at
  [support.hxrmm.app](https://support.hxrmm.app/), which uses the same sign-in as your HX RMM account.

## Changing the networks later

Open **Administration → Settings → Networks**, edit the administrator networks (who may open HX RMM) and the agent
networks (who may download and run the agent), and press **Save networks**. HX RMM updates its proxy rules in
Nginx Proxy Manager and restarts its services; pages reload for a few seconds. The page refuses a change that would
lock out your own computer.

Locked out anyway (for example your computer moved to another network)? On the server, as root:

```
hxrmm-networks show
hxrmm-networks set --admin "172.16.10.0/24 172.16.20.0/24"
```

`--agents` changes the agent networks the same way.

## How much disk space HX RMM uses

**Administration › Settings › Data kept on this server** lists what takes space (session recordings, server backups,
performance history, the audit log, script runs, Anti-Virus, help requests, vulnerability feeds, webhooks, builds and
everything else), how long each kind is kept, a link to the page that sets it, and the free space of the file system.
It is counted from the disk at most every 10 minutes (**Count again** counts now) and never deletes anything.
