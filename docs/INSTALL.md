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

## Install

1. On the server, as root, download the current release and run its installer:

   <!-- install-command -->
   ```
   curl -fsSLO https://github.com/instaserver/hyperx-rmm/releases/download/v1.12.0-Build015/hyperx-rmm-1.12.0-Build015.tar.gz && tar xzf hyperx-rmm-1.12.0-Build015.tar.gz && ./hyperx-rmm-1.12.0-Build015/installer/install.sh
   ```
   <!-- /install-command -->

2. Wait for it to finish. It installs Debian packages and pulls the Nginx Proxy Manager image.
3. The installer prints a setup link such as `https://192.0.2.10:8440/?code=...` and the certificate fingerprint.
   Open it in a browser on your network. The browser warns about the certificate once; the fingerprint shown by the
   installer is how you know it is this server.
4. The wizard asks for the HX RMM URL, the server address, the administrator and agent networks, and the first
   administrator. Press **Set up HX RMM** and watch each step finish.
5. Save the Nginx Proxy Manager login the last page shows.
6. Press **Finish and close setup**, then open HX RMM. The first sign-in sets up two-factor sign-in with an
   authenticator app.

Lost the setup link? Run `hxrmm-setup-url` on the server.

## What the installer does

| Step | Detail |
| --- | --- |
| Packages | Python 3 with aiohttp, OpenSSH, OpenSSL, SQLite, Docker and Docker Compose from Debian |
| Program | `/opt/hxrmm`, settings in `/etc/hxrmm`, data in `/var/lib/hxrmm` |
| Accounts | System users for each service, and `hxsentinel`, the SSH account agents report to (forced commands only) |
| Keys | Command and release signing keys (RSA 3072), the remote-access SSH key and the agent enrollment key, created once and never replaced |
| Nginx Proxy Manager | Docker Compose project `hyperx-rmm`, host networking, random admin password in `/etc/hxrmm/npm/admin.json` |
| Setup wizard | `hxrmm-setup.service` on port 8440, stopped and disabled for good when setup finishes |

Running the installer again upgrades the program files and keeps keys, accounts, settings and data.

## Updating

Open **Update Center** in HX RMM and press **Check for updates**. When a release is newer, the page shows every
change since your version and which components it updates. **Install update** backs up the program, installs the
release, checks the services and rolls back by itself if something fails. See [RELEASES.md](RELEASES.md).

Afterwards: [use a trusted certificate](CERTIFICATES.md) (optional), then add agents from **Add an agent**.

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
