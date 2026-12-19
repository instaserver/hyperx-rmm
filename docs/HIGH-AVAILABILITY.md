# High availability

Three parts, all optional, none needed for HX RMM to install or run:

| Part | What it does |
| --- | --- |
| **Warm standby** | A second server restores this server's nightly [self-backup](BACKUP.md) every hour and keeps HX RMM stopped. If the primary is lost, a person promotes it. |
| **Fallback server addresses** | Every agent carries an ordered list of addresses to reach the server at. When the primary does not answer, it tries the next one, such as the standby. |
| **Agent relays** | A Linux agent at a remote site carries the SSH connections of that site's agents to the server over one outbound TLS link. |

Nothing here fails over by itself. Sentinel warns; a person decides.

**Administration › High availability** shows the standby's lag, the address list and the relays, and changes the
address list and relays (Settings permission). Pairing, promotion and repointing run on the server consoles only.

![The High availability page: a healthy warm standby, the agents' server addresses and two agent relays](assets/screenshot-high-availability.png)

## Warm standby

### How it works

- The standby is a normal HX RMM install of the same release that never finishes its setup wizard.
- Every hour (`hxrmm-standby.timer`) it logs in to the primary as `hxstandby` over SSH, with the primary's host
  key pinned, and asks for the newest backup. The account's only key carries a forced command; it can read only
  `/var/lib/hxstandby/outbox`, where the backup run puts the newest archive. The archive stays encrypted.
- When there is a new archive, the standby checks its checksum, decrypts it with the backup key, checks every file and
  database, and restores it with HX RMM **stopped and disabled**. It then sets the agents' SSH keys aside, so no
  agent can log in to the standby by mistake while the primary lives.
- On every visit it reports what it restored. The High availability page and the Sentinel incident **HX RMM warm
  standby** show the lag. Sentinel warns when the restored backup is older than 36 hours (change it on the page), when
  the standby has not visited for that long, or when its last sync failed.
- The standby is as fresh as the newest backup: normally last night's. Click **Back up now** on the Backups page before
  planned work; the standby picks it up within the hour (or run `sudo hxrmm-standby sync` there).
- Upgrades: upgrade the standby to the primary's release (or newer) too. A standby never restores a backup from a newer
  release than its own, and an upgrade leaves it stopped.

### Set it up

You need the primary's backup key (`sudo hxrmm-backup key` on the primary) and a clean Debian 13 server for the
standby that can reach the primary on port 22.

1. **On the standby**, install the same HX RMM release the primary runs (`cat /opt/hxrmm/VERSION` on the primary
   shows it; put it in the first line). Do not open its setup wizard.

   ```
   V=2.0.0-Build016
   sudo apt-get update && sudo apt-get install -y curl ca-certificates
   curl -fsSLO https://releases.hxrmm.app/v1/files/hxrmm-$V.tar.gz
   curl -fsSLO https://releases.hxrmm.app/v1/files/hxrmm-$V-SHA256SUMS
   sha256sum -c --ignore-missing hxrmm-$V-SHA256SUMS
   tar xzf hxrmm-$V.tar.gz && sudo ./hxrmm-$V/installer/install.sh
   sudo hxrmm-standby init
   ```

   `init` prints an `allow` command, for example
   `sudo hxrmm-standby allow 'ssh-ed25519 AAAA...' --name STANDBY01 --address standby.example.com`.
   `--address` is the name or IP address agents will use to reach the standby. Fix it if the printed one is wrong.

2. **On the primary**, run the `allow` command from step 1. It lets the standby fetch backups, adds the standby to the
   agents' fallback addresses, and prints a `connect` line.

3. **On the standby**, run the `connect` line from step 2 and paste the primary's backup key when asked:

   ```
   sudo hxrmm-standby connect hxstandby1:eyJ...
   ```

   It fetches and restores the newest backup straight away, then every hour.

4. Check it:

   ```
   sudo hxrmm-standby status        # on the standby
   sudo hxrmm-standby list          # on the primary
   ```

To stop a standby from fetching backups: `sudo hxrmm-standby revoke STANDBY01` on the primary, and remove its
address on the High availability page.

### Fail over

Only when the primary is lost or is being replaced.

1. Make sure the old primary is **off** and stays off (power it off or disconnect it). Two servers must never run at
   the same time.
2. **On the standby**:

   ```
   sudo hxrmm-standby status
   sudo hxrmm-standby promote
   ```

   `promote` shows which backup it holds and how old it is, and asks you to type the standby's name. It refuses while
   the primary still answers; if you are sure nobody can reach the old primary any more, add `--primary-is-down`.
   It gives the agents their keys back, starts Nginx Proxy Manager and every HX RMM service, stops the hourly
   sync, makes the standby's address the agents' first address and records the promotion in the audit log.

3. **Repoint** people and agents:

   ```
   sudo hxrmm-standby repoint
   ```

   It checks where the HX RMM URL and the agents' SSH address resolve, and says which DNS records to change to
   this server. Agents with the standby in their fallback list reconnect on their own within a minute or two. If you
   cannot change DNS for the agents' SSH address, make the standby's address their first one:

   ```
   sudo hxrmm-standby repoint --address standby.example.com
   ```

4. Anything done on the old primary after its last backup is not on the new one. Linux terminal sessions to agents
   need the new server's IP address in the agents: if it differs, raise the agent release once from Update Center
   (see [BACKUP.md](BACKUP.md), "Restoring onto a new server").

5. Do not turn the old primary on again as it was. Reinstall it and pair it as the new standby.

## Fallback server addresses

Agents (Windows and Linux) reach the server over SSH as `hxsentinel@<server address>` and check its pinned host key.
With this release they also receive, on their authenticated command channel, an ordered list of addresses:

1. their site relay, if they are assigned to one;
2. the primary (Settings' server address, or the address set by `repoint`);
3. the fallback servers from the High availability page (at most 4).

An agent tries them in order and moves to the next only when SSH cannot connect or log in (a refused or failed request
is an answer, not a reason to move). It stays on the address that answered for ten minutes, then tries the first again.
Every address must present the **same pinned host key**, so only the primary, a relay (which forwards to the primary)
or a standby restored from the primary's backup can answer. Agents updated before this release ignore the list.

## Agent relays

For a remote site whose agents cannot reach the server directly, or should not each open their own connection.

- The relay is an enrolled **Linux** agent at the site. Turning it on sends it a signed `relay_on` job (like any
  Command job): it starts `hxagent-relay.service`, listens on the port you chose (8022 by default) for the **site
  networks you listed only** (private IPv4 networks), and keeps one outbound HTTPS connection to the HX RMM URL,
  `/agents/relay/link`, upgraded to a long-lived link.
- The relay proves who it is by signing a fresh challenge with its own agent key (`ssh-keygen -Y sign`); the server
  checks it against the key the agent enrolled with, and accepts only relays that are turned on. Turning a relay off
  (`relay_off`) stops the service; the server also drops its link at once.
- Each site connection becomes one stream over the link, and the server's relay hub (`hxrelay.service`) connects it to
  the local SSH server. The relay never sees inside: agents still log in with their own keys and check the server's
  pinned host key end to end. A relay can only pass connections on, not read or change them.
- The hub reaches SSH on its own loopback address, `127.0.0.2`. The installer adds
  `/etc/ssh/sshd_config.d/hxrmm-relay.conf`, so connections to that address can only log in as the agent account
  (`hxsentinel`) with a key, with no terminal or forwarding. Nobody at a relay's site can try a password or another
  account on this server through the relay. The hub refuses links while that file is missing; run the installer
  again to put it back (it keeps the file only if `sshd -t` accepts it).
- Agents you assign to the relay get the relay's address first in their list. One relay per agent; a relay never
  relays itself.
- The relay's public address must be in **Settings › Networks › Agent networks**, like every agent. The relay port
  must be open in the relay host's firewall for the site networks.
- The relay carries the SSH channel (heartbeats, reports, approved jobs, remote sessions). Agent installs and updates
  still download from the HX RMM URL.
- Sentinel warns (**Agent relay NAME**) when a relay that is on has had no link for 5 minutes.

## Files

| Where | What |
| --- | --- |
| `/etc/hxrmm/ha/ha.json` | Fallback servers, the agents' first address after a repoint, the standby age warning (no secrets) |
| `/var/lib/hxrmm/ha/ha.db` | Agent relays and their link status |
| `/var/lib/hxstandby/` (primary) | The standby's key (`.ssh/authorized_keys`, root-owned), the outbox, the standby's last report |
| `/etc/hxrmm-standby/` (standby) | Pairing, the standby's SSH key, the primary's pinned host key, the backup key (root only) |
| `/var/lib/hxrmm-standby/` (standby) | Sync status and incoming archives |
| `/opt/hxagent/servers.json` (agents) | The address list the server sent |
| `/opt/hxagent/relay.json` (relay agent) | Relay port and site networks |

The standby's files live outside the folders a restore replaces, and the primary's `ha.json` travels in the backup, so
a promoted standby keeps the same address list and relays.
