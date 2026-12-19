# Server backups (self-backup)

HyperX RMM backs itself up every night: one encrypted archive with everything a replacement server needs to take
over, so agents keep working without being enrolled again.

It lives under **Backups → Server backups**, next to the device and VM backups.

| In the archive | Why |
| --- | --- |
| `/etc/hyperx-rmm` | Settings, Nginx Proxy Manager credentials, agent-release signing key, integrations, sign-in settings, the [secrets vault](VAULT.md) key |
| `/var/lib/hyperx-rmm` | Every SQLite database (users, history, Sentinel, Patch Center, device documentation, the secrets vault with its values still encrypted, ...), command signing key, remote access key, Nginx Proxy Manager data and certificates |
| `/var/lib/hxsentinel` | The agents' SSH keys and the enrollment registry |
| `/etc/ssh/ssh_host_*` | The server's SSH host keys, which every agent has pinned |

Because the archive holds the vault and its key, anyone with an archive and the backup key can read the secrets
vault; a restore checks that the vault and its key belong together (see [VAULT.md](VAULT.md)).

Databases are copied with SQLite's online backup API, so nothing is stopped while a backup runs. Program files are not
in the archive (they come from the release), and neither are release downloads, Update Center rollback copies or
Nginx Proxy Manager logs.

## Where backups go

- **On the server**: `/var/backups/hyperx-rmm/hyperx-rmm-YYYYMMDD-HHMMSS.hxbak`, root only. The newest 14 are kept.
- **Copies (optional)**, set up on **Backups › Server backups**, or with `hyperx-rmm-backup target add`:
  - **S3**: Amazon S3 or any S3-compatible storage (MinIO, Wasabi, Backblaze B2, Synology C2, ...). The access key
    needs to write, list and delete objects in the bucket or folder.
  - **Synology**: a shared folder through DSM File Station. Use a DSM account without two-factor sign-in that may use
    File Station and write only to that folder.
  - **Proxmox Backup Server**: needs `proxmox-backup-client` on the RMM server (below) and an API token with the
    *DatastoreBackup* role. Each archive is a host backup `host/hyperx-rmm`; older ones are pruned.

  Each target keeps the same number of backups as the server unless you set its own number. A copy that fails never
  removes the backup on the server; it shows on the page and raises a Sentinel warning.

The nightly run starts at about 02:30 (server time, up to 30 minutes later). **Backups › Server backups** shows the
last backup, the copies, the backups kept on the server, and has **Back up now**.

## Alerts

Sentinel opens an incident **HyperX RMM self-backup** when:

- the last backup failed (critical);
- the newest backup is older than 36 hours (critical; change the age on the Backups page);
- a copy to a target failed (warning), or the nightly backup is turned off (warning).

Incident changes are e-mailed and sent to Teams like every other Sentinel incident, when notifications are on.

## The backup key

Every archive is encrypted (AES-256, with a checksum that detects any change) with the server's backup key,
`/etc/hyperx-rmm/backup/backup.key`, made at install. **The archives do not contain the key.** Without it, no backup
can be restored, so store it in your password manager now:

```
sudo hyperx-rmm-backup key
```

## Command line

```
sudo hyperx-rmm-backup create                 # back up now (and copy to the targets)
sudo hyperx-rmm-backup list                   # backups on this server
sudo hyperx-rmm-backup verify latest          # decrypt, check every file's checksum and every database
sudo hyperx-rmm-backup status                 # last run, health, settings (no secrets)
sudo hyperx-rmm-backup set --keep 30 --max-age-hours 48
sudo hyperx-rmm-backup set --disable          # stop the nightly run (Sentinel warns)
sudo hyperx-rmm-backup target add s3          # or synology, pbs; asks for each value, tests, then saves
sudo hyperx-rmm-backup target test s3
sudo hyperx-rmm-backup target remove s3
```

## Restoring onto a new server

To keep a second server restored and ready all the time instead, use a warm standby: see
[HIGH-AVAILABILITY.md](HIGH-AVAILABILITY.md).


Restores run on the server console only, never from the browser.

1. Give the new Debian 13 server the old server's IP address and name if you can (agents and Nginx Proxy Manager
   expect them). The restore warns when the address differs.
2. Install the same HyperX RMM release, or a newer one, with the normal install command. Do not finish the setup
   wizard: the restore brings the old settings back.
3. Copy the backup file to the new server (for example to `/root`) and restore it. It asks for the backup key:

```
sudo hyperx-rmm-backup restore /root/hyperx-rmm-YYYYMMDD-HHMMSS.hxbak
```

The restore checks the whole archive first, stops HyperX RMM, keeps the current folders as
`<folder>.pre-restore-<time>`, puts the backup in place, and starts everything again. Delete the `.pre-restore`
folders once everything works. A backup made by a newer release than the one installed is refused.

From Proxmox Backup Server, get the archive back first:

```
export PBS_REPOSITORY='backup@pbs!hyperx-rmm@pbs.example.com:8007:store1' PBS_PASSWORD='TOKEN-SECRET'
proxmox-backup-client snapshot list
proxmox-backup-client restore host/hyperx-rmm/2026-12-16T02:31:12Z hyperx-rmm.pxar /root/from-pbs
```

## Installing proxmox-backup-client (only for copies to Proxmox Backup Server)

```
echo 'deb http://download.proxmox.com/debian/pbs-client trixie main' | sudo tee /etc/apt/sources.list.d/pbs-client.list
sudo curl -fsSL -o /etc/apt/trusted.gpg.d/proxmox-release-trixie.gpg https://enterprise.proxmox.com/debian/proxmox-release-trixie.gpg
sudo apt-get update && sudo apt-get install -y proxmox-backup-client
```

## Archive format

`HXRMM-BACKUP-1` line, a JSON header (time, server, release, key id: readable without the key), then a gzip tar
encrypted with `openssl enc -aes-256-ctr -pbkdf2` and a 32-byte HMAC-SHA256 over everything before it. Encryption and
checksum keys are derived per archive from the backup key and a random salt. The tar ends with
`hyperx-rmm-backup.json`, the SHA-256 of every file, which `verify` and `restore` check.
