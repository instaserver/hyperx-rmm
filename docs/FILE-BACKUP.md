# Endpoint file backup

Back up folders and files of Windows and Linux devices on a schedule, encrypted on the device, to S3-compatible
storage or to a Proxmox Backup Server, and restore them from the device page. It is optional: nothing changes until
you add a storage target and a plan. For a whole computer (every partition, bare-metal restore) see
[full-machine image backup](IMAGE-BACKUP.md), which uses the same storage targets.

**Backups → Device backups** lists every file and image backup plan in one place: the last run and its result, the
last good backup, the next run and the storage target, with a link to each device's Backup tab. A role limited to
some clients sees only their devices.

| | S3 storage | Proxmox Backup Server |
| --- | --- | --- |
| Linux devices | Yes | Yes (needs `proxmox-backup-client` on the device) |
| Windows devices | Yes (open files through a shadow copy) | No: Proxmox has no Windows client |
| What is stored | One encrypted `.hxfb` archive per run | One encrypted, deduplicated snapshot per run, one `.pxar` per folder |
| Encryption key | A passphrase in the vault | A PBS key file in the vault |
| Restore | Into a new folder or over the original location, all or some paths, on this or another agent | Into a new folder, chosen folders, on this or another Linux agent |

## How it works

- **Nothing is installed on the device.** Each run is a script that the Remote service runs exactly like a Script
  Library script: Linux as root over the managed SSH trust (or through the agent), Windows as SYSTEM in the agent's PowerShell session. It
  appears in Script Library history with its output and in the remote session audit. Windows devices therefore need
  the same remote PowerShell policy that Script Library uses.
- **Secrets stay in the vault.** A storage target names two [vault secrets](VAULT.md): the storage secret (S3 secret
  access key, or the PBS API token secret) and the encryption key. The Remote service reads them for each run, writes
  one `vault.read` audit record per secret first, and masks them in the output it keeps. The settings file holds only
  the names.
- **Encrypted on the device.** S3 archives are a tar.gz encrypted with AES-256-CBC and sealed with HMAC-SHA256. They are
  streamed to the bucket as a multipart upload while they are made, so the device needs no free space for a copy. A
  restore downloads the archive and checks the seal over the whole file before anything is decrypted or written: a
  wrong key or a changed archive restores nothing. PBS snapshots use Proxmox's own client-side encryption.
- **Retention.** After a successful S3 backup the device deletes the archives beyond *Backups to keep*; a failed run
  deletes nothing. PBS runs `prune --keep-last`.
- **Schedule.** Days of the week and a time, in server time. A device that is offline or busy is tried again every
  15 minutes for 12 hours; after that the run is recorded as missed and a notification is sent (when notification
  channels are configured). A failed run also sends one. Up to three backups run at once, one per device.

## Set it up

1. **Make the secrets.** Automation › Script Library › Secrets, **New**:
   - S3: `FILE_BACKUP_S3` with the secret access key, and `FILE_BACKUP_KEY` with a long random passphrase
     (`openssl rand -base64 32` makes one).
   - PBS: `FILE_BACKUP_PBS` with the API token secret, and `FILE_BACKUP_PBS_KEY` with a key file. Make it on any Linux
     computer that has the client: `proxmox-backup-client key create --kdf none file-backup.key`, then paste the whole
     file as the value. `proxmox-backup-client key paperkey file-backup.key` prints a paper copy.

   **Keep a copy of the encryption key away from the server.** Without it no backup can be opened, by anyone.
2. **Add a storage target.** Open any device, tab **Backup**, **Storage targets**, **Add storage target**.
   - S3: endpoint (blank for Amazon S3; others such as MinIO, Wasabi or Backblaze B2 need theirs, `https://` with a
     certificate the devices trust), region, bucket, folder inside the bucket, access key ID and the two vault names.
     The access key needs PutObject, GetObject, ListBucket, DeleteObject and AbortMultipartUpload on that folder.
   - PBS: server, port, datastore, namespace, API token ID (with the DatastoreBackup role, plus DatastorePowerUser
     or Prune rights for retention), fingerprint (blank when the certificate is publicly trusted) and the two vault names.

   **Test from DEVICE** writes, lists and deletes a small object in the bucket (S3) or lists the datastore (PBS) from
   that device.
3. **Save a plan** on the device's Backup tab: storage, paths (one per line: `/etc`, `/srv/data` or
   `C:\Users`, `D:\Data`), patterns to leave out (`*.tmp`, `/home/*/.cache`, `*\AppData\Local\Temp\*`), days, time,
   backups to keep and the time limit of one run (1 to 12 hours). **Back up now** runs it at once.
4. On Linux devices that use PBS, install the client from Proxmox's pbs-client repository:

   ```
   apt install proxmox-backup-client
   ```

## Restore

Device page › **Backup** › **Backups you can restore** › **Restore…**:

- **Into a new folder** (default `/var/tmp/hyperx-restore/<date>` or `C:\HyperX-Restore\<date>`): the backed-up paths
  are recreated below it (`/etc/nginx` becomes `<folder>/etc/nginx`, `C:\Users` becomes `<folder>\C\Users`).
- **Over the original location** (S3 only): type `OVERWRITE` to confirm. Existing files are replaced; files that are
  in use on Windows are listed as not written.
- **Only these folders or files**: restore part of the archive, written as they were backed up.
- PBS: choose the folders; each is restored into its own subfolder.
- **Restore onto**: this device, or another enrolled agent with the same operating system (a Linux backup onto a
  Linux agent, a Windows backup onto a Windows agent). Use it to hand one file to a colleague's computer, or to get
  files back from a computer that is broken, offline or already replaced: the device the backup came from does not
  have to be online, because the archive is read straight from the storage. The other device downloads it with the
  storage target's own secrets, checks the seal and writes the files there. The run shows on the Backup tab of the
  device the files were written to, with "(backup of NAME)" in its result.

Restores need the **File backup** permission on that device and can need [four-eyes approval](ROLES.md). A restore
onto another device needs the permission on both devices, and both must be devices your role sees.

### Without HyperX RMM

An S3 archive opens with openssl and tar, given the passphrase:

```
python3 -c "import sys;d=open(sys.argv[1],'rb').read();n=int.from_bytes(d[6:10],'big');sys.stdout.buffer.write(d[10+n:-32])" WEB01-20261217-013000.hxfb > body.enc
openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -md sha256 -in body.enc | tar -xz
```

The first command removes the header and the 32-byte seal (this skips the seal check). A PBS snapshot opens with
`proxmox-backup-client restore` and the key file.

## Permissions and audit

| Action | Permission |
| --- | --- |
| Add, change or delete storage targets and plans | Settings |
| Back up now, restore, test storage from a device, stop a run | File backup (per device, can need four-eyes approval) |

Every change is in the [audit log](AUDIT.md) (`command` service), every scheduled run as `filebackup.backup`, and every
secret read as `vault.read`. A restore onto another device is also recorded as `filebackup.restore_to` on the
device the backup came from.

## Files

| What | Where |
| --- | --- |
| Storage targets (vault names, never secrets) | `/etc/hyperx-rmm/file-backup/targets.json` (root, 0600) |
| Plans, runs, backups you can restore | `/var/lib/hyperx-rmm/command/file-backup.sqlite3` |
| Device programs | `/opt/hyperx-rmm/common/hxfilebackup_device.py` (Linux) and `hxfilebackup_device.ps1` (Windows) |

Both are in the [self-backup](BACKUP.md). `sudo python3 /opt/hyperx-rmm/common/hxfilebackup.py status` lists the plans
with their last run and next slot; `... points WEB01` lists one device's backups.
