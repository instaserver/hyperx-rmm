# Full-machine image backup and bare-metal restore

Make an image of every partition of a Windows or Linux device on a schedule, encrypted on the device, in
S3-compatible storage, and put it back on the same or a new disk when the computer no longer starts. It is optional
and builds on [endpoint file backup](FILE-BACKUP.md): it uses the same storage targets, vault secrets, run history and
**File backup** permission. Nothing changes until you save an image plan.

| | Windows | Linux |
| --- | --- | --- |
| What is read | NTFS volumes from a shadow copy (VSS), only the clusters NTFS uses, plus each partition's last megabyte. EFI, MSR and other partitions whole | Every partition whole (runs of zeros are stored as a length only). LVM physical volumes: their header and the extents of each logical volume, from an LVM snapshot when the logical volume is in use and the volume group has room. Swap: only its header |
| Disk layout | The first sectors of the disk (partition table, boot code) | The same, plus the boot records of logical partitions on MBR disks |
| Disks | System disk, or every internal disk (USB, SD and virtual disks are left out) | The same (USB, removable and zram devices are left out) |
| Not supported | Dynamic disks, Storage Spaces, logical partitions on MBR disks | Thin, RAID or other non-linear logical volumes are read whole, while in use |
| Storage | S3-compatible storage (Amazon S3, MinIO, Wasabi, Backblaze B2, ...) | The same |

Proxmox Backup Server cannot be an image target: it has no way to put an image back on a computer that has no
operating system. Use S3 storage for images; file backups can still go to PBS.

## Consistent or read while in use

An image is only as good as the moment it was read.

- **Windows**: every NTFS volume is read from its own shadow copy, so open files (databases, Outlook data) are as
  they were at one moment. If a shadow copy cannot be made, the volume is read while in use and the run says so.
- **Linux**: a partition that is mounted read-write is read while in use: the image is like a power cut during the
  read. The run ends with a warning, the image is marked **Read in use** and the recovery kit runs `e2fsck -f -y` or
  `xfs_repair` on it after the restore. Files that changed during the read can still be damaged. For a consistent
  image, keep the system on LVM with free space in the volume group (at least 10 % of the largest logical volume,
  1 GB is a good start): every logical volume in use is then read from an LVM snapshot that is removed afterwards.
  If the snapshot fills up during the run, the run fails instead of keeping an image that cannot be used.
- **BitLocker**: a BitLocker volume is read through its shadow copy, so it is imaged decrypted (the image itself is
  encrypted with your passphrase) and comes back without BitLocker. Turn BitLocker on again after a restore. This
  case has not been tested on real hardware yet; try a restore into a virtual machine first (below).

## Set it up

1. Have an S3 storage target and its two vault secrets ([file backup, Set it up](FILE-BACKUP.md#set-it-up)). The
   access key also needs DeleteObject for retention.
2. Device page › **Backup** › **Full-machine image** › **Set up image backup**: storage, disks (system disk or
   every internal disk), days, time (server time), images to keep (1 to 60) and the time limit of one run (2 to
   12 hours). **Make image now** runs it at once.
3. **Check disks and storage** lists what would be imaged and writes a small test object, without reading the disks.

Images run in the same queue as file backups: one run per device at a time, up to three at once. When a file backup
and an image are due at the same time, the file backup runs first and the image starts when it has finished. An
offline device is tried again every 15 minutes for 12 hours; then the image is recorded as missed and a notification
is sent (when channels are configured).

**Retention.** After an image is stored, the device deletes the objects of the images beyond *Images to keep*. A
failed run deletes nothing.

## What is stored

```
<folder in the bucket><DEVICE>/image-<YYYYmmdd-HHMMSS>/disk0-head.hximg   first sectors of disk 0
                                                       disk0-p1.hximg     partition 1 of disk 0
                                                       ...
                                                       manifest.hxfb      the layout, so the kit can restore any image
```

Every object is the [file backup archive format](FILE-BACKUP.md#how-it-works): AES-256-CBC (openssl's format) with an
HMAC-SHA256 seal, here around a gzip stream of the image records. `openssl enc -d` and `gunzip` open one by hand; the
record format is described at the top of `src/common/hximagebackup_device.py`.

## Bare-metal restore

You need: the recovery kit, a Linux live USB with `python3` and `openssl` (Ubuntu Desktop's "Try Ubuntu", Debian
live or SystemRescue), network access from that computer to the storage, the S3 secret access key and the
encryption passphrase (the two vault secrets of the storage target), and a disk at least as large as the original
(with the same sector size).

1. Device page › **Backup** › **Full-machine image** › **Restore…** on the image › **Download recovery kit**. The kit
   is one Python file, `hx-recovery-<DEVICE>-<date>.py`. It holds the layout and where the image is, never a secret.
   Copy it to a USB stick.
2. Start the computer to restore (or its replacement) from the live USB, connect it to the network, open a terminal
   and copy the kit from the USB stick.
3. Run it:

   ```
   sudo python3 hx-recovery-WEB01-20261217-0200.py
   ```

   It asks for the S3 secret access key and the passphrase, checks the passphrase on the image's manifest before
   any disk is touched, lists the disks and asks which one gets each disk of the image, then asks you to type
   `ERASE <disk>`. It writes the disk's first sectors and every partition, puts the GPT backup header at the end of
   the new disk, asks the kernel to read the new partition table and checks file systems that were read while in
   use. Every object's seal is checked; when one does not match, that partition is wiped at its start and the kit
   stops, so a damaged image never looks like a good disk.
4. Remove the USB stick and start the computer from its disk.

Options:

| Option | What it does |
| --- | --- |
| `--verify` | Downloads and checks every part of the image. Nothing is written |
| `--list` | Lists every image of the device in the bucket (needs only the S3 secret) |
| `--image LOCATION` | Restores another image of the same device, from `--list` |
| `--disk 0=/dev/sda` | Chooses the disk without asking (repeat for more disks of the image) |
| `--disk 0=vm.raw` | Restores into a disk image file instead, for a virtual machine (`qemu-img convert` turns it into qcow2 or VHDX) |
| `--yes` | Does not ask for the typed confirmation (with `--disk`) |

`HXIMG_S3_SECRET` and `HXIMG_PASSPHRASE` in the environment are used instead of asking.

**The kit works without this server.** With `--list` and `--image` one kit restores any image of its device that
is still in the bucket. Keep one kit per important device with your offline copy of the encryption passphrase.

**Try a restore before you need one.** Restoring into a file (`--disk 0=test.raw`) on any Linux computer and starting
it in a virtual machine shows that the image works, without touching the device.

### Restoring to different hardware

The disk is written exactly as it was. Linux usually starts on new hardware as it is. Windows starts on the same
model or in a virtual machine of the same kind; moving to very different hardware can need storage drivers that the
image does not have (start Windows Recovery and add them, or use your hypervisor's tools).

## Permissions and audit

| Action | Permission |
| --- | --- |
| Add, change or delete image plans | Settings |
| Make image now, check disks and storage, download a recovery kit | File backup (per device, can need [four-eyes approval](ROLES.md)) |

Every image run is in the [audit log](AUDIT.md) as `filebackup.image`, every kit download as `imagebackup.kit`, and
every secret read as `vault.read`. Each run is also in Script Library history with its output.

## Files

| What | Where |
| --- | --- |
| Image plans, runs, images you can restore | `/var/lib/hyperx-rmm/command/file-backup.sqlite3` (tables `image_plans`, `runs`, `points`) |
| Device programs | `/opt/hyperx-rmm/common/hximagebackup_device.py` (Linux and the kit) and `hximagebackup_device.ps1` (Windows) |
