# Antivirus and disk encryption

[Security posture](POSTURE.md) tells you which devices have antivirus off, old signatures or unencrypted disks. This
page is where you act on it: start scans, update signatures, turn real-time protection back on, and keep the
recovery keys of encrypted disks where you can find them when a device asks for one.

- **Device page → Security tab → Antivirus & encryption**: live state from the device, actions, and the recovery keys
  stored for it.
- **Security → Recovery keys**: every device with stored keys, and the BitLocker devices that have none yet.

This page manages the antivirus already on a device (Microsoft Defender, ClamAV, Defender for Endpoint). HyperX RMM's own
engine, built into the agent, is [HyperX Anti-Virus](ANTIVIRUS.md).

![Antivirus & encryption on a Windows device](assets/screenshot-antivirus-encryption.png)

## What it covers

| | Windows | Linux | macOS |
| --- | --- | --- | --- |
| Antivirus state | Microsoft Defender: mode, real-time, tamper and behavior protection, signatures, last scans, detections. Other products registered with Windows Security | ClamAV (version, signatures, daemon and updater) and Microsoft Defender for Endpoint (`mdatp health`) | From Security posture (Gatekeeper) |
| Scans | Quick and full scan (`MpCmdRun`, as the scheduled task `\HyperX\Defender scan`, so it keeps running) | Quick scan (`/home`, `/root`, `/tmp`, `/var/tmp`, `/srv`, `/opt`) and full scan, as the transient unit `hyperx-av-scan` at low priority; the result shows on the card | Not yet |
| Signature update | `Update-MpSignature` | `freshclam` (or a restart of `clamav-freshclam`) and `mdatp definitions update` | Not yet |
| Real-time protection | Turn Defender's back on (a group policy or Intune setting that turns it off wins) | Defender for Endpoint's; for ClamAV, start `clamav-daemon` and `clamav-freshclam` | Not yet |
| Threats | Remove active threats (`Remove-MpThreat`) | Infected files listed from the last scan | Not yet |
| Disk encryption | BitLocker volumes: protection, state, method, protectors, and whether the recovery password is stored here | LUKS volumes (device, UUID, open, mounted on) | FileVault from Security posture |
| Recovery keys | Read from the device and stored automatically; a new recovery password on request | Typed in | Typed in |

When Defender runs in passive mode because another antivirus is in charge, its actions are refused with that reason:
use the other product's console.

## How it reaches the device

The same two paths as [Remote tools](DEVICE-TOOLS.md), so devices need no agent update:

- **Windows**: the agent's signed PowerShell channel, as SYSTEM. It needs the Windows terminal to be allowed for the
  device (`hxremote-winshell status`). Each request takes a few seconds.
- **Linux**: SSH as root with the short-lived key the agent grants to this server, with the device's own `python3`.

The browser never sends code: it names one action from a fixed list. The card asks the device when you open the
Security tab and when you press **Check again**.

## Recovery keys

### BitLocker: stored by themselves

Every 10 minutes the Remote service picks up to 5 Windows devices that Security posture reports with BitLocker on,
and reads their recovery passwords. A device is read again every 7 days, and 6 hours after a failed try (offline,
Windows terminal not allowed). Every automatic read goes to the audit log as `security.escrow` by `system`.

**Store recovery keys now** on the card does the same at once. A volume that is protected but has no recovery
password (only a TPM) says so; **New recovery password** adds one.

**New recovery password** (after a key was read out to a user, or to replace an old one) works in this order:

1. adds a new recovery password to the volume on the device,
2. stores it here and checks that it reads back,
3. only then removes the old recovery passwords from the device. If step 2 fails, nothing is removed.

A key that is no longer on the device is kept as **previous**: an old disk image or a disk moved from another
machine may still need it.

### FileVault, LUKS and others: typed in

Under **Add a recovery key by hand** on a device's Security tab: the kind, the volume, an optional BitLocker protector
ID, a note, and the key. FileVault personal recovery keys (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`) and BitLocker recovery
passwords (48 digits, each group is checked) are checked for their form. The same key for the same volume is stored
once. Mac devices can get keys this way although HyperX RMM cannot reach them yet.

LUKS passphrases cannot be read back from a device, and macOS gives a personal recovery key only when FileVault is
turned on or the key is replaced, which needs a FileVault user's password. Both are typed in for that reason.

### Showing a key

Lists show the device, volume, protector ID, when and how a key was stored and how often it was shown, never the key.
**Show** asks for one key: the request goes to the [audit log](AUDIT.md) as `security.keys.reveal` (who, from where,
which device, volume and protector) **before** the key is released; if the audit log does not confirm it, the key is
not shown. The key appears as text, with Copy, and hides itself after a minute.

Only an Administrator can delete a stored key.

### How keys are kept

| What | Where |
| --- | --- |
| Key | The [secrets vault](VAULT.md) key, `/etc/hyperx-rmm/vault/vault.key` (`hxremote-native`, mode 0600) |
| Recovery keys | `/var/lib/hyperx-rmm/remote/vault/recovery.sqlite3` (folder `hxremote-native`, mode 0700) |

Each key is encrypted like a vault secret (AES-256-CTR by openssl under a key derived for that value, sealed with
HMAC-SHA256) and sealed together with its device, kind, volume and protector ID, so a key moved to another device or
volume in the database is refused. The self-backup carries the store and the key; `hyperx-rmm-backup restore` checks
that they belong together. **Anyone with a backup archive and the backup key can read the recovery keys**: keep the
backup key as safe as the keys themselves.

```
sudo hxrecovery status     # key present and matching, number of keys
sudo hxrecovery list       # device, kind, volume, protector, current or previous (never a key)
sudo hxrecovery check      # decrypt every key and check its seal (exit code 1 on a problem)
```

![Recovery keys across devices](assets/screenshot-recovery-keys.png)

## Who can do what

Three [permissions](ROLES.md), all device permissions (device-group and client limits apply):

| Permission | Allows |
| --- | --- |
| Antivirus and encryption | See the card (it asks the device) and which keys are stored |
| Antivirus and encryption actions | Scans, signature updates, real-time protection, threat removal, storing and replacing recovery keys, typing a key in. Can require four-eyes approval |
| Show recovery keys | Show a stored key. Can require four-eyes approval |

Administrators hold all three and alone can delete a key. Read-only users see neither the card's data nor the keys.

## Settings

`/etc/hyperx-rmm/remote/endpoint-security.json` (root, group `hxremote-native`, mode 0640). Every key is optional:

```json
{"auto_escrow": true, "escrow_days": 7, "per_round": 5}
```

- `auto_escrow`: read BitLocker keys by themselves (`false`: only with **Store recovery keys now**).
- `escrow_days`: how often a device with a stored key is read again (1 to 90).
- `per_round`: devices read in one 10-minute round (1 to 50).

To turn the card's device actions off for every device (stored keys stay readable):

```bash
sudo touch /etc/hyperx-rmm/remote/endpoint-security.disabled
```
