# Security posture

**Protection → Security posture** shows how each device protects itself: one row per device, one column per check.
Select a row for the details. **Export CSV** saves what the filters show.

To act on antivirus and encryption findings (scans, signature updates, real-time protection, BitLocker recovery keys), use the device page's Security tab; see [Antivirus and disk encryption](ENDPOINT-SECURITY.md).

The page is read-only. Agents only read the state below; nothing on a device is changed, and HyperX RMM never fixes a
finding by itself. Fix findings on the device, or install updates through Patch management.

![Security posture of every device](assets/screenshot-security-posture.png)

## Checks

| Column | Windows | Linux |
| --- | --- | --- |
| Antivirus | Microsoft Defender (`Get-MpComputerStatus`): antivirus and real-time protection on, passive mode, tamper protection, signature age. On desktop editions, other products registered with Windows Security Center | Not checked |
| Firewall | Domain, Private and Public profiles from the active policy store (`Get-NetFirewallProfile`), the profiles in use and the default inbound action | ufw, firewalld, or an nftables (or iptables) input chain that drops what no rule allows |
| Disk encryption | BitLocker on every fixed volume (`Win32_EncryptableVolume`) | LUKS or dm-crypt under `/`, `/home`, `/var`, `/srv` and swap; ZFS native encryption. Containers: not applicable |
| Secure Boot | `Confirm-SecureBootUEFI`; legacy BIOS boot is reported as such | The UEFI `SecureBoot` variable; legacy BIOS boot is reported as such. Containers: not applicable |
| Administrators | Members of the local Administrators group (`S-1-5-32-544`) | Members of `sudo`, `wheel` and `admin`, users with sudoers rules (`/etc/sudoers`, `/etc/sudoers.d`), and accounts other than root with user ID 0 |
| Automatic updates | Not applicable (Windows updates go through Patch management) | unattended-upgrades (APT) or dnf-automatic (DNF) |

Macs use the same columns with their own checks (Gatekeeper, application firewall, FileVault, System Integrity
Protection, the `admin` group and Software Update); see [macOS agent](MACOS.md#security-posture).

Agents send posture from their heartbeat at most once an hour, and again right after an agent update. A report
older than 3 hours is shown as stale. A device whose agent predates posture checks shows "No posture report yet"
until it updates.

## What counts as a finding

| Check | Healthy | Finding (default level) |
| --- | --- | --- |
| Antivirus | Defender active with signatures up to 3 days old, or another registered product on and up to date | signatures 3 to 7 days old (warning); older, Defender or real-time protection off, or no antivirus (critical) |
| Firewall | every profile on (Windows); ufw, firewalld or a dropping input chain (Linux) | a profile off, or inbound connections allowed by default (warning) |
| Disk encryption | every checked volume encrypted | a volume not encrypted, BitLocker not installed (warning); encryption in progress or protection suspended (warning) |
| Secure Boot | on | off or legacy BIOS boot (warning) |
| Administrators | only expected members | anyone else (warning); a second account with user ID 0 on Linux (critical) |
| Automatic updates | on | off or not installed (warning) |

On Windows the built-in Administrator (RID 500), Domain Admins (RID 512) and the Entra ID groups Windows adds when a
device joins are expected. Everyone else needs to be listed in `admin_allow` to count as expected.

## Settings

`/etc/hyperx-rmm/ops/posture.json` (root, mode 0644, no secrets). Every key is optional; a missing or damaged file
means the defaults:

```json
{
  "severity": {"antivirus": "critical", "firewall": "warning", "encryption": "warning",
               "secure_boot": "warning", "admins": "warning", "updates": "warning"},
  "signature_warning_hours": 72,
  "signature_critical_hours": 168,
  "admin_allow": ["EXAMPLE\\IT Admins", "deploy", "%it-admins"],
  "unattended_upgrades": "required",
  "stale_hours": 3
}
```

- `severity`: `critical`, `warning` or `off`. With `off` the finding is still shown, as information, but no longer
  counts as something to fix.
- `admin_allow`: names expected in Administrators or with sudo rights. `*` and `?` work, case is ignored, and a
  Windows name matches with or without its domain (`helpdesk` matches `FS01\helpdesk`).
- `unattended_upgrades`: `required` (on is healthy), `forbidden` (on is a finding, for servers that install updates
  only after approval in Patch management) or `either` (shown as information).

The Sentinel collector reads the file every 30 seconds; changes show on the page within a minute.

## How it works

The agent sends a `posture` report over the same SSH channel as its heartbeat. The receiver validates every field
(`ops/sentinel/protocol.py`); a section that does not validate is stored as "No data" and never rejects the rest.
The Sentinel collector evaluates the reports (`ops/sentinel/posture.py`) and writes
`/var/lib/hyperx-rmm/ops/posture.json`, which the page reads through `/api/posture`.

Posture findings do not open Sentinel incidents or send notifications yet. When Settings → Warnings & thresholds is
available, each `severity` entry and the two signature-age thresholds become rules there (for example
`posture.antivirus`, `posture.signature_age`), and this file is read only until those settings are first saved, as
Sentinel does with its own thresholds.
