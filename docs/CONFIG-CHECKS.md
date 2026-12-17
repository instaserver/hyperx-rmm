# Configuration checks

Configuration checks look at how each device is set up, the way an auditor would, and keep looking. Agents report a
fixed list of settings once an hour; the server decides what passes. Nothing is changed on a device, and nothing is
fixed automatically: every failing check comes with the fix for an administrator to apply.

Open **Protection › Configuration checks**. Agents send their settings once they run the agent version that includes
this feature.

![Configuration checks with a failing SSH check opened](assets/screenshot-config-checks.png)

## What the agents report

A read-only list of settings, the same on every device of a kind. No text from the server is run to collect it.

| Linux | Windows |
| --- | --- |
| Effective SSH server settings (`sshd -T`) | Registry values for LSA, WDigest, UAC, SMB, RDP, WinRM, LLMNR, SCHANNEL, AutoRun, PowerShell logging, Defender policy |
| Selected kernel and network `sysctl` values | SMB server configuration (SMBv1, signing, encryption) |
| Running and enabled services | Running services, and the start type and state of selected services |
| Listening TCP and UDP ports with the process name | Listening TCP and UDP ports with the process name |
| Owner and mode of `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `sshd_config`, `/etc/crontab`, `/etc/sudoers` | Whether IPv6 is bound to an adapter |
| Mount options of `/tmp`, `/dev/shm`, `/var/tmp`, `/home` | Whether the Guest account is enabled |
| Whether rarely used kernel modules are loaded | Password length, age, history and lockout policy (`net accounts`) |
| `/etc/login.defs` password settings, accounts with an empty password (names only) | Whether Windows PowerShell 2.0 is installed |
| AppArmor and SELinux state, kernel release | |

Password hashes, file contents and secrets are never sent.

## Checks

57 checks, written for HyperX RMM in the spirit of the CIS Benchmarks (they are not CIS content). Each has
a reason, a manual fix and the framework controls it supports. A check that does not apply (for example SSH checks
on a device without an SSH server, or packet forwarding on a Docker or Proxmox host) is shown as not applicable. A
setting the agent did not report at all shows as *unknown* and does not count against the score.

| Check | System | Severity | Title |
| --- | --- | --- | --- |
| `LNX-SSH-01` | Linux | high | SSH does not accept root passwords |
| `LNX-SSH-02` | Linux | medium | SSH password sign-in is off |
| `LNX-SSH-03` | Linux | high | SSH refuses empty passwords |
| `LNX-SSH-04` | Linux | low | SSH X11 forwarding is off |
| `LNX-SSH-05` | Linux | low | SSH allows at most 4 sign-in attempts per connection |
| `LNX-SSH-06` | Linux | medium | SSH offers no weak ciphers, MACs or key exchange |
| `LNX-SSH-07` | Linux | low | SSH host-based authentication is off |
| `LNX-KRN-01` | Linux | medium | Address space layout randomization is fully on |
| `LNX-KRN-02` | Linux | low | Programs that change privileges do not write core dumps |
| `LNX-KRN-03` | Linux | low | Kernel addresses are hidden from users |
| `LNX-KRN-04` | Linux | low | Kernel log is limited to administrators |
| `LNX-KRN-05` | Linux | medium | Hard link and symbolic link protection is on |
| `LNX-KRN-06` | Linux | medium | Mandatory access control (AppArmor or SELinux) is on |
| `LNX-NET-01` | Linux | medium | ICMP redirects are not accepted |
| `LNX-NET-02` | Linux | medium | Source-routed packets are refused |
| `LNX-NET-03` | Linux | low | TCP SYN cookies are on |
| `LNX-NET-04` | Linux | low | Packet forwarding is off on hosts that are not routers |
| `LNX-NET-05` | Linux | low | ICMP redirects are not sent by hosts that are not routers |
| `LNX-FS-01` | Linux | high | /etc/shadow is readable only by root and the shadow group |
| `LNX-FS-02` | Linux | high | /etc/passwd and /etc/group can be changed only by root |
| `LNX-FS-03` | Linux | medium | sshd_config can be changed only by root |
| `LNX-FS-04` | Linux | medium | /dev/shm does not allow devices, setuid or programs |
| `LNX-FS-05` | Linux | low | /tmp is a separate mount without devices or setuid |
| `LNX-MOD-01` | Linux | low | Rarely used file systems are not loaded |
| `LNX-MOD-02` | Linux | low | Rarely used network protocols are not loaded |
| `LNX-ACC-01` | Linux | high | No account has an empty password |
| `LNX-ACC-02` | Linux | medium | Passwords are stored with a strong hash |
| `LNX-ACC-03` | Linux | low | New files are not readable by everyone (umask 027) |
| `LNX-SVC-01` | Linux | medium | No plain-text remote access or file transfer servers run |
| `LNX-SVC-02` | Linux | low | Printer and network discovery services are not running |
| `LNX-LOG-01` | Linux | low | The audit daemon is running |
| `LNX-TIME-01` | Linux | low | Time synchronization is running |
| `WIN-SMB-01` | Windows | high | SMBv1 server is off |
| `WIN-SMB-02` | Windows | medium | SMBv1 client is off |
| `WIN-SMB-03` | Windows | medium | The SMB server requires signing |
| `WIN-SMB-04` | Windows | low | The SMB client requires signing |
| `WIN-AUTH-01` | Windows | high | WDigest does not keep passwords in memory |
| `WIN-AUTH-02` | Windows | medium | LSA protection is on |
| `WIN-AUTH-03` | Windows | medium | Only NTLMv2 is used, LM and NTLMv1 are refused |
| `WIN-AUTH-04` | Windows | high | LM password hashes are not stored |
| `WIN-AUTH-05` | Windows | medium | Anonymous users cannot list accounts and shares |
| `WIN-AUTH-06` | Windows | high | The Guest account is disabled |
| `WIN-AUTH-07` | Windows | medium | Passwords are at least 14 characters |
| `WIN-AUTH-08` | Windows | medium | Accounts lock after repeated wrong passwords |
| `WIN-UAC-01` | Windows | high | User Account Control is on |
| `WIN-UAC-02` | Windows | low | Administrators confirm elevation on the secure desktop |
| `WIN-NET-01` | Windows | medium | LLMNR name resolution is off |
| `WIN-RDP-01` | Windows | high | Remote Desktop requires Network Level Authentication |
| `WIN-CRY-01` | Windows | medium | WinRM refuses unencrypted traffic and Basic authentication |
| `WIN-CRY-02` | Windows | low | SSL 3.0, TLS 1.0 and TLS 1.1 are turned off for the server |
| `WIN-AUTO-01` | Windows | low | AutoRun is off for every drive |
| `WIN-PS-01` | Windows | medium | Windows PowerShell 2.0 is removed |
| `WIN-LOG-01` | Windows | low | PowerShell script block logging is on |
| `WIN-SVC-01` | Windows | low | Remote Registry is not running |
| `WIN-SVC-02` | Windows | low | Legacy discovery and file transfer services are not running |
| `WIN-SVC-03` | Windows | low | Print Spooler is off on devices that do not print |
| `WIN-MAL-01` | Windows | high | Microsoft Defender is not turned off by policy |

- **Score**: checks passed out of checks that passed or failed, per device and on average.
- **Turn a check off** if it does not fit your environment; it is then not evaluated anywhere.
- **Accept** a failing check on one device or every device, with a reason and 30 to 365 days. It counts as accepted
  until then, and comes back as failing afterwards.
- **Drift**: when a check that passed on a device starts failing, one alert goes to the notification channels
  (critical when the check is high severity). The Drift view lists the last 30 days. Drift alerts can be turned off.

Read-only users see everything but cannot change these settings. Every change is written to the activity log.

## CVE detection templates

For some CVEs the installed version is not the whole story: the vulnerable service may not be running, or the vendor's
mitigation may be in place. On the **Vulnerabilities** page these findings show **Exposed**, **Mitigated**, **Not
exposed now** or **Unknown**, from the same settings. A mitigated finding stays listed and keeps its fix-by date, but
sends no alert. Updating is still the fix.

| CVEs | System | Exposed when / mitigated when |
| --- | --- | --- |
| CVE-2024-6387 | Linux | sshd accepts connections from the network / LoginGraceTime is 0 (the published mitigation) |
| CVE-2023-48795 | Linux | sshd accepts connections from the network / ChaCha20-Poly1305 and CBC with EtM MACs are turned off |
| CVE-2024-47176, CVE-2024-47076, CVE-2024-47175, CVE-2024-47177 | Linux | cups-browsed is running / cups-browsed is stopped and disabled (the published mitigation) |
| CVE-2021-34527, CVE-2021-1675 | Windows | The Print Spooler service is running / The Print Spooler service is disabled |
| CVE-2020-0796 | Windows | The SMB server is running / SMBv3 compression is turned off on the server (the published workaround) |
| CVE-2024-38063 | Windows | IPv6 is enabled on a network adapter / IPv6 is turned off (the published mitigation) |
| CVE-2024-38077, CVE-2024-38074, CVE-2024-38076 | Windows | The Remote Desktop Licensing service is running / The Remote Desktop Licensing service is disabled |

## Compliance view

The **Compliance** view groups the evidence HyperX RMM has under four frameworks: CIS Controls v8, NIST CSF 2.0,
ISO/IEC 27001:2022 Annex A and Cyber Essentials. Evidence comes from the configuration checks, the Security posture
page (antivirus, firewall, disk encryption, administrators, automatic updates) and Vulnerability Intelligence (no
critical or high vulnerability with a fix left open for more than 14 days, the Cyber Essentials patching rule).

Each control is **met** (all evidence passes), **partly met**, **not met** or **no data** (HyperX RMM does not measure
it: keep that evidence elsewhere). The mapping is indicative, to help prepare for an assessment; it is not a
certification and does not replace an assessor.

![The compliance view for CIS Controls v8 with evidence per control](assets/screenshot-compliance.png)

## Files

| Path | Contents |
| --- | --- |
| `/etc/hyperx-rmm/integrations/config-checks.json` | Checks turned off, accepted failures, drift alerts on or off (root only, 0600) |
| `/var/lib/hyperx-rmm/ops/checks.json` | The page's view, written by the Sentinel collector |
| `/var/lib/hyperx-rmm/ops/checks-state.json` | Last result of each check per device, and the drift log |
