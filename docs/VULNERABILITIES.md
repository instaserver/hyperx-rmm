# Software inventory and Vulnerability Intelligence

HyperX RMM knows what software runs on every device, and with the vulnerability feeds turned on it tells you which
CVEs affect which devices, how urgent each one is and how to fix it. Nothing is ever changed on a device by this
feature: fixes are proposed, and an administrator approves and runs them in **Patch management**.

## Software inventory

Agents send their software inventory after every patch scan (every 6 hours):

| | Linux agent | Windows agent |
| --- | --- | --- |
| Software | Every installed `dpkg` package (name, version, architecture, source package and version), or `rpm` package | Programs from the Uninstall registry keys (64-bit and 32-bit), without updates and system components |
| Operating system | `/etc/os-release` (ID, version, codename), Proxmox product version, running kernel | Caption, build and update level (UBR), display version, edition, Server Core or not, architecture, installed updates (KB numbers) |
| Hardware | Vendor, model, serial, BIOS, CPU, threads, memory | Same, from WMI |

The receiver checks every field (lengths, characters, at most 8,000 packages or 4,000 programs, KB numbers only).
`hyperx-rmm-vuln.timer` collects the newest inventory of every enrolled agent every 15 minutes into
`/var/lib/hyperx-rmm/ops/inventory.db`.

**Protection › Software inventory** shows every device with its operating system level and hardware, the full
package or program list of a device (filter and CSV export), and a fleet-wide search: "where is 7-Zip installed?",
"which devices still have openssl 3.0.15?".

Agents send the inventory once they run the agent that ships with this feature. Devices with an older agent show
*Waiting* until they update, which they do on their own within a few minutes of the server update, and then send
the inventory after their next patch scan.

## Vulnerability Intelligence

Off until an administrator turns it on: **Integrations › Vulnerability feeds › Turn on**. The wizard explains what
is downloaded and lets you choose the feeds and when to send alerts. The settings are kept in
`/etc/hyperx-rmm/integrations/vulnerabilities.json` (root only).

### What leaves the server

Nothing about your devices. Every feed is downloaded whole from its public address and the comparison runs on the
HyperX RMM server. Device names, package lists and findings are never sent anywhere. The only exception is the
optional NVD feed, which looks up CVE numbers that have no score yet.

The server needs outbound HTTPS to the addresses below.

| Feed | Address | Used for | Refreshed |
| --- | --- | --- | --- |
| [OSV.dev](https://osv.dev) | `osv-vulnerabilities.storage.googleapis.com` | Debian, Ubuntu, Rocky Linux and AlmaLinux advisories with the fixed package version per release (about 90 MB for Debian, 150 MB per Ubuntu release) | Every 6 hours, only when changed |
| [Microsoft Security Response Center](https://msrc.microsoft.com/update-guide) | `api.msrc.microsoft.com` | The monthly security update documents (CVRF): CVE, product, fixed build and KB | Every 12 hours |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | `www.cisa.gov`, fallback `raw.githubusercontent.com/cisagov/kev-data` | CVEs known to be exploited, with CISA's due date | Every 3 hours |
| [FIRST EPSS](https://www.first.org/epss/) | `epss.empiricalsecurity.com` | Probability that a CVE is exploited in the next 30 days | Every 12 hours |
| [NVD](https://nvd.nist.gov) (optional, off by default) | `services.nvd.nist.gov` | CVSS score and description for CVEs that have neither | Cached 30 days; 5 requests per 30 seconds without an API key |

### How a device is checked

- **Linux:** each installed source package and version is compared with the distribution's own advisories using the
  distribution's version rules (`dpkg` or `rpm` ordering). Distributions backport fixes without changing the upstream
  version, so this avoids the false alarms a plain upstream-version check gives. CVEs the distribution marks as
  *unimportant* (Debian) or *negligible* (Ubuntu) are left out unless you turn that filter off.
- **Windows:** the device's build and update level (for example `10.0.20348.2966`) is compared with the fixed build
  Microsoft lists for each CVE and product. Any later cumulative update counts as fixed.
- Devices whose operating system no feed covers yet (for example Alpine or Arch Linux) are listed under
  *Devices not checked*, with the reason.

### Risk level

Each CVE gets one level, shown with the reasons:

1. **Critical** when it is known to be exploited (CISA KEV, or Microsoft marks it *Exploited: Yes*).
2. Otherwise the CVSS base score (9 and above critical, 7 high, 4 medium, below that low), or the vendor's rating
   when there is no score.
3. One step higher when EPSS is 10% or more.

### What you see

**Protection › Vulnerabilities**:

- Critical and high findings that have a fix, known exploited CVEs, devices affected, findings still waiting for a
  vendor fix, findings resolved in the last 30 days and the mean time to fix.
- Every CVE with its level, reasons, package, devices, CVSS, EPSS, CISA due date, references and the **proposed
  fix**: the fixed package version and the exact `apt-get` command for the affected packages, or the KB to install
  on Windows. *Review updates in Patch management* opens the updates waiting for approval, and *Patch* next to a
  device opens that device there. Filters for status, level, fix availability, device and known exploited only, and
  a CSV export.
- A finding is closed by itself when the next inventory no longer shows it (the device was patched), and moves to
  *Recently resolved*. A device that stops reporting keeps its open findings.

### Fix-by targets

Each finding that has a fix (or is known exploited) gets a **fix-by date**: the target for its level, counted from
when HyperX RMM first found it. The defaults are 7 days for critical, 30 for high, 90 for medium and 180 for low;
change them in step 3 of **Integrations › Vulnerability feeds**. For a CVE in the CISA KEV catalog, the CISA due
date is used when it is sooner. Findings past their date are marked **Overdue** and counted on the page. Nothing is
installed when a date passes.

### Accepted risks

When a vulnerability will not be fixed yet (the service is not exposed, a fix needs a maintenance window), an
administrator can press **Accept risk** on one device, or **Accept risk on every device**, give the reason and choose
30, 90, 180 or 365 days. Until that date the finding stays listed (filter *Accepted risk*) but does not count as
open, has no fix-by date and sends no alerts. The **Accepted risks** table shows who accepted what, why and until
when; *Remove acceptance* ends it early. When the date passes, the finding is open again and alerts as usual.
Read-only users can see accepted risks but not record them. Every change is written to the activity log.

### Alerts

New findings at or above the alert level you chose go to the channels under **Administration › Notifications**, in
one message per check: each CVE, its level and reasons, the devices and the proposed fix. A finding alerts once, and
once more if it later becomes known exploited. Findings without a vendor fix are listed on the page but alert only
when they are known to be exploited.

Once a day, if any finding is past its fix-by date, one reminder lists the overdue findings with their proposed fix.
Accepted risks are left out of every alert.

### Commands

```
hyperx-rmm-vuln run       # collect the inventory and check now (as the timer does)
hyperx-rmm-vuln status    # the state of each feed at the last check
journalctl -u hyperx-rmm-vuln.service
```

### Files

| Path | Contents |
| --- | --- |
| `/etc/hyperx-rmm/integrations/vulnerabilities.json` | Settings (root only, 0600), including the optional NVD API key |
| `/etc/hyperx-rmm/integrations/vulnerability-exceptions.json` | Accepted risks (root only, 0600) |
| `/var/lib/hyperx-rmm/vuln/feeds/` | Downloaded feeds and their cache headers |
| `/var/lib/hyperx-rmm/vuln/osv.db` | Index of the distribution advisories for the releases in use |
| `/var/lib/hyperx-rmm/vuln/vuln.db` | Findings with first seen, last seen and resolved times |
| `/var/lib/hyperx-rmm/ops/inventory.db`, `inventory.json` | Software inventory for the dashboard |
| `/var/lib/hyperx-rmm/ops/vulnerabilities.json` | The dashboard's view of the last check |

### Attribution

Vulnerability data from OSV.dev, the Microsoft Security Response Center, the CISA Known Exploited Vulnerabilities
catalog and FIRST EPSS (first.org/epss). This product uses the NVD API but is not endorsed or certified by the NVD.
The same text is shown on the Vulnerabilities page and in the wizard.
