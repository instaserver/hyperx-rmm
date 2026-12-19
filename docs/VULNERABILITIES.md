# Software inventory and Vulnerability Intelligence

HyperX RMM knows what software runs on every device, and with the vulnerability feeds turned on it tells you which
CVEs affect which devices, how urgent each one is and how to fix it. Nothing is ever changed on a device by this
feature: fixes are proposed, and an administrator approves and runs them in **Patch management**.

![The Vulnerabilities page: critical and known-exploited CVEs ranked first](assets/screenshot-vulnerabilities.png)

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

**Security › Software inventory** shows every device with its operating system level and hardware, the full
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
optional NVD feed, which looks up CVE numbers that have no score yet. A server without internet access can use
[signed offline bundles](#offline-sites-signed-feed-bundles) instead.

The server needs outbound HTTPS to the addresses below.

| Feed | Address | Used for | Refreshed |
| --- | --- | --- | --- |
| [OSV.dev](https://osv.dev) | `osv-vulnerabilities.storage.googleapis.com` | Debian, Ubuntu, Red Hat Enterprise Linux, Rocky Linux, AlmaLinux, SUSE Linux Enterprise and openSUSE advisories with the fixed package version per release (about 90 MB for Debian, 150 MB per Ubuntu release, 30 MB for Red Hat, 80 MB for SUSE and openSUSE together) | Every 6 hours, only when changed |
| [Microsoft Security Response Center](https://msrc.microsoft.com/update-guide) | `api.msrc.microsoft.com` | The monthly security update documents (CVRF): CVE, product, fixed build and KB | Every 12 hours |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | `www.cisa.gov`, fallback `raw.githubusercontent.com/cisagov/kev-data` | CVEs known to be exploited, with CISA's due date | Every 3 hours |
| [FIRST EPSS](https://www.first.org/epss/) | `epss.empiricalsecurity.com` | Probability that a CVE is exploited in the next 30 days | Every 12 hours |
| [NVD](https://nvd.nist.gov) (optional, off by default) | `services.nvd.nist.gov` | CVSS score and description for CVEs that have neither | Cached 30 days; 5 requests per 30 seconds without an API key |
| [Proxmox security advisories](https://forum.proxmox.com/threads/general-faq-about-proxmox-security-announcements.149328/) | `forum.proxmox.com` | The official Proxmox VE and Proxmox Backup Server advisories (PSA-…): packages, fixed versions per release, CVEs. Read only when a device reports a Proxmox product | Every 12 hours; the first time every page of the two advisory threads, then the last two pages |
| [Synology Product Security Advisories](https://www.synology.com/security/advisory) | `www.synology.com` | The advisory list (RSS) and each advisory's *Affected Products* table. Read only when a NAS is added under Integrations › Synology | Every 12 hours; at most 25 new or changed advisory pages per check, so the first fill takes a few checks |

OSV.dev also provides the Alpine advisories (`Alpine/all.zip`, about 10 MB) when a container image is based on
Alpine.

### How a device is checked

- **Linux:** each installed source package and version is compared with the distribution's own advisories using the
  distribution's version rules (`dpkg` or `rpm` ordering). Distributions backport fixes without changing the upstream
  version, so this avoids the false alarms a plain upstream-version check gives. CVEs the distribution marks as
  *unimportant* (Debian) or *negligible* (Ubuntu) are left out unless you turn that filter off.
- **Windows:** the device's build and update level (for example `10.0.20348.2966`) is compared with the fixed build
  Microsoft lists for each CVE and product. Any later cumulative update counts as fixed.
- **Proxmox VE and Proxmox Backup Server:** the host's Debian packages are checked with OSV.dev as above. On top of
  that, every package named in a Proxmox advisory (`pve-manager`, `pve-qemu-kvm`, `proxmox-backup-server`,
  `corosync` and so on) is compared with the advisory's fixed version, using the fix for the host's release when the
  advisory lists one per release ("PVE 8.x", "PVE 9.x"). An advisory without CVE numbers shows under its PSA number.
- **Synology NAS** (Integrations › Synology): the DSM version the integration reads every 5 minutes (for example
  `DSM 7.2.2-72806 Update 3`) is compared with the *Affected Products* row for that DSM release. A row that says
  *Not affected* is skipped; *Ongoing* or *Pending* means affected with no fix yet. Only DSM itself is checked, not
  the packages installed on the NAS.
- **Container images** on Docker hosts: see below.
- Devices whose operating system no feed covers yet (for example Arch Linux) are listed under *Devices not checked*,
  with the reason.

### When a feed stops updating

Each feed's last good read is kept across checks and shown under **Integrations › Vulnerability feeds** and as a
tooltip on the feed pills of **Security › Vulnerabilities**. A feed that has not read successfully for a day is marked
out of date, and one warning goes to the notification channels naming the feed, its error and its last good read. No
more warnings follow until the feed has read again. Until then, new CVEs from that feed are not found and fixed ones are
not closed.

## Container images on Docker hosts

With **Container images on Docker hosts** on (step 2 of the wizard, on by default) and at least one host under
Integrations › Docker hosts, HyperX RMM reads the operating system packages inside the images that the containers
on that host use, and checks them with OSV.dev like a Linux device.

- **How an image is read.** Through the Script Library's audited path (root SSH with the managed trust), the same as
  the Docker host check: no Docker API port is opened and nothing is installed on the device. For each image not read
  before, the scan creates a stopped container from it (`docker create --network none`, never started), copies out
  `/etc/os-release` and the package database (`docker cp`), and removes the container with its anonymous volumes
  (`docker rm -v`). Running containers are not touched, and no image is pulled, built or changed. Each scan shows up in
  the Script Library run history as *Vulnerability Intelligence: read container images*.
- **How often.** Every 6 hours per Docker host, and sooner when images were left for the next scan. An image never
  changes under one image id, so each image is read once; a pulled or rebuilt image has a new id and is read at the
  next scan. `hyperx-rmm-vuln images` reads every Docker host now.
- **What is covered.** Debian and Ubuntu images (including distroless images), and Alpine images. Images with an rpm
  database (Rocky Linux, AlmaLinux, Red Hat UBI and so on) and images without a package database (`scratch`, static
  binaries) are listed with the reason. Packages installed outside the package manager (a `pip`, `npm` or Go binary
  copied into the image) are not seen.
- **What you see.** The Vulnerabilities page lists image findings on the Docker host as *package in image* (for
  example `openssl in nginx:1.27-alpine`), with the containers that use the image. **Container images** on the same
  page lists every image, whether it was checked and why not.
- **Proposed fix.** Use a newer image (a new tag, or rebuild yours on an updated base image) and recreate the
  containers. HyperX RMM never pulls images or restarts containers on its own; the next scan after the new image is
  in use closes the finding.

## Offline sites: signed feed bundles

A HyperX RMM server without internet access can still check for vulnerabilities. Turn on **Offline mode** in step 2
of **Integrations › Vulnerability feeds**: the server then downloads nothing (the NVD lookup is off), and the feeds come
from a bundle that you make on a computer with internet access and copy over (USB drive, file transfer).

A bundle holds the feed files the server needs and a manifest with the SHA-256 of every file, signed with an
Ed25519 key that you create. The offline server trusts that one public key. An import checks the signature, every
file's size and checksum, refuses files the manifest does not list, links and unsafe names, and refuses a bundle
older than the one already imported. Only then are the files used. The request file and the bundle hold no device
names, package lists or findings: only the list of operating system releases in use (for example `Debian:12`,
`Alpine:v3.20`) and which feeds are on.

**1. On the offline HyperX RMM server**, write down what the bundle must hold:

```
sudo hyperx-rmm-vuln bundle request > request.json
```

**2. On a computer with internet access** (any Linux or macOS computer with `git`, `python3` and `openssl` 3), copy
`request.json` over and run:

```
git clone --depth 1 https://github.com/instaserver/hyperx-rmm.git
python3 hyperx-rmm/src/ops/vuln/hxvuln.py bundle create --request request.json --out feeds.hxvuln --key signing.key
```

The first run creates `signing.key` (keep it private) and `signing.pub`, and prints the key's fingerprint. Later runs
reuse the key. Without a request file, name the releases yourself: `--ecosystem Debian:12 --ecosystem
'Ubuntu:24.04:LTS'`. A bundle for Debian and one Ubuntu release is about 250 MB.

**3. Back on the offline server**, trust the key once, then import each new bundle:

```
sudo hyperx-rmm-vuln bundle trust signing.pub       # once; compare the fingerprint it prints
sudo hyperx-rmm-vuln bundle import feeds.hxvuln
sudo hyperx-rmm-vuln run
sudo hyperx-rmm-vuln bundle status
```

Make a new bundle as often as you want the findings to be current (weekly is a good start). The Vulnerabilities page
shows the date of the bundle in use. Signed bundles also work on a server that is online: the next online download
simply replaces the imported files, unless offline mode is on.

### Risk level

Each CVE gets one level, shown with the reasons:

1. **Critical** when it is known to be exploited (CISA KEV, or Microsoft marks it *Exploited: Yes*).
2. Otherwise the CVSS base score (9 and above critical, 7 high, 4 medium, below that low), or the vendor's rating
   when there is no score.
3. One step higher when EPSS is 10% or more.

### What you see

**Security › Vulnerabilities**:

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

### Devices by risk

**Security › Vulnerabilities** opens with **Devices by risk**: every device with open findings, ranked by a risk
score from 0 to 100, so you know which machine to patch first. Each open finding counts by its level (critical 10,
high 5, medium 2, low 0.5). The weight doubles when the CVE is known to be exploited (CISA KEV or Microsoft), goes up
by half when a configuration check shows the device is exposed (and halves when it shows a mitigation), and goes up by
half again when the finding is past its fix-by date. The sum becomes the score, which rises quickly for the first
findings and then flattens out, so a device with three exploited critical findings ranks above one with dozens of
medium ones. Scores of 70 or more are critical, 40 or more high, 15 or more medium and anything above 0 low.
Accepted risks are left out.

The table shows the reasons (known exploited, exposed, overdue, critical and high counts) and how many findings
already have a fix. **Show findings** filters the vulnerability list to that device; **Export CSV** downloads the
whole ranking. The device page shows the same score and its rank, and the Vulnerabilities report lists the 50
highest-risk devices in its scope.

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
hyperx-rmm-vuln images    # the same, and read the container images on every Docker host now
hyperx-rmm-vuln status    # the state of each feed at the last check
hyperx-rmm-vuln bundle help   # offline feed bundles
journalctl -u hyperx-rmm-vuln.service
```

### Files

| Path | Contents |
| --- | --- |
| `/etc/hyperx-rmm/integrations/vulnerabilities.json` | Settings (root only, 0600), including the optional NVD API key |
| `/etc/hyperx-rmm/integrations/vulnerability-exceptions.json` | Accepted risks (root only, 0600) |
| `/var/lib/hyperx-rmm/vuln/feeds/` | Downloaded feeds and their cache headers |
| `/var/lib/hyperx-rmm/vuln/osv.db` | Index of the distribution advisories for the releases in use |
| `/var/lib/hyperx-rmm/vuln/feeds/proxmox/`, `feeds/synology/` | Proxmox and Synology advisories, parsed |
| `/var/lib/hyperx-rmm/vuln/containers.json` | Containers on each Docker host and the packages of each image read |
| `/var/lib/hyperx-rmm/vuln/feeds/bundle.json` | The imported offline bundle: created, imported, key fingerprint |
| `/etc/hyperx-rmm/integrations/vulnerability-bundle.pub` | The trusted bundle signing key (public key only) |
| `/var/lib/hyperx-rmm/ops/synology-systems.json` | Model and DSM version of each NAS from the last read |
| `/var/lib/hyperx-rmm/vuln/vuln.db` | Findings with first seen, last seen and resolved times |
| `/var/lib/hyperx-rmm/ops/inventory.db`, `inventory.json` | Software inventory for the dashboard |
| `/var/lib/hyperx-rmm/ops/vulnerabilities.json` | The dashboard's view of the last check |

### Attribution

Vulnerability data from OSV.dev, the Microsoft Security Response Center, the CISA Known Exploited Vulnerabilities
catalog, FIRST EPSS (first.org/epss), the Proxmox security advisories (forum.proxmox.com) and Synology Product Security
Advisories (synology.com). This product uses the NVD API but is not endorsed or certified by the NVD. The same text is
shown on the Vulnerabilities page and in the wizard.

Each feed is used under its provider's terms: downloaded from the provider's public address with a `User-Agent` that
names HyperX RMM, refreshed no more often than the table above, with conditional requests so unchanged files are not
sent again. The Proxmox and Synology pages are read at most every 12 hours and a few pages at a time. An offline bundle
is made by you, for your own servers, from the same public sources, and carries the attribution above; it is not a
redistribution of the feeds.
