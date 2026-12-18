# HyperX Anti-Virus

HyperX Anti-Virus is malware protection built into the HyperX RMM agent for Windows and Linux. It is not an
integration with another product: the engine runs inside the agent, takes its policy and signatures from your
HyperX RMM server, and reports what it finds there. It does what an endpoint protection platform does:

- **Real-time file checks.** New and changed files in watched folders are checked within a second against known-bad
  SHA-256 hashes and content rules. On Linux the engine can also **block a known-bad program before it starts**
  (fanotify).
- **Process and behaviour rules.** Every new process is checked: its program file against the signatures, its
  command line against behaviour rules (shadow copies deleted, LSASS dumped, PowerShell download cradles, reverse
  shells, coin miners and more, each with its MITRE ATT&CK technique). A rule can end the process.
- **Ransomware canaries.** Hidden decoy documents in the watched folders. Nothing legitimate touches them; when one
  changes, the engine raises a critical detection and, if the policy says so, isolates the device.
- **Quarantine.** A detected file is moved into a quarantine on the device, encoded so it cannot run or be picked up by
  other scanners (the encoding keeps files inert; it is not secret-keeping encryption). It can be
  restored (and is then allowed on that device) or deleted for good.
- **Network isolation.** A compromised device can be cut off from everything except this HyperX RMM server (and DNS
  and DHCP), so you can still investigate and release it. Linux uses an nftables table, Windows the Windows Firewall.
- **Scans.** Quick scans (running programs, startup locations and the places malware lands) and full scans (every
  local file, at low priority), on demand or on a schedule.
- **Detections to work.** Every detection arrives on **Security › HyperX Anti-Virus** with the file, hash, process,
  command line, user and what the engine did, gets a state (new, in progress, resolved, false positive) and a history,
  and goes out as a notification and the `av.detection` webhook.

## Where to find it

- **Security › HyperX Anti-Virus** (`#antivirus`): *Detections*, *Devices* (protection state, scan, isolate,
  release), *Policy*, and *Signatures* (rules, blocked hashes, allowed files, hash feeds, and the EICAR test).
- **Device page › Security tab › HyperX Anti-Virus**: the engine state of one device, its detections and quarantine,
  and the response buttons.

## Turning it on

Nothing runs on any device until an Administrator (or a role with *Manage HyperX Anti-Virus*) turns it on: on
**Security › HyperX Anti-Virus › Policy**, **Edit policy**, tick **Protection on** and save. Covered devices start the
engine within five minutes of their next check-in.

| Setting | Default | What it does |
| --- | --- | --- |
| Protection on | Off | Runs the engine on covered devices. Off: agents stop the engine |
| Platforms, device groups | Windows and Linux, every device | Which devices are covered; use a [device group](GROUPS.md) for a pilot first |
| Real-time file checks | On | Watches the folders below |
| Block known-bad programs before they start | On | Linux only (fanotify). A program whose hash is known bad is refused before it runs. If the check ever takes more than five seconds the program is allowed, so the engine never hangs a server |
| Behaviour rules / end processes | On / On | Checks every new process's command line; rules marked *end the process* stop it |
| Quarantine found files at once | On | Off: detections are reported and nothing is moved |
| Ransomware canary files | On | Places hidden decoy documents in the watched folders |
| Isolate a device when a canary is changed | Off | Isolates the device automatically. It keeps only its connection to this server |
| Scheduled scan | Weekly, Sunday 02:00, quick | Off, daily or weekly; quick or full |
| Largest file checked | 64 MB | Bigger files are skipped by content rules (their hash is still checked during scans) |
| Folders watched | Linux `/home`, `/root`, `/tmp`; Windows `C:\Users`, `C:\ProgramData`, `C:\Windows\Temp` | Real-time watching; add web roots such as `/var/www` |
| Excluded paths, excluded programs | none | Never checked; use for backup software and databases that rewrite big files |
| Also allowed while isolated | none | Extra addresses or networks an isolated device may still reach, such as a jump host. Add your server's address here if agents reach it through an address the device cannot resolve |
| Fail-safe release | 240 minutes | An isolated device that has not reached this server for this long releases itself, so a mistake never locks a server out for good. Keep it longer than your server's longest planned downtime. 0: never |
| Notify for | Medium and above | Detections at this severity and above go to the [notification channels](NOTIFICATIONS.md) (at most 20 an hour) |
| Keep closed detections | 180 days | Resolved and false-positive detections older than this are deleted |
| Feed hashes sent to devices | 50,000 | The newest feed hashes that go to every device |

## Signatures

Devices fetch one signature bundle from the server: the hashes, the allow list and every enabled rule. It changes
when you change something, and devices pick it up within five minutes (**Fetch signatures now** on a device card
sends it at once).

- **Built-in rules** cover the EICAR test file, PHP, JSP and ASP.NET web shells, Mimikatz, XMRig, Meterpreter,
  ransom notes, reverse-shell scripts, PowerShell download cradles, LD_PRELOAD rootkits, and 18 behaviour rules.
  Each can be turned off except the EICAR rule.
- **Custom rules.** A *file content* rule is a set of text or hex strings (text can ignore case or be UTF-16), how
  many must match, and optionally the file endings and largest size. A *behaviour* rule is a regular expression on
  the command line of new processes, for Windows or for Linux, with an ATT&CK technique and whether to end the
  process.
- **Blocked files.** SHA-256 hashes you add by hand (up to 500 at a time).
- **Allowed files.** A file whose SHA-256 is allowed is never detected by hash or content rule, on any device.
  Marking a detection a false positive can allow its file in one step.
- **Hash feeds** (Administrators). Lists of known-bad SHA-256 hashes the server downloads over HTTPS on a schedule:
  one hash per line, or CSV with the hash in the first column, plain or zipped. Only the first column counts, a web
  page or JSON is refused, redirects are refused (they could carry the API key elsewhere), and a refresh that would drop
  more than 60% of a feed's hashes is refused until someone checks the feed. The abuse.ch MalwareBazaar exports
  are a good free start. A feed can send an API key in a header; the key is kept in `/etc/hyperx-rmm/av/feeds.json`
  (mode 0600) and is never shown again.

### Test it

On **Signatures › Test the protection**, copy the EICAR line, the industry-standard harmless test file, and save it as
a file in a watched folder on a protected device. A detection appears within a minute and, with quarantine on, the
file is gone.

### What the engine never touches

A wrong hash or rule must not take down a fleet, so some files are only ever reported, never blocked, ended, quarantined
or deleted automatically:

- **Linux:** files in system folders (`/usr`, `/bin`, `/sbin`, `/lib*`, `/etc`, `/boot`), the agent's own files, and
  the programs the system and remote access need (Python, the shells, `sshd`, `systemd`, `sudo`, the package tools).
  System services (`systemd`, `sshd`, `cron`, `dbus` and others) and the agent's own processes are never ended.
- **Windows:** files under `C:\Windows` and `C:\Program Files` are never moved automatically; the agent's files,
  PowerShell, OpenSSH and core Windows programs are never moved or deleted, and Windows system processes and the agent's
  own PowerShell are never ended.

A match on one of these is a detection with *Alert only*, for a person to look at.

Custom rules are checked before they are saved: a behaviour rule that matches ordinary command lines (a shell, `sshd`,
`svchost`, the agent itself and others) or nests repetition such as `(a+)+` is refused, and so is a content rule that
matches ordinary programs, scripts or pages.

Quarantine, delete and restore work through folder handles that do not follow links (Linux) or through file handles
whose real location is checked (Windows). If someone swaps a folder in the path for a symbolic link or junction, the
action is refused rather than carried out somewhere else.

## Responding

Every response is a signed HyperX Command ticket for that device's agent, the same as every other device action. The
browser names a device and a detection, never a path or a process: the agent looks the detection up in its own
records, checks the ticket's signature, and refuses anything else.

| Button | Where | What happens on the device |
| --- | --- | --- |
| Quick scan / Full scan | Devices, device card | A scan starts at low priority; its result shows on the device card |
| Quarantine / Restore / Delete file | Detection | The file is moved into quarantine, put back (and allowed on that device), or deleted for good |
| End process | Detection | Ends the process, only if it is still the same one (its start time is checked) |
| Isolate / Release | Devices, device card | Cuts the device off from everything but this server, or gives its network back |
| Ask the device now, Fetch signatures now | Device card | The live engine state; the newest policy and signatures |

Isolation is never sent to a protected infrastructure host (**Settings**), or to a Proxmox VE host.

### Releasing a device on its console

If an isolated device cannot reach the server (or you are standing at it), release it locally as root or an
administrator:

```bash
sudo python3 /opt/hyperx-agent/agent.py avrelease
```

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\HyperXAgent\agent.ps1" -Mode avrelease
```

## Permissions

| Permission | Kind | Allows |
| --- | --- | --- |
| HyperX Anti-Virus | device | See detections, quarantine and device protection; ask a device for its live state |
| Anti-Virus response | device, can need four-eyes approval | Scans, quarantine, restore, delete, end a process, isolate and release, work detections |
| Manage HyperX Anti-Virus | server, can need four-eyes approval | Policy, custom rules, blocked hashes, the allow list. Only Administrators save a behaviour rule that ends processes |
| Administrator | | Hash feeds (they can carry API keys) |

Every change is written to the [audit log](AUDIT.md).

## How it works

- **Agent, Linux.** A separate service, `hxagent-av.service`, runs the engine: inotify for the watched folders,
  fanotify for exec blocking, the kernel process connector for new processes (with a `/proc` poll where the kernel
  does not offer it), and nftables for isolation. Scans run as `nice`/`ionice` idle-class child processes. The
  engine restarts itself when the agent updates.
- **Agent, Windows.** A scheduled task, *HyperX Anti-Virus*, runs the engine as SYSTEM at startup (and starts it again
  within a minute if it stops): a FileSystemWatcher for the watched folders, WMI process-start events, a small
  compiled helper for hashing, rule matching and the quarantine, and Windows Firewall rules for isolation.
- **Server.** The agent sends reports to the sentinel receiver like every other report. A root timer,
  `hyperx-rmm-av.timer`, takes them every 30 seconds into `/var/lib/hyperx-rmm/av/av.sqlite3`, sends notifications
  and webhooks, refreshes the hash feeds and publishes the policy and signatures for each device. `hxav status`,
  `hxav detections` and `hxav feeds` show the same on the server's shell.

## Limits

- **Macs are not covered.** The engine runs in the Windows and Linux agents, from the first release that includes HyperX Anti-Virus; agents update by themselves.
- **Windows cannot block a program before it starts** without a kernel driver; a known-bad program is ended and
  quarantined as soon as its start is seen. Process events come from WMI about once a second, so a process that
  lives for less than that can be missed by behaviour rules (its file is still checked when it is written).
- **Signatures are hashes, content strings and command-line rules,** not machine-learning models or a cloud
  reputation service. Keep Microsoft Defender (or your existing product) on Windows; HyperX Anti-Virus runs beside
  it. [Security posture](POSTURE.md) still reports Defender's state.
- **Isolation still allows DNS** to the device's resolvers, so name resolution keeps working for the agent. As in
  most commercial products, that leaves room for DNS tunnelling.
- **A restored file is trusted on that device** (its SHA-256 is allowed there), even if a feed lists it later.
- **Isolation on Windows** uses local firewall rules. A Group Policy that ignores local firewall rules stops it; the
  engine checks the rules are active and reports an isolation error if they are not.
