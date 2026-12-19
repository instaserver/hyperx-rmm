# Script Library

Saved PowerShell and Bash scripts with typed parameters and a version history, run on one device or up to 100 at
once, with the results of every device gathered in one place. It is in **Automation › Script Library**.

- Windows scripts run as `NT AUTHORITY\SYSTEM` through the HyperX agent (PowerShell must be on for the device).
- Linux scripts run as root over the managed SSH trust, or through the HyperX agent (1.9.0 or later) on a device that
  refuses root SSH logins. The script reaches bash through a pipe there, never a file.
- macOS scripts (Bash) run as root through the HyperX agent's command channel ([macOS](MACOS.md)). macOS has bash
  3.2 and BSD tools, and `PATH` is `/usr/bin:/bin:/usr/sbin:/sbin`; a script meant for both Linux and macOS can
  branch on `uname -s`.
- Nothing extra is installed on devices, and no new port is opened.
- Every run is written to the remote session audit and kept, with its script, parameters and output, in the run
  history (the newest 500 runs, up to 180 days).

## Scripts

**New** opens an empty script. Give it a name, a language, an optional description and category, and the script.
The category groups the list on the left (for example *Disk*, *Services*, *Security*).

Scripts can read the device's [custom fields](GROUPS.md#custom-fields-in-scripts) and its client's fields as
`HX_FIELD_<key>` and `HX_CLIENT_FIELD_<key>`, and set fields marked *Scripts may write* by printing
`HX_FIELD <key>=<value>`.

Scripts that need a secret (a password or API key) read it from the [vault](VAULT.md) as `$HX_SECRET_NAME` (Bash) or
`$env:HX_SECRET_NAME` (PowerShell). Only an Administrator can save, or restore, a script that does.

## Parameters

A script can declare up to 20 parameters. Each one has a name, a type, an optional label and help text, an optional
default, and **Required** if a run must give a value.

| Type | Value | Bash | PowerShell |
| --- | --- | --- | --- |
| Text | one line, up to 1024 characters | `$Name` | `$Name` (string) |
| Long text | several lines, up to 8 KB | `$Name` | `$Name` (string) |
| Number | a whole number, optionally between a minimum and a maximum | `$Count` | `$Count` (`[int]`) |
| Yes / no | true or false | `$Force` is `true` or `false` | `$Force` is `$true` or `$false` |
| Choice | one of a fixed list | `$Mode` | `$Mode` (string) |

When the script runs, each value is checked against its definition and set as a variable **in front of the script
as written**. A value is always data: Bash values are single-quoted and PowerShell text travels Base64-encoded, so
nothing in a value can run as code. Quote variables in Bash (`"$Name"`) as you always would.

```bash
# Parameters: ServiceName (Text, required), WaitSeconds (Number, default 3)
systemctl restart -- "$ServiceName"
sleep "$WaitSeconds"
systemctl is-active -- "$ServiceName"
```

```powershell
# Parameters: ServiceName (Text, required), WaitSeconds (Number, default 30)
$svc = Get-Service -Name $ServiceName
Restart-Service -InputObject $svc -Force
$svc.WaitForStatus('Running', [TimeSpan]::FromSeconds($WaitSeconds))
```

A PowerShell script that starts with `param(...)` keeps working: it runs as a script block after the variables.
Do not declare a Script Library parameter again in `param(...)`, or the script's own default replaces the value.

Names start with a letter and use letters and digits (up to 32). Names that PowerShell or Bash use themselves
(`Host`, `Error`, `PATH`, `HOME` and so on) and names starting with `hx` are refused. A parameter is never a secret:
a value that mentions `HX_SECRET_` is refused, so a run can never reach a secret the script does not read itself.

The Run panel shows one field per parameter of the version that will run. Patch Center's patching actions run a
saved script with its default values, so give every required parameter a default before using a script there.

## Versions

Every **Save** that changes the script (its text, parameters, name, description, language or category) makes a new
version. Saving without a change does not. Add a **Change note** to say what changed; it is kept with the version.

**Versions** lists every version with who saved it, when, the note and how many runs used it. For each one:

- **View and compare** shows the script, or the line-by-line changes against any other version, plus changed
  parameters and settings.
- **Restore** saves that version again as the newest one. Nothing is lost: the versions in between stay.
- In the Run panel, **Version** runs an older version (with its own parameters) without restoring it.

The newest 100 versions of each script are kept. Each run records the version it ran, and the run history keeps
the exact script text that ran.

## Running on many devices

Choose devices one by one, a host group, or **All Windows** / **All Linux** / **All macOS**, fill in the parameters, pick a time
limit (1 to 60 minutes) and **Run**. Five devices of a run work at once (ten across all runs). Devices that are
offline, busy with another run or of the other platform are skipped with the reason.

The run opens in **Run history** and fills in live. **Summary** shows:

- **Outcomes**: devices grouped by result, exit code and identical output (the device's own name is ignored when
  comparing), largest problem first. Thirty servers that all said the same thing are one line.
- **Results**: every line a script prints as `HX_RESULT key=value` becomes a column, one row per device, with the
  values counted across devices (for example `lowest_free_pct`, `restart_pending`, `status`). Up to 20 keys per
  device, values up to 200 characters.

**Devices** shows each device's result, exit code, duration and full output. **Export CSV** saves one row per device
with its result and every `HX_RESULT` column (spreadsheet formulas are escaped).

```powershell
Write-Output "HX_RESULT restart_pending=yes"
```

```bash
echo "HX_RESULT updates=$total"
```

## Starter scripts

**Starter scripts** lists ready-made scripts that ship with HyperX RMM, for Windows and Linux: free disk space,
pending restarts, recent and pending updates, restarting a service, failed services, event log errors, uptime,
busiest processes, local administrators, BitLocker, Microsoft Defender, expiring certificates, TLS certificate
expiry, recent logins, TCP connection tests, clearing temporary files, shrinking the journal and flushing DNS. Each
has parameters with sensible defaults and reports `HX_RESULT` values. Read-only ones change nothing on the device;
the description says when one does (restart a service, clear temporary files, shrink the journal, flush DNS).

**Add** (or **Add all new**) copies a starter script into your library as a normal script: change it as you like.
When a release brings a newer version of a starter script, it shows **update available**; **Update** saves it as a
new version of your copy and keeps your copy's name. Your own version stays in its history. A starter script is
never added over a script of yours with the same name.

The scripts live in `src/remote/starter/` (`catalog.json` and one file each). To change one, edit its file and raise
its `version` in the catalog.

## Automation

An automation workflow can ask for approval to run a Script Library script on the device that triggered it
([Automation](AUTOMATION.md)). The action stores values for the script's parameters and either runs the newest
version or always the version chosen when the workflow was saved. The Script Library checks the values again when an
administrator approves the request and the run starts.

## Permissions

| Permission | Allows |
| --- | --- |
| Run scripts (device) | Starting and cancelling runs on devices in the role's scope |
| Edit scripts (server-wide) | Saving, deleting and restoring scripts, adding starter scripts, host groups |

Only an Administrator can save or restore a script that uses a vault secret. Roles limited to clients see only their
clients' devices in runs, outcome groups and results, and cannot change scripts. See [Roles](ROLES.md).

## Files

| Path | Contents |
| --- | --- |
| `/var/lib/hyperx-rmm/remote/scripts/library.sqlite3` | Scripts, versions, host groups, runs and output |
| `/etc/hyperx-rmm/remote/script-library.disabled` | If present, no script runs (saving and history still work) |
| `/etc/hyperx-rmm/remote/macos-scripts.json` | Which Macs take scripts: `{"enabled": true, "hosts": "all"}` or a list of host names |
| `/etc/hyperx-rmm/remote/linux-agent.json` | Which Linux devices without SSH trust take scripts, tools and the terminal through their agent: `{"enabled": true, "hosts": "all"}` or a list of host names |
