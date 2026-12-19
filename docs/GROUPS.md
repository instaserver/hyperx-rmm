# Device groups, tags and custom fields

Devices › **Groups & tags** organises devices three ways:

- **Tags**: short labels with a colour (`Production`, `Backup: nightly`). Add and remove them on a device's page; a
  tag typed there is created on first use. Rename, recolour or delete them on Groups & tags.
- **Groups**:
  - *Static*: the devices you pick.
  - *Rule-based (dynamic)*: every device that matches **all** (or **any**) of up to 20 conditions, worked out again
    each time the group is read, so new and changed devices join and leave by themselves.
- **Custom fields**: your own details: text, number, date, yes / no or a list of choices. A field is either
  - *per device* (owner, warranty end, rack position): fill it in on each device page, or
  - *per client* (contract tier, backup window, escalation contact role): fill it in on the client's card under
    Devices › Clients & sites. A device page shows its client's fields read-only under *From client …*.

  Define them on Groups & tags. Scripts can read every field and write the fields marked **Scripts may write**
  (see [Custom fields in scripts](#custom-fields-in-scripts)); the **Custom fields** report lists them all.

All devices has a group filter, a tag filter and a Tags column. The device page shows the device's tags, groups and
custom fields in the Summary tab.

![Groups & tags](assets/groups-page.png)

![Tags, groups and custom fields on a device page](assets/groups-device.png)

## Many devices at once

**Devices › All devices** has a box on every row and one in the header for every row shown. With devices selected:

| Button | What it does |
| --- | --- |
| Add tag… | Adds a tag (created if it is new) to every selected device |
| Add to group… | Adds them to a static group |
| Run a script… | Opens the Script Library with them selected (up to 100). Pick a script and press **Run**; nothing runs before that |
| Patch… | Opens Patch management with them selected. Press **Scan now** or **Install approved…** there; nothing happens before that |
| Copy names | Copies the device names, one per line |
| Export CSV | Saves the selected devices, or every device shown when none is selected, with the columns of the list |

**Saved views** keep a search, a status filter and the operating system chosen at the top under a name, in this
browser. Selections stay while the list refreshes. Read-only users see Copy names, Export CSV and the views only; the
server checks every change exactly as it does on the device page.

## Rule conditions

| Compare | Conditions | Example |
| --- | --- | --- |
| Platform | is, is not | Platform is Windows |
| Operating system | contains, does not contain, is, is not | Operating system contains `Server 2022` (matches the short name and the full description, ignoring case) |
| Device name | matches, does not match | Device name matches `FS*` or `DC0?` (`*` any characters, `?` one, ignoring case) |
| Tag | has tag, does not have tag | Has tag `Production` |
| Custom field | is, is not, contains, is empty, is not empty, is more than, is less than | Site is `Branch`; Rack unit is more than `10` |
| Client field | the same, compared with the value of the device's client | Contract tier is `Gold` |

The editor shows the devices that match while you type. A tag or custom field used in a rule cannot be deleted until
the rule stops using it; renaming a tag updates the rules that use it.

A rule-based group on a client field is how **policies**, **automation workflows**, **patching** and **reports**
follow it: for example, a group *Gold clients* (Client field *Contract tier* is `Gold`) with its own policy, so a
client moved to Gold gets the Gold alert routing and patch ring at once.

## Custom fields in scripts

A Script Library script reads a field by naming its variable. Only the variables a script mentions are set, every
one of them (empty when there is no value), in front of the script as written, like vault secrets and parameters:
values are data, never code.

| Variable | Value |
| --- | --- |
| `HX_FIELD_<key>` | the device's value of a device field |
| `HX_CLIENT_FIELD_<key>` | the device's client's value of a client field |
| `HX_CLIENT_NAME` | the name of the device's client |

A script writes a field by printing a line `HX_FIELD <key>=<value>`. A device field is set on the device the script
ran on, a client field on that device's client. The value is saved only when:

- the field is marked **Scripts may write** on Groups & tags (off for a new field),
- the script ended with exit code 0, and
- the value fits the field's type (a number, a date `YYYY-MM-DD`, `yes` / `no`, one of the choices). An empty value
  clears the field.

The run's **Results** show a column `field.<key>` per field the script wrote: `saved`, `cleared`, or why it was
refused. Each write is in Recent changes as *Script <name> on <device>*.

```bash
# Read the device's owner and the client's tier; record when the backup was last checked.
echo "Owner: ${HX_FIELD_owner:-nobody} at ${HX_CLIENT_NAME} (${HX_CLIENT_FIELD_tier:-no tier})"
echo "HX_FIELD last_backup_check=$(date +%F)"
```

```powershell
$model = (Get-CimInstance Win32_ComputerSystem).Model
Write-Output "HX_FIELD hardware_model=$model"
if ($env:HX_CLIENT_FIELD_tier -eq 'Gold') { Write-Output 'Gold client: keeping 30 days of logs' }
```

## Who can change what

Administrators make every change; client field values are changed on Clients & sites, which only Administrators
can change. Read-only users see the groups, tags and fields, use the filters, and get no
change controls; the dashboard refuses their changes as well (`POST /api/groups` answers 403 before anything is read).
Nothing here changes a device or sends it work: groups only choose devices.

## For other features: `hxgroups`

`src/common/hxgroups.py` (installed in `/opt/hyperx-rmm/common`, on every service's import path) resolves a group to
device names, so patching, scripts and vulnerability reports can target a group:

```python
import hxgroups
hxgroups.resolve('Windows servers')   # ['DC01', 'DC02', 'FS01']: by name (case and spaces ignored) or id
hxgroups.groups_of('FS01')            # [{'id': 1, 'name': 'Windows servers', 'kind': 'dynamic'}, ...]
hxgroups.snapshot()                   # tags, groups with members, fields and values per device
hxgroups.values_for('FS01')           # {'device': {'owner': 'Ann'}, 'client': {'tier': 'Gold'}, 'client_id': 2}
```

Static groups list only devices still in the fleet; devices that left are shown on the page as "Not in the fleet any
more". On the server, `hxgroups list`, `hxgroups members GROUP` and `hxgroups device HOST` print the same.

## Storage

`/var/lib/hyperx-rmm/groups/groups.sqlite3` (folder `root:hxops-groups`, mode 2770). The dashboard service
(`hyperx-rmm-ops`) is the only writer; it runs with the `hxops-groups` group and may write only that folder. The
device list comes from the agent fleet snapshot (`/var/lib/hyperx-rmm/ops/agent-fleet.json`). The last 1,000 changes
are kept with who made them; the page shows the latest 25 under Recent changes.

Limits: 200 tags, 200 groups, 50 custom fields, 20 conditions per group, 5,000 devices per static group.
