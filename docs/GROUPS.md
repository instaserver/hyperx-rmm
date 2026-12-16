# Device groups, tags and custom fields

All Agents › **Groups & tags** organises devices three ways:

- **Tags**: short labels with a colour (`Production`, `Backup: nightly`). Add and remove them on a device's page; a
  tag typed there is created on first use. Rename, recolour or delete them on Groups & tags.
- **Groups**:
  - *Static*: the devices you pick.
  - *Rule-based (dynamic)*: every device that matches **all** (or **any**) of up to 20 conditions, worked out again
    each time the group is read, so new and changed devices join and leave by themselves.
- **Custom fields**: your own details per device: text, number, date, yes / no or a list of choices (site, owner,
  warranty end, rack position). Define them on Groups & tags; fill them in on each device page.

All devices has a group filter, a tag filter and a Tags column. The device page shows the device's tags, groups and
custom fields in the Summary tab.

![Groups & tags](assets/groups-page.png)

![Tags, groups and custom fields on a device page](assets/groups-device.png)

## Rule conditions

| Compare | Conditions | Example |
| --- | --- | --- |
| Platform | is, is not | Platform is Windows |
| Operating system | contains, does not contain, is, is not | Operating system contains `Server 2022` (matches the short name and the full description, ignoring case) |
| Device name | matches, does not match | Device name matches `FS*` or `DC0?` (`*` any characters, `?` one, ignoring case) |
| Tag | has tag, does not have tag | Has tag `Production` |
| Custom field | is, is not, contains, is empty, is not empty, is more than, is less than | Site is `Branch`; Rack unit is more than `10` |

The editor shows the devices that match while you type. A tag or custom field used in a rule cannot be deleted until
the rule stops using it; renaming a tag updates the rules that use it.

## Who can change what

Administrators make every change. Read-only users see the groups, tags and fields, use the filters, and get no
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
```

Static groups list only devices still in the fleet; devices that left are shown on the page as "Not in the fleet any
more". On the server, `hxgroups list`, `hxgroups members GROUP` and `hxgroups device HOST` print the same.

## Storage

`/var/lib/hyperx-rmm/groups/groups.sqlite3` (folder `root:hxops-groups`, mode 2770). The dashboard service
(`hyperx-rmm-ops`) is the only writer; it runs with the `hxops-groups` group and may write only that folder. The
device list comes from the agent fleet snapshot (`/var/lib/hyperx-rmm/ops/agent-fleet.json`). The last 1,000 changes
are kept with who made them; the page shows the latest 25 under Recent changes.

Limits: 200 tags, 200 groups, 50 custom fields, 20 conditions per group, 5,000 devices per static group.
