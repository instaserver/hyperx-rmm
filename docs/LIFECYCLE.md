# Asset lifecycle

**Protection › Asset lifecycle** keeps track of warranties, software licenses, hardware age and when each device is
due for replacement. It warns before a warranty or license ends and plans hardware refreshes per year, with
estimated costs. Nothing on a device changes.

![Asset lifecycle page](assets/lifecycle-devices.png)

## Devices

Every device with an inventory or an enrolled agent is listed, with:

| Column | Where it comes from |
| --- | --- |
| Class | Workstation or server. Automatic: Windows Server and Linux count as servers, other Windows editions as workstations (a Linux desktop counts as a workstation when its operating system name says so). Change it per device |
| In service since | The **purchase date** you enter. Without one, the **firmware (BIOS/UEFI) release date** the agent reports, marked *firmware date* |
| Age | Years since the date above. A firmware update moves the firmware date forward, so an age estimated from it is a lower bound (shown as `≥`) |
| Replace by | In service since + the lifespan of its class (4 years for workstations and 6 for servers by default), or a lifespan set on the device |
| Warranty | The warranty end you enter, with its coverage (for example *Next business day on-site*), supplier and order reference |
| Cost | The replacement cost set on the device, or the default for its class |

A device is **past its lifespan** once its replace-by date has passed, and **due for refresh** when that date falls
within the planning window (12 months by default). A warranty is **ending soon** within 90 days of its end.

Click **Edit** on a row, or open the device and its **Lifecycle** tab, to enter the purchase date, warranty end,
coverage, supplier, order or invoice, class, lifespan, replacement cost and notes. **Clear record** removes them.
Records stay when a device stops reporting, so a retired device keeps its history until you clear it.

The tiles at the top filter the list: warranties expired or ending, devices without a warranty record, devices past
their lifespan or due, and devices of unknown age. **Export CSV** downloads the list as it is filtered.

![Lifecycle tab on the device page](assets/lifecycle-device-tab.png)

## Licenses

**Add license** records a subscription, a perpetual license, a support contract or anything else with an end date:

- **Seats**, and how many are **in use**: the number of devices whose software inventory has a program or package
  containing **Count installs of** (for example `Acrobat`), or else the number of **assigned devices**. More in use
  than seats shows *Over-allocated*.
- **Expires or renews**: required, except for a perpetual license. Tick **Renews automatically** for subscriptions
  that renew on their own; they are still listed, so the renewal does not come as a surprise.
- **Renewal cost**, vendor and notes. Do not store license keys here: keep them in the [secrets vault](VAULT.md).

Assigned devices also decide which licenses appear in reports for a device group or client, and on each device's
Lifecycle tab.

## Refresh plan

How many devices reach the end of their lifespan in each calendar year (overdue, this year, the next four, later),
what replacing them is estimated to cost, and how many have no cost yet. Set default replacement costs per class in
**Settings** so every device is priced.

## Settings

| Setting | Default |
| --- | --- |
| Workstation lifespan | 4 years |
| Server lifespan | 6 years |
| Warn before an end date | 90 days |
| Planning window | 12 months |
| Default replacement cost, workstation and server | none |
| Currency | none (a three-letter code such as USD or EUR, shown next to every cost) |

## Reminders

Once a day at most, HyperX RMM sends one notification through the channels under Administration › Notifications,
listing the warranties and licenses that started ending soon or expired since the last reminder. Each warranty and
license is notified once when it enters the warning window and once when it expires. If no channel is set up, the
reminder waits until one is.

## Reports

Two [scheduled reports](REPORTS.md) use this data, for every device, one device group or one client:

- **Warranties & licenses**: warranties expired, ending soon and not recorded; licenses with seats, use, expiry and
  renewal cost.
- **Hardware age & refresh plan**: average age, devices past their lifespan or due, the refresh plan per year with
  costs, the age distribution and every device with its replace-by date.

## Who can change what

| | Administrators and roles with *Device groups and docs* | Roles with *Settings* | Read-only |
| --- | --- | --- | --- |
| See everything | Yes | Yes | Yes |
| Device records and licenses | Yes | | |
| Lifespans, warnings, costs and currency | | Yes | |

A role limited to clients sees only its clients' devices and the licenses assigned to them, and can change only its
own devices' records. Every change is written to the [audit log](AUDIT.md).

## How it works

| | |
| --- | --- |
| Store | `/var/lib/hyperx-rmm/docs/lifecycle.sqlite3`, next to the device documentation (group `hxops-docs`, written by the dashboard); part of the [self-backup](BACKUP.md) |
| Firmware date | Agents add `bios_date` to their hardware inventory: `Win32_BIOS.ReleaseDate` on Windows, `/sys/class/dmi/id/bios_date` on Linux. Agents that have not updated yet show no estimate |
| Installs | Counted from the software inventory (`/var/lib/hyperx-rmm/ops/inventory.db`) |
| Reminders | `hyperx-rmm-reports.timer` calls `hxlifecycle.remind()` after the scheduled reports; it keeps what it sent in the same store |

### Commands

```
sudo python3 -I /opt/hyperx-rmm/common/hxlifecycle.py list       # devices: age, replace-by and warranty
sudo python3 -I /opt/hyperx-rmm/common/hxlifecycle.py licenses   # licenses: seats, use and expiry
sudo python3 -I /opt/hyperx-rmm/common/hxlifecycle.py remind     # send the reminder now if anything new is due
```
