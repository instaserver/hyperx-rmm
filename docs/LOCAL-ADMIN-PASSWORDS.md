# Local admin passwords

Every Windows and Linux device gets its own local administrator password, changed on a schedule and kept encrypted
on the server, in the same vault as the [secrets](VAULT.md) and [recovery keys](ENDPOINT-SECURITY.md). It works
like Microsoft's LAPS, without Active Directory or Intune, and covers Linux too: one stolen or reused password no
longer opens every machine.

- **Security › Local admin passwords**: every device, its managed account, when its password changed and changes
  next, the policy, and **Show** and **Change now**.
- **Device page › Security tab › Local administrator password**: the same for one device, a live check of the
  account, and the earlier passwords.

## Turning it on

Nothing changes on any device until an Administrator turns the schedule on. On **Security › Local admin passwords**,
**Edit policy**:

| Setting | Default | What it does |
| --- | --- | --- |
| Change passwords on a schedule | Off | Changes passwords by themselves. Off: only **Change now** changes one |
| Change every | 30 days | Age at which a password is changed again (1 to 365 days) |
| Password length | 20 | 14 to 64 characters: upper and lower case letters, digits and symbols. Letters and digits that are easy to misread (0, O, o, 1, l, I) are left out, so a password can be typed from the screen |
| Devices per 10-minute round | 5 | How many devices the schedule changes at a time |
| Change again after it was shown | 0 (no) | 1 to 168 hours: a password someone looked at is replaced that long afterwards. Works with the schedule off too |
| Platforms | Windows and Linux | Which devices the schedule covers |
| Only these device groups | none (every device) | Limit the schedule to [device groups](GROUPS.md), for example a pilot group first |
| Windows account | built-in Administrator | Empty: the built-in Administrator, found by its SID (it ends in `-500`), so a renamed one is found too. Or the name of another local account |
| Linux account | `root` | The account whose password is managed |
| Create the account when it is missing | Off | Creates the named account and puts it in Administrators (Windows) or `sudo` or `wheel` (Linux); also adds an existing named account to that group |

When the schedule is on, each round (every 10 minutes) gives a new password to devices that have none yet or whose
password is older than the policy allows, online devices only. A device that is offline is simply tried again in a
later round.

Not covered:

- **Domain controllers** have no local accounts; they are skipped and listed as such.
- **Macs**: HyperX RMM has no remote path for this on macOS yet.
- A built-in Administrator that is **disabled** stays disabled. Its password is still managed, so it is ready when
  you turn it on (`net user Administrator /active:yes` from a remote PowerShell session).

## How a change works

The server makes each password itself (from the operating system's random source) and stores it, encrypted, before
the device sees it:

1. The new password is stored as *pending*.
2. The device is asked to use it: on Windows through the agent's signed PowerShell channel, as SYSTEM (ADSI); on Linux
   over the managed root SSH trust, or through the agent where the device refuses root SSH logins (`chpasswd`, which
   hashes it the way the system is set up to). The same paths as [Remote tools](DEVICE-TOOLS.md).
3. What the device answers decides what is kept:

| The device | Then |
| --- | --- |
| confirms the change | The new password becomes **current**; the one before it is kept as **previous** |
| says the change failed (for example a password policy refused it, or the account does not exist) | The new password is dropped; the old one stays current. The reason is shown and the device is tried again after 6 hours |
| does not answer (timeout, connection lost, server restarted) | The new password is kept as **unconfirmed**: it may be in use. Both it and the current one can be shown, so you can try each. The next confirmed change turns it into a previous password |

A password is never in use on a device without being stored here first. The password is never on a command line, in
a file on the device, in a log or in the audit log. On Windows it is not part of any script text either, so
PowerShell Script Block Logging cannot record it: it travels encrypted to a one-time key the device makes for the
change, and reaches the PowerShell process that sets it as an environment variable that is read and cleared at once
(see [the secrets vault](VAULT.md#using-a-secret-in-a-script)).

Previous passwords stay so an old disk image or a restored virtual machine can still be opened. The newest 100 per
device are kept; Administrators can delete one on the device's card.

## Showing a password

**Show** asks for one password: the request goes to the [audit log](AUDIT.md) as `laps.reveal` (who, from where,
which device and account) **before** the password is released; if the audit log does not confirm it, the password
is not shown. It appears as text, with **Copy**, and hides itself after a minute. Lists show only the account, state
and dates, and how often and by whom a password was shown.

Set **Change again after it was shown** to replace a password once it has been used.

## Who can do what

Three [permissions](ROLES.md), all device permissions (device-group and client limits apply):

| Permission | Allows |
| --- | --- |
| Local admin passwords | See the page and the card: which devices are managed, for which account, and when the password changes |
| Change local admin passwords | **Change now**. Can need four-eyes approval |
| Show local admin passwords | **Show**. Can need four-eyes approval |

Administrators hold all three and alone change the policy and delete earlier passwords. Read-only users see neither
the page's data nor a password.

Every change is in the audit log: `laps.rotate` (by `system` for scheduled changes, with the reason: first password,
scheduled, after it was shown; by the person for **Change now**), `laps.reveal` and `laps.policy`. An audit record
never contains a password.

## How passwords are kept

| What | Where |
| --- | --- |
| Key | The [secrets vault](VAULT.md) key, `/etc/hyperx-rmm/vault/vault.key` (`hxremote-native`, mode 0600) |
| Passwords and policy | `/var/lib/hyperx-rmm/remote/vault/laps.sqlite3` (folder `hxremote-native`, mode 0700) |

Each password is encrypted like a vault secret (AES-256-CTR by openssl under a key derived for that value, sealed with
HMAC-SHA256) and sealed to its device and row, so a password moved to another device in the database is refused. The
nightly [self-backup](BACKUP.md) carries the store and the key; `hyperx-rmm-backup restore` checks that they belong
together. **Anyone with a backup archive and the backup key can read the passwords**: keep the backup key as safe as
the passwords themselves.

On the server:

```
sudo hxlaps status     # key present and matching, devices and passwords, the schedule
sudo hxlaps list       # device, account, state and dates (never a password)
sudo hxlaps check      # decrypt every password and check its seal (exit code 1 on a problem)
```

To stop every password change at once (stored passwords can still be shown):

```bash
sudo touch /etc/hyperx-rmm/remote/local-admin.disabled
```

## IT documentation passwords

[IT documentation › Passwords](IT-DOCS.md) is for accounts people type in and keep up to date themselves. Managed
local administrator passwords live here instead, because the server changes them; nothing needs to be copied there.
