# Secrets vault

The secrets vault keeps passwords, API keys and other values that scripts need, encrypted on the server. Scripts use
them by name, so the values are never written into a script, shown in the console or kept in the run history.

## Adding a secret

**Remote Management › Script Library › Secrets** (administrators only):

1. **New**, then a name such as `DB_PASSWORD` (capital letters, digits and `_`, starting with a letter).
2. A description (what it is for, who owns it) and the value. **Save**.

The value is never shown again, to anyone. To change it, pick the secret and type a new value; leave the value
empty to change only the description. Each secret shows how often it was used, when and by whom.

## Using a secret in a script

| Language | Write |
| --- | --- |
| Bash (Linux) | `$HX_SECRET_DB_PASSWORD` |
| PowerShell (Windows) | `$env:HX_SECRET_DB_PASSWORD` |

```bash
mysqldump -u backup -p"$HX_SECRET_DB_PASSWORD" --all-databases > /var/backups/db.sql
```

```powershell
$cred = New-Object PSCredential('EXAMPLE\svc-backup', (ConvertTo-SecureString $env:HX_SECRET_SVC_BACKUP -AsPlainText -Force))
```

When a script runs, the Remote service looks for `HX_SECRET_<NAME>` in it and hands **only those** secrets to that
run, on that device, as environment variables. Scripts from Patch Center's patching actions, endpoint file backup and
image backup work the same way.

- **Windows:** the values never become script text. PowerShell's Script Block Logging (event 4104) records the full
  text of every script and every typed command, so a value written there would land in the event log and in any
  SIEM that collects it. Instead the device makes a one-time RSA key for the run and the server sends the values
  encrypted to it (RSA-OAEP and AES-256) as plain input. The values exist only as environment variables of the
  script's own process; the runner clears them from its own process as soon as the script has started.
- **Linux and macOS:** the values are set in front of the script, which reaches the device as input over SSH or the
  agent's script stream, never on a command line.

- A script that names a secret that does not exist does not run on any device ("not in the vault").
- The run history keeps the script as written, without the values.
- Output kept in the run history has the values masked as `[secret NAME]` (values of 4 characters or more). This
  catches a script that prints a value by mistake. It is not a barrier against an administrator who wants to see
  a value: anyone who may run scripts can make a script send it elsewhere. Give administrator rights accordingly.
- On the device the script is a private temporary file, deleted when the run ends, exactly like every other script
  run. On Windows the file holds the script only, never the values.

## Local admin passwords and recovery keys

[Local admin passwords](LOCAL-ADMIN-PASSWORDS.md) and disk encryption [recovery keys](ENDPOINT-SECURITY.md) are kept
under the same key, in their own stores next to the vault (`laps.sqlite3`, `recovery.sqlite3`).

## Endpoint file backup

[File backup](FILE-BACKUP.md) storage targets name two secrets (storage secret and encryption key); each backup or
restore reads them the same way, audited per run and device.

## Audit

Every read of a value is written to the [audit log](AUDIT.md) **before** the value is released: one record per
secret, per device, per run, action `vault.read`, with the user, workstation, device, script and run. If the audit
log does not confirm the record (for example, its writer is stopped), the value is not released and that device's
run fails with "The audit log did not confirm the read".

Adding, changing and deleting secrets are audited too (`scripts.vault`, `scripts.vault.delete`), with the name and
description, never the value.

## How values are kept

| What | Where |
| --- | --- |
| Vault key | `/etc/hyperx-rmm/vault/vault.key`, owner `hxremote-native`, mode 0600, made at install |
| Values | `/var/lib/hyperx-rmm/remote/vault/vault.sqlite3`, folder owner `hxremote-native`, mode 0700 |

Each value is encrypted with AES-256-CTR (openssl, as the self-backup does) under its own key derived from the vault
key and a random salt, and sealed with HMAC-SHA256 over its name, salt and ciphertext. A value that was changed,
damaged or moved to another name is refused. The vault records which key it was made with, so a vault with the wrong
key says so plainly.

Only the Remote service (`hxremote-native`), which runs scripts, can read the key. The dashboard, the console pages
and Read-only users never see a value; there is no way to read one back through HyperX RMM.

## Backups and restore

The [self-backup](BACKUP.md) archive carries both the vault and its key (inside the encrypted archive), so a restored
server runs scripts with their secrets straight away. That also means **anyone who has a backup archive and the
backup key can read the vault**: keep the backup key as safe as the vault itself.

After a restore, `hyperx-rmm-backup restore` checks that the vault and its key belong together and lists a problem
if not. To check by hand:

```
sudo hxvault status          # key present, key matches the vault, number of secrets
sudo hxvault list            # names, descriptions and last use (never values)
sudo hxvault check           # decrypt and check the seal of every value (exit code 1 on a problem)
```

If the key is lost, the values cannot be recovered: delete the secrets on the Secrets tab and add them again
(with a new key: stop `hxremote-native`, move `/var/lib/hyperx-rmm/remote/vault/vault.sqlite3` away, run the
installer's provisioning again or reinstall the same release, and start the service).
