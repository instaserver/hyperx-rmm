# Audit log

**Administration › Audit log** lists every change made in HyperX RMM, by every service, in one place: who (the
HyperX RMM user), from which workstation, which service, what action, on which device or account, and the result.
Filter by period, service, user, result and free text, open a record for its details, and download what you see
as CSV. Read-only users can look at it; nobody can change it.

![The audit log with an intact hash chain and records from every service](assets/screenshot-audit-log.png)

## What is recorded

| Service | Records |
| --- | --- |
| Sign-in & users (Identity) | sign-ins (also failed and refused ones), sign-outs, two-factor setup, every account change, Active Directory and Entra ID settings |
| Command | every change: commands and bulk commands, Patch Center, Node maintenance, Integrations, Application directory, enrollment on/off |
| Remote | every remote session opened and closed (the same events as the Remote session audit), Script Library changes and runs |
| Update Center | release installs, roll backs, uploads, GitHub access, network changes, CSV exports of this log |
| Dashboard | Proxmox snapshots, backups and connector settings |
| API | every REST API call, allowed or refused, with the token's name and id (tokens and decisions made in the console are recorded by Command) |

Passwords, tokens, keys, codes and recovery codes are never recorded. Script bodies and other long text are kept as a
SHA-256 fingerprint only. A failed sign-in keeps the name typed only when it is an existing account or a directory
name (`DOMAIN\user`, `user@domain`), so a password typed into the user name box never reaches the log.

## How it is protected

- One writer. `hxaudit.service` (system account `hxaudit`) is the only process that can write
  `/var/lib/hyperx-rmm/audit/audit.db`. Services send records to its socket `/run/hyperx-audit/audit.sock`
  (group `hxaudit`); they can add records, never edit or remove one. The kernel tells the writer which system
  account sent each record, shown as "Recorded by".
- Hash chain. Every record carries the SHA-256 of the record before it. Changing, removing or re-ordering any record
  breaks every hash after it. The database also refuses UPDATE and DELETE.
- Checkpoints. The writer prints `HXAUDIT checkpoint seq=N hash=H` to its journal when it starts and every 50
  records. The check compares the chain with them, which also catches records cut off the end or a log rebuilt from
  scratch, unless the journal was rewritten too.
- Your own copy. `hyperx-rmm-audit head` prints the newest hash; keep it somewhere else (a ticket, a password
  manager) to prove later that the log up to that record is unchanged.

Root on the server can still delete the log. What nobody can do is change it without the check noticing.

When the writer is not running, records are not lost silently: Command and Update Center (root) append directly,
and the other services write an `HXAUDIT-UNSENT` line with the full record to their own journal.

## On the server

```
hyperx-rmm-audit verify          # check the chain and the journal checkpoints (exit code 1 if changed)
hyperx-rmm-audit head            # the newest record number and hash
hyperx-rmm-audit show --last 50  # the newest records
journalctl -u hxaudit            # the writer, with its checkpoints
```

The server checks the chain itself every night (`hyperx-rmm-audit-verify.timer`, about 03:40). When the chain or
a checkpoint no longer matches, it sends a critical notification on every configured channel (Notifications) that
names the first problem. Run `systemctl list-timers hyperx-rmm-audit-verify.timer` to see the next check and
`journalctl -u hyperx-rmm-audit-verify` for the results.

The log is kept for good: records are small (about 400 bytes), so years of administrator activity take a few
hundred megabytes at most.
