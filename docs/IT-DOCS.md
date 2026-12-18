# IT documentation: knowledge base, client documents, checklists and passwords

**Workspace › IT documentation** keeps what technicians need to know about each client next to the devices they
manage. It has three tabs.

| Tab | What it holds |
| --- | --- |
| Knowledge base & client docs | Articles. A **shared** article (no client) is part of the knowledge base every technician can read: how-tos, standards, procedures. A **client** article is seen only by people who cover that client: network layout, contacts, line-of-business apps, onboarding notes |
| Checklists | Templates for recurring work (onboarding, offboarding, a new server, a site visit) and **runs** of them. Every tick is saved with who ticked it and when, so the work can be handed over half-way |
| Passwords | Accounts per client, and optionally per device: title, user name, address, notes and the password, encrypted on the server and shown only on request |

The client filter and the search box at the top narrow every tab. The client switcher in the header narrows the page
too. On a device's **Documentation** tab, the *IT documentation for FS01* link opens the Passwords tab filtered to
that device.

## Articles

- Organise articles in **folders** (for example *Network* or *Onboarding*), add **tags**, and **pin** the ones people
  need first.
- The text is plain text with a few formatting marks: `# Heading`, `- item`, `1. step`, a block between two lines of
  three backticks for code, `` `code` `` and `**bold**`. Addresses that start with `http://` or `https://` become
  links that open in a new tab. Nothing is ever shown as HTML, so an article cannot run code in a browser.
- Search looks for every word you type in titles, folders, tags and the whole text.
- Each save keeps the previous text. **Earlier versions** lists the last 20; **Restore** brings one back (the current
  text becomes an earlier version in turn).

## Checklists

1. **New checklist**: a name, a client (or *Shared* to use it for every client), an optional description and the
   steps, one per line (up to 100).
2. **Start**: pick the client and, if it is about one machine, the device. The run takes a copy of the steps, so
   changing or deleting the checklist later does not change runs already started.
3. Tick steps as you go. Each tick is saved at once with your name and the time. When every step is ticked, the run
   shows as finished. Unticking a step reopens it.

## Passwords

- **Add password**: title, client (or *Shared* for accounts that belong to no client, such as a domain registrar),
  device (optional), user name, address (`http`, `https`, `ssh` or `rdp`), the password, a rotation period and
  notes. **Generate** makes a random 20-character password in your browser.
- **Reveal** shows a password for 30 seconds; **Copy** puts it on the clipboard without showing it. Either way the
  server writes the reveal to the [audit log](AUDIT.md) (action `itdocs.password_reveal`, with the user, workstation,
  client, device and account) **before** it sends the value. If the audit log does not confirm the record, the
  password is not shown.
- The list shows when each password was last changed and last revealed, by whom, and how often. A password older
  than its rotation period is marked **Due for rotation**, and the count is shown at the top of the page.
- Notes are not encrypted. Keep secrets in the password field only.
- To change a password, **Edit** and type the new one; leave the field empty to change only the other details.

This is a different thing from the Script Library's [secrets vault](VAULT.md): those secrets are used by scripts and
can never be read back by a person; these passwords are there for technicians to read. Local administrator passwords
that HyperX RMM changes by itself are on [Security › Local admin passwords](LOCAL-ADMIN-PASSWORDS.md) instead.

## Who can do what

Three device permissions on **User Management › Roles** control the page, so a role limited to clients works on its
own clients' items:

| Permission | Allows |
| --- | --- |
| IT documentation | Write articles and checklists, start runs and tick their steps |
| Reveal passwords | Show and copy passwords. Can need four-eyes approval: a second person approves under Users › Approvals, then the requester reveals again |
| Manage passwords | Add, change and delete passwords |

- **Administrators** hold all three. **Read-only users** read articles and checklists and see the password list
  (titles, user names, addresses), but never a password, and cannot change anything.
- Everyone sees the shared knowledge base and shared checklists. A role **limited to clients** sees only its own
  clients' documents, runs and passwords, never shared passwords, and cannot change shared items.
- A role **limited to device groups** works only on items tied to one of its devices (for example a device's local
  administrator password), not on items for a whole client.

Every change is in the audit log (`itdocs.article_save`, `itdocs.password_save`, `itdocs.run_tick` and so on). The
audit record of a change never contains the password or the article text.

## How passwords are kept

| What | Where |
| --- | --- |
| Key | `/etc/hyperx-rmm/itdocs/itdocs.key`, owner root, group `hxops-itdocs`, mode 0640, made at install |
| Store | `/var/lib/hyperx-rmm/itdocs/itdocs.sqlite3`, group `hxops-itdocs` (articles, checklists and the encrypted passwords) |

Each password is encrypted with AES-256-CTR (openssl) under its own key derived from the store key and a random salt,
and sealed with HMAC-SHA256 over its entry, salt and ciphertext. A value that was changed, damaged or moved to another
entry is refused. The store records which key it belongs to, so a store restored without its key says so plainly.

Only the dashboard service can read the key; it decrypts a password only for a reveal that the role allows and the
audit log confirmed. Anyone with root on the server can read the key and therefore the passwords: protect root
access to the server as you protect the passwords themselves.

## Backups and restore

The nightly [self-backup](BACKUP.md) carries the store and its key (inside the encrypted archive). A restored server
shows the passwords straight away. That also means **anyone who has a backup archive and the backup key can read the
passwords**: keep the backup key as safe as the passwords. `hyperx-rmm-backup restore` checks that the store and key
belong together and lists a problem if not.

On the server:

```
sudo hxitdocs status        # key present, key matches the store, number of articles, runs and passwords
sudo hxitdocs list          # passwords: client, title, user name, last reveal (never values)
sudo hxitdocs check         # decrypt every password and check its seal (exit code 1 on a problem)
```

If the key is lost, the passwords cannot be recovered. Articles and checklists are not encrypted and are not affected.
