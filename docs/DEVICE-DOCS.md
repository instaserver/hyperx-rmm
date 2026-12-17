# Device documentation: notes, runbooks, links and attachments

Every device page has a **Documentation** tab: what anyone working on that device should know, kept next to its
health, patches and remote access.

| Kind | What it holds | Shown as |
| --- | --- | --- |
| Note | Free text up to 20,000 characters: site, contacts, quirks, licence details | Plain text, line breaks kept |
| Runbook | A title and up to 60 steps, one per line in the editor | A numbered checklist you can tick off while you work (ticks are not saved) |
| Link | An `http://` or `https://` address and a short description: the iDRAC or iLO console, the vendor page, a wiki page | A link that opens in a new tab |
| Attachment | A file up to 10 MB: configuration exports, diagrams, warranty papers | A download, with its size and SHA-256 |

Pin a note, runbook or link to keep it at the top. Each one shows who changed it last and when.

## Who can do what

- **Administrators** add, change, pin and delete documents, and attach and delete files.
- **Read-only users** read everything and download attachments. They get no change controls, and the server refuses
  their changes.

Every change (and every upload) is written to the [audit log](AUDIT.md) with the user, the workstation and the
device: actions `docs.entry_save`, `docs.entry_pin`, `docs.entry_delete`, `docs.attachment_delete` and `docs.upload`.

## Safety

- Text is always shown as text, never as HTML, so a note cannot run code in an administrator's browser.
- Attachments are always downloaded (`Content-Disposition: attachment`, `application/octet-stream`, a sandboxing
  Content-Security-Policy), never opened inside the console.
- Links must be `http://` or `https://` and may not carry a user name or password.
- **Do not put passwords in documentation.** Keep them on the Passwords tab of [IT documentation](IT-DOCS.md) (for
  people) or in the [secrets vault](VAULT.md) (for scripts), where they are encrypted and every use is audited.

## Storage and limits

`/var/lib/hyperx-rmm/docs/docs.sqlite3`, written by the dashboard (group `hxops-docs`). Limits: 200 documents and
50 attachments per device, 1 GB of attachments on the server. It is part of every [self-backup](BACKUP.md).

On the server:

```
sudo hxdocs hosts            # devices that have documentation
sudo hxdocs list FS01        # one device's documents and attachments
```
