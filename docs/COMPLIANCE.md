# Protection & compliance

**Patching → Patch compliance** shows what needs attention. It is read-only: nothing is installed,
renewed or restarted from this page.

| Section | Where the data comes from | Refreshed |
| --- | --- | --- |
| TLS certificates | Every certificate in this server's Nginx Proxy Manager (the HyperX RMM URL's own included), plus the servers you add under **Watch more certificates** | Every 5 minutes |
| Windows Update | Each Windows agent's own Windows Update scan | Every 6 hours per agent, shown within a minute |
| Linux patches | Each Linux agent's patch scan (APT, DNF, Zypper or pacman) | Every 6 hours per agent, shown within a minute |

Certificate levels: more than 30 days left is healthy, 30 days or fewer is a warning (orange from 14), 7 days or fewer,
expired or unreachable is critical.

## Watching other servers

Open **Watch more certificates**, enter one server per line as a host name (port 443) or `host:port`, for example
`mail.example.com` or `fs01.example.com:8443`, and choose **Save list**. Up to 50 servers. The list is kept in
`/etc/hyperx-rmm/compliance/endpoints.json`. The check reads the certificate the server presents; it does not need
the certificate to be trusted, so internal and self-signed certificates are covered too.

VM and container backups (last good backup of every VM and container, and non-OK backup tasks of the last 7 days)
have their own page, **Backups → VM & container backups**, shown once Proxmox is connected. The same scan fills it
every 5 minutes.

To act on pending updates, use **Remote Management → Patch management**.
