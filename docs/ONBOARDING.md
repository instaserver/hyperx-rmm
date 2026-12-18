# Getting started: the first-run checklist

A new HyperX RMM server opens with a checklist under **Workspace › Getting started**, right under **Dashboard** in the
sidebar. The number next to it is how many steps are left. While steps are left, the dashboard shows one line with the
progress and a **Continue setup** button.

Steps tick themselves as soon as HyperX RMM sees them set up. Nothing on the page changes devices or settings: every
button opens the page where the step is done.

| Section | Step | Ticked when |
|---|---|---|
| Clients | Create your first client (optional) | A client other than Default exists |
| Agents | Install your first agent | At least one agent is enrolled |
| Agents | Put devices under their clients (optional) | A device belongs to a client other than Default. Not needed when the Clients step is skipped |
| Alerts | Choose where alerts go | A notification channel is on (Administration › Notifications) |
| Alerts | Review alert rules and thresholds | A policy exists, or someone selects **Mark as done** |
| Backups | Copy the server backup off this server | The nightly server backup is on and has a copy target (Backups › Server backups) |
| Backups | Back up your devices (optional) | A device has a file backup or image backup plan (the device's Backup tab; Backups › Device backups lists them) |
| Security and integrations | Add a second administrator | Two administrator accounts are enabled |
| Security and integrations | Use a trusted certificate | The HyperX RMM address has a publicly trusted certificate ([guide](CERTIFICATES.md)) |
| Security and integrations | Connect integrations (optional) | Proxmox, Synology, a package mirror, Portainer or a UPS is connected |

## Skip, mark as done, hide

- **Skip** a step you do not need, for example clients on a server with one customer. **Undo** brings it back.
  Installing an agent, choosing where alerts go and copying the server backup cannot be skipped.
- **Mark as done** is offered only where HyperX RMM cannot see the result (reviewing thresholds).
- **Hide this guide** removes the dashboard line and moves **Getting started** to the end of **Administration**. When
  every step is done or skipped, the same happens by itself. **Show on dashboard** brings it back.

These choices apply to the whole server, not one browser, and each is written to the audit log. They need the Settings
permission; Read-only users and roles without it see the checklist without the buttons. Roles limited to clients do
not see it.

The choices are kept in `/var/lib/hyperx-rmm/groups/onboarding.json`, which the nightly server backup includes.

## Finding a page or a setting

Press **Ctrl K** (or **/**) anywhere to search devices, pages and settings. Settings that live on their own pages
(notification channels, patch rings, two-factor sign-in, webhooks and so on) are found by name or by a word that
describes them, such as `2fa`, `smtp` or `retention`, and open the page that holds them.
**Administration › Settings** has the same search in its header.
