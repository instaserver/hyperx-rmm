# Roadmap

Changes land as pull requests, reviewed and merged by the owner, and ship in cumulative releases (see
[RELEASES.md](RELEASES.md)). The IDs (F1, V2, ...) match the feature roadmap the project is planned from.

Decisions that shape this list: the license stays PolyForm Noncommercial; no AI features for now; every feed's terms and attribution are followed; and **nothing is fixed automatically
unless an Administrator turns it on**. Detection and checks run on their own, but every patch, script or change on a
device needs a person's approval, except auto-fix playbooks and automatic app policies that an Administrator saved.

## Done

Merged into `main`. Everything here is in 1.5.0-Build006 or an earlier release.

| ID | Feature | Pull request |
| --- | --- | --- |
| F1 | Software and hardware inventory from Windows and Linux agents, searchable on the Software inventory page | #10 |
| V1 | Vulnerability Intelligence: OSV, Microsoft, CISA KEV, EPSS (NVD optional) matched against the inventory, Vulnerabilities page, alerts | #10 |
| V2 (part) | Accepted risks with a reason and an end date, fix-by targets and Overdue, daily overdue reminder | #10 |
| V2 | Detection templates: configuration facts decide whether a CVE is exposed or mitigated | #26 |
| S2 | Configuration checks (57, Windows and Linux) with drift alerts | #26 |
| V4 | Compliance view: CIS Controls v8, NIST CSF 2.0, ISO/IEC 27001:2022, Cyber Essentials | #26 |
| E3 | Multi-tenancy: clients and sites, client-limited roles with server-side isolation, client switcher, per-client tokens, webhooks, reports and SIEM routing | #37 |
| | Light PSA: built-in tickets per client with time entries, SLA timers (business hours, paused while waiting) and a per-client billing summary | #46 |
| A1 | Asset lifecycle: warranty and license expiry with reminders, hardware age from the purchase or firmware date, refresh planning and two scheduled reports | #45 |
| E4 | High availability: warm standby restored hourly from the self-backup with lag alerts and a human-approved promote, fallback server addresses for agents, agent relays for remote sites | #38 |
| | RMM layout: device-centric navigation, device hub, alerts, dashboard by client | #41 |
| | Remote tools on the device page: files, services, processes, event logs, registry, scheduled tasks | #48 |
| | Script Library 1.1: versions, typed parameters, results across devices, starter scripts | #47 |
| | Software: package library, app deployment (winget, Chocolatey, APT) and app policies | #49 |
| | Policies and maintenance windows | #44 |
| | Smart alerting: learned baselines, alert grouping and auto-fix playbooks | #51 |
| | HX Help: end-user help app, portal and session consent | #50 |
| | Endpoint file backup to S3 or Proxmox Backup Server | #52 |
| | Proxmox: health checks, cluster recommendations and ZFS monitoring | #42 |
| | Proxmox: Networks & VLANs with labels, guest NIC identification and a UniFi cross-check | #53 |
| | Proxmox management: ZFS pools, VLAN networks and cluster wizards with four-eyes approval | #54 |
| | Read-only VMware vSphere (vCenter), Hyper-V hosts and Microsoft 365 tenant health | #43, #55, #57 |
| | macOS agent (read only): heartbeat, posture, inventory and update scan | #58 |
| | macOS management: Patch Center installs and restarts, Script Library, launchd services and processes | #65 |
| | App catalog: third-party applications updated automatically, per application, through Patch Center rings | |
| F2 | Notification channels: ntfy, Gotify, Discord, Slack, signed webhook; routing, quiet hours, daily digest | #7 |
| F3 | Self-backup and restore of the HX RMM server: nightly encrypted archive and copies | #8 |
| F4 | Device groups, tags and custom fields | #5 |
| F5 | Audit log: tamper-evident record of every administrator action | #6 |
| O1 | Third-party application updates (winget, Flatpak, Snap), approved by hand in Patch Center | #11 |
| O3 | Uptime probes (HTTP, TCP, ping, certificate) and longer metric history | #12 |
| E1 | Sign-in with any OpenID Connect provider (authentik, Keycloak, Okta, Entra ID) | #13 |
| S1 | Security posture: antivirus, firewall, disk encryption, Secure Boot and administrator checks | #14 |
| I1 (part) | UPS monitoring through Network UPS Tools, with an approved shutdown plan | #15 |
| I1 | Read-only Home Assistant, OPNsense and pfSense, UniFi Network and TrueNAS integrations, with alerts | #35 |
| I2 | Enterprise integrations: SIEM export (syslog CEF/JSON), ticketing (Jira, ServiceNow, Zendesk, webhook), read-only Intune and Entra ID device sync | #21 |
| O6 | Network discovery (read-only scans from a Linux agent) and SNMP v2c/v3 monitoring of switches, printers and UPS | #25 |
| F6 | REST API (/api/v1) with scoped tokens and approval requests; signed outbound webhooks | #23 |
| E2 | Custom roles scoped to device groups, and four-eyes approval for risky actions | #24 |
| O2 | Automation workflows: triggers, conditions and actions that notify or ask for approval, never change a device on their own | #19 |
| O4 | Scheduled reports (PDF and CSV): patch, vulnerability, inventory, backup, posture | #20 |
| O5 | Push notifications and one-tap approvals with two-factor step-up | #22 |
| O7 | Device documentation, runbooks and a secrets vault for scripts | #18 |
| O8 | Remote access extras: session recording, user consent prompt, Wake-on-LAN, multi-monitor | #28 |
| V3 | Proxmox, Synology and Docker image advisories, offline feed bundle | #27 |
| | Security review of the 1.3.0 wave: vault, role and stored-credential fixes | #29 |
| | Security review of the 1.4.0 wave: agent relays reach SSH only as the agent account | #39 |
| | Security review of the 1.5.0 wave: safe file restore, admin-only auto-fix, root-owned Python on macOS, Remote tools downloads and password hives | #56, #59, #60 |
| | Performance tab: CPU, memory and disk performance charts on the device page | #34 |
| | Proxmox: Verify Backup Now | #36 |
| | A documentation site built from `docs/` | #32 |
| | Read-only users no longer see change controls | #4 |
| | Cluster & replication: clickable VMs, per-VM replication interval, warning thresholds in Settings | #9 |
| | Settings › Networks: change administrator and agent networks after setup | #2 |
| | Web remote desktop no longer freezes when an RDP session is open | #3 |

## Next

In review, not merged yet.

| ID | Feature | Pull request |
| --- | --- | --- |
| | IT documentation: knowledge base, client documents, checklists and a password vault per client | |

## After 2.0

Planned for after the 2.0 releases, not started.

| ID | Feature | Notes |
| --- | --- | --- |
| | More DNS providers for ACME DNS-01 validation | Certificate Management already validates by DNS-01 through Cloudflare, Amazon Route 53, Azure DNS, DigitalOcean, Hetzner, deSEC, RFC 2136 (TSIG), acme-dns and manual TXT records, alongside HTTP-01. Add built-in support for the other DNS hosts that offer a record API, starting with Google Cloud DNS, OVHcloud, Gandi, Linode (Akamai), Vultr, Porkbun, Namecheap, GoDaddy, Bunny DNS, IONOS, Infomaniak, DNSimple, NS1, PowerDNS (HTTP API) and Technitium. Each one gets a token-only setup form and a **Test** button like the existing ones, and works with every ACME certificate authority on the Setup page. |
| | PSA integrations | Sync clients, devices, tickets and time entries with HaloPSA, ConnectWise PSA and similar PSA tools, added through a setup wizard like the other integrations. The built-in tickets keep working without one. |
| | Third-party backup monitoring | Read backup jobs, last good backup and failures from Veeam and similar backup tools, with alerts and a place on the device page next to HX RMM's own backups. Read only, added through a setup wizard. |
| | Configurable agent timings | Every agent timer becomes a setting under Settings instead of a fixed value: how often agents call home and check for an update (now every 60 seconds), the heartbeat, patch and inventory scans, and the other schedules. Defaults stay as they are today, and the server sends the values to agents so no reinstall is needed. |

New ideas start as an issue.
