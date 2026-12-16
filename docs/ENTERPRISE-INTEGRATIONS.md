# Enterprise integrations: SIEM export, ticketing, Intune and Entra ID

Three optional integrations connect HyperX RMM to the tools around it in larger environments. Each one is off until an
administrator finishes its wizard on **Integrations** (pages **SIEM export**, **Ticketing** and **Intune & Entra ID** in
the Integrations menu, and on **All integrations**). None of them changes a device: they send copies of HyperX RMM's own
records, open tickets, or read device lists.

All three run inside `hxcommand`. Their settings are in `/etc/hyperx-rmm/integrations/` (root only, mode 0600), their
state in `/var/lib/hyperx-rmm/command/`. Saving, testing and removing them is recorded in the audit log like every
other change; credentials never are.

## SIEM export (syslog, CEF or JSON)

Sends audit and security events to a SIEM: Wazuh, Splunk, Graylog, Elastic, QRadar, or Microsoft Sentinel through its
syslog (CEF) collector.

| Source | Events |
| --- | --- |
| Audit log | Every record of **Administration › Audit log**: sign-ins (also failed and refused ones), account changes, commands, patching, remote sessions, settings. Each carries the record number (`cn1`) and its chain hash (`cs4`), so the SIEM copy can be checked against the log. |
| Sentinel incidents | An incident opening or resolving, with its severity. |
| Vulnerabilities | A vulnerability found on a device, and the same finding fixed (from the vulnerability feeds, when they are on). |

**Format.** One RFC 5424 syslog line per event, newline-terminated, with a CEF or JSON message:

```
<131>1 2026-12-16T18:00:00.000Z rmm.example.com hyperx-rmm - audit - CEF:0|HyperX|HyperX RMM|1.0.0|identity.signin|identity signin (refused)|8|rt=1797444000000 suser=admin src=192.0.2.10 act=signin outcome=refused cs1Label=service cs1=identity ... cn1Label=auditSeq cn1=1234 cs4Label=chainHash cs4=…
```

The MSGID is `audit`, `incident` or `vulnerability`. CEF severity: successful actions 3, failures 5, errors 6, refused
actions 7, failed or refused sign-ins 8, critical incidents and vulnerabilities 9. The syslog severity follows it
(9 and up: critical, 7 and 8: error, 5 and 6: warning, 3 and 4: notice, lower: informational). The facility is local0
unless you choose another one in the wizard.

**Transport.** TLS (default port 6514; a self-signed certificate can be trusted by its SHA-256 fingerprint after you
compared it), TCP or UDP (514). With TCP and TLS an event is marked sent only once it was written to the SIEM; while
the SIEM is down events wait and are sent, in order, when it answers again. UDP cannot confirm delivery.

**Where it starts.** With new events. The wizard can also send up to 30 days of audit history once.

**Wazuh** (as root on the manager, replace the RMM server's address):

```
cat >> /var/ossec/etc/ossec.conf <<'HX'
<ossec_config>
  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>tcp</protocol>
    <allowed-ips>192.0.2.10/32</allowed-ips>
  </remote>
</ossec_config>
HX
systemctl restart wazuh-manager
```

Then choose TCP, port 514, CEF in the wizard. **Splunk**: a TCP input (`[tcp://5514]`, `acceptFrom` the RMM server,
`sourcetype = cef` with the Splunk Add-on for CEF, or `_json`), or `[tcp-ssl://6514]` for TLS.

Settings: `/etc/hyperx-rmm/integrations/siem.json`. Delivery state (cursors, counters, last error):
`/var/lib/hyperx-rmm/command/siem-state.json`.

## Ticketing (Jira, ServiceNow, Zendesk, webhook)

Opens tickets from **Sentinel incidents** and **vulnerabilities**. A vulnerability ticket is one per CVE and lists the
affected devices, installed and fixed versions, the fix-by date and the proposed fix. Each incident or vulnerability
gets at most one ticket; its number and link are shown next to it on the Ticketing page (**Forget** removes the link so
a new ticket can be opened).

- **By hand**: **Create ticket** next to an open incident or vulnerability.
- **Automatically** (off by default): for new incidents (critical, or critical and warning) and new vulnerabilities
  (known exploited only, critical, or high and critical; known exploited always counts). Incidents and findings that
  are already open when a rule is turned on are left to you. Incidents muted by planned maintenance never get an
  automatic ticket. At most 10 tickets are opened a minute; a failed attempt is retried after 15 minutes.

| System | Address | Sign-in | Ticket |
| --- | --- | --- | --- |
| Jira Cloud | `https://example.atlassian.net` | Account e-mail and API token | Issue in the project (`/rest/api/2/issue`), labels `hyperx-rmm` and `incident` or `vulnerability`, priority Highest for critical |
| Jira Data Center | `https://jira.example.com` | Personal access token (user name empty) | Same |
| ServiceNow | `https://example.service-now.com` | User with the `itil` role, web service access only | Incident (`/api/now/table/incident`), urgency and impact 1 for critical, correlation ID `hyperx-rmm:<ref>`, optional assignment group |
| Zendesk | `https://example.zendesk.com` | Agent e-mail and API token | Ticket with an internal note, priority urgent for critical, external ID `hyperx-rmm:<ref>` |
| Webhook | any https address | Shared signing secret | JSON POST (below) |

The test in the wizard only reads (Jira: the account and the project's issue types; ServiceNow: one incident number;
Zendesk: the agent). The webhook gets a `ticket.test` event.

**Webhook.** HyperX RMM POSTs JSON and signs it like its notification webhook:

```
X-HyperX-Event: ticket.create
X-HyperX-Timestamp: 1765900000
X-HyperX-Signature: sha256=<hex HMAC-SHA256(secret, timestamp + "." + body)>

{"source": "hyperx-rmm", "event": "ticket.create", "time": 1765900000, "ref": "vuln:CVE-2026-0001",
 "kind": "vulnerability", "title": "[HyperX RMM] CVE-2026-0001 (high) on 2 devices", "severity": "high", "device": "", "body": "…"}
```

Answer with any 2xx status. A JSON answer with `id` and `url` is shown as the ticket.

Settings: `/etc/hyperx-rmm/integrations/ticketing.json` (the token, password or secret never goes back to the
browser). Tickets opened: `/var/lib/hyperx-rmm/command/tickets.json`.

## Intune and Entra ID device sync (read only)

Compares the devices that run the HyperX agent with **Microsoft Intune** and **Entra ID**, through Microsoft Graph, and
marks each one:

| Status | Meaning |
| --- | --- |
| Managed | Enrolled in Intune and compliant |
| Not compliant | Enrolled in Intune, compliance state noncompliant, conflict, error or in grace period |
| Stale in Intune | Enrolled, but no Intune check-in for 30 days (adjustable) |
| Managed (other MDM) | Not in Intune, but Entra ID says another MDM manages it |
| Entra ID only | Joined or registered in Entra ID, not enrolled in Intune |
| Unmanaged | Neither in Intune nor in Entra ID |

It also lists Intune devices without the HyperX agent. Devices are matched by name (short name, case-insensitive). A
sync runs every 6 hours (1 to 24, adjustable) and with **Sync now**. Optionally a notification is sent when a Windows
device newly shows up without Intune management.

**App registration.** Read permissions only: Microsoft Graph application permissions
`DeviceManagementManagedDevices.Read.All` and `Device.Read.All`, with admin consent. HyperX RMM never writes to Intune
or Entra ID. Without an Intune licence (or without consent for the Intune permission) it compares with Entra ID only and
says so. With the Azure CLI, signed in as an administrator:

```
APP=$(az ad app create --display-name 'HyperX RMM device sync' --sign-in-audience AzureADMyOrg --query appId -o tsv)
az ad sp create --id "$APP" >/dev/null
az ad app permission add --id "$APP" --api 00000003-0000-0000-c000-000000000000 \
  --api-permissions 2f51be20-0bb4-4fed-bf7b-db946066c75e=Role 7438b122-aefc-4978-80ed-43db9fcc7715=Role
az ad app permission admin-consent --id "$APP"
echo "Tenant ID: $(az account show --query tenantId -o tsv)"
echo "Client ID: $APP"
echo "Secret:    $(az ad app credential reset --id "$APP" --display-name 'HyperX RMM' --years 1 --query password -o tsv)"
```

The RMM server needs outbound HTTPS to `login.microsoftonline.com` and `graph.microsoft.com`.

Settings: `/etc/hyperx-rmm/integrations/intune.json` (the client secret never goes back to the browser). Last report:
`/var/lib/hyperx-rmm/command/intune.json`.
