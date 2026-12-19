# Certificate Management: SSL/TLS automation

HyperX RMM issues, renews and installs SSL/TLS certificates for the servers and workstations it manages, finds the
certificates already installed on them and scans your network for what it serves. Everything lives in its own
sidebar section, **Certificate Management**:

| Page | What it is for |
| --- | --- |
| **Certificates** | Managed certificates: issue from Let's Encrypt and other ACME authorities, from your Windows Server CA, from the internal CA or from any other CA by CSR, import existing ones, renew, install on devices, export and revoke |
| **Expiry monitoring** | Every certificate HyperX RMM knows, soonest expiry first: managed, discovered on devices, found by SSL scans, served by Nginx Proxy Manager and on watched endpoints |
| **Discovery** | Certificates installed on devices (web servers, mail servers, IIS, Remote Desktop, certificate stores), with their problems and a **Manage** button to take them over |
| **SSL scans** | Host names, addresses and ranges checked from the server: certificate, trust, name, TLS versions and cipher |
| **Setup** | ACME accounts, Windows Server CAs, DNS providers, the internal CA and the schedule |

![Certificates page: eight managed certificates from ACME, the internal CA, a CSR and an import, with expiry, renewal and install status](assets/screenshot-certificates.png)

The certificate of the HyperX RMM URL itself is still served by Nginx Proxy Manager; see
[CERTIFICATES.md](CERTIFICATES.md). This page is about the certificates of *your* devices and services.

## Where certificates come from

| Source | Use it for | How it validates |
| --- | --- | --- |
| **ACME** | Public names, from any of the [certificate authorities below](#acme-certificate-authorities) or any other ACME server | **DNS-01** through a DNS provider (wildcards, servers not reachable from the internet), **DNS-01 by hand** (you add the TXT record, HyperX RMM waits) or **HTTP-01** on a managed web server |
| **Windows Server CA** | Names in your domain, from your own Active Directory Certificate Services CA and templates, trusted by every domain computer already | The template's own rules (and a CA manager's approval when the template asks for it). See [Windows Server CA](#windows-server-ca-active-directory-certificate-services) |
| **Internal CA** | Short names, private names and IP addresses (`fs01`, `intranet.example.com`, `192.0.2.5`) | None needed: HyperX RMM signs with its own CA. Trust the CA on devices from the Setup page or by group policy |
| **Commercial CA (CSR)** | EV/OV certificates you buy | HyperX RMM makes the key and the CSR; paste the CA's answer back and it is installed like any other |
| **Import** | Certificates you already have | PEM (certificate, chain, key) or a PFX with its password |

Key types: ECDSA P-256 (default) and P-384, RSA 2048, 3072 and 4096. Private keys never leave the server
unencrypted: they are sealed with the server's vault key and only sent to the devices that install them, over the
same channel as remote tools.

### ACME certificate authorities

Choose the CA when you add an ACME account on the Setup page. CAs marked *EAB* need External Account Binding: a key
ID and an HMAC key from the CA's dashboard, entered with the account. CAs that give each customer an own directory URL
ask for it, and HyperX RMM checks that it belongs to that CA.

| Kind | Certificate authorities |
| --- | --- |
| Free, publicly trusted | Let's Encrypt; Google Trust Services (*EAB*); ZeroSSL (*EAB*); SSL.com, RSA or ECDSA (*EAB*, needs an e-mail address); Actalis (*EAB*); LiteSSL; FreeSSL.cn (TrustAsia) |
| Commercial, with your account at the CA | DigiCert (United States, Europe or Japan, or the ACME URL from your CertCentral account; *EAB*); Sectigo DV, OV and EV, or the URL from Sectigo Certificate Manager or your reseller (*EAB*); InCommon OV, RSA or ECDSA (*EAB*); GlobalSign Atlas (*EAB*); Telia (*EAB*); HARICA; SwissSign; Amazon Trust Services through an AWS Certificate Manager ACME endpoint |
| Your own ACME server | Smallstep step-ca; HashiCorp Vault or OpenBao PKI; Keyfactor EJBCA; Caddy; any other RFC 8555 server. These take a trusted root (PEM) when their certificate is not publicly trusted |
| Testing (not trusted) | Let's Encrypt staging; Google Trust Services staging (*EAB*) |

Buypass is not on the list: it stopped issuing through ACME on 15 October 2025. GoDaddy has no ACME service; use a
CSR for its certificates.

### DNS providers

Cloudflare (API token), Amazon Route 53 (access key, signed requests), DigitalOcean (API token), Hetzner (a
Hetzner Console project API token with Read & Write; zones still on the old dns.hetzner.com must be moved to the
Console first), deSEC (API token; records use the domain's minimum TTL), Azure DNS, RFC 2136 and acme-dns (registered
from the Setup page). **Test** checks the credentials before the first order.

- **Azure DNS** needs an app registration: its tenant ID, application (client) ID and a client secret, with the *DNS
  Zone Contributor* role on the zone, plus the subscription ID and the zone's resource group.
- **RFC 2136** works with any DNS server that takes signed dynamic updates, such as BIND, Knot or PowerDNS. Give the
  primary server, the zone, and a TSIG key (name, algorithm and the base64 secret). Updates go over TCP, to port 53
  unless you set another. On BIND, create the key with `tsig-keygen -a hmac-sha256 acme-update` and allow only the
  challenge names, for example `update-policy { grant acme-update name _acme-challenge.example.com. TXT; };`. **Test**
  sends an empty signed update, which shows whether the server accepts the key without changing anything. The
  server's clock must be within five minutes of this server's.

For other DNS hosts, choose **By hand**: the certificate waits with the TXT records to add and continues when you press **Continue**.
Before telling the CA to check, HyperX RMM looks the records up itself on the resolvers set in Settings.

## Windows Server CA (Active Directory Certificate Services)

HyperX RMM issues certificates from your own enterprise CA, with your own templates, so every domain computer trusts
them without anything else to install. The private key is made on this server and never leaves it, as for every other
source: only the certificate request goes to the CA.

Requests go through a **domain-joined Windows device with the HyperX agent**: the CA server itself or any member
server that can reach it. The device sends the request with `CertificateAuthority.Request` as `NT AUTHORITY\SYSTEM`,
so the CA sees the device's **computer account**. Nothing else is installed on the device or the CA.

Before you add the CA, in the Certification Authority and Certificate Templates consoles:

1. Duplicate a template for servers (the built-in **Web Server** works), and on its **Subject Name** tab choose
   **Supply in the request**: the names come from the certificate in HyperX RMM.
2. On its **Security** tab give the device's computer account (or **Domain Computers**) **Read** and **Enroll**.
3. Publish it on the CA (**Certificate Templates > New > Certificate Template to Issue**).
4. Optional: on the template's **Issuance Requirements** tab, **CA certificate manager approval** holds every request
   until someone issues it in the Certification Authority console.

Then on **Setup > Windows Server CA**: choose the device, select **Find** to list the CAs of its forest (or type the CA
as `host name\CA name`, as `certutil` shows it under *Config*), enter the template's short name (for example
`WebServer`, not its display name), and select **Add and test**. The test reads the CA's name and published templates
and says whether the template is among them.

A new certificate with **Issued by: Windows Server CA** takes any names, including short names and IP addresses, as
the template allows. It is valid as long as the template says. When the template needs approval, the certificate
waits as **Waiting for approval** with the request ID, and HyperX RMM asks the CA again every five minutes; it is
installed on its devices as soon as it is issued. A denied request is shown with the CA's reason and tried again
later. Renewal makes a new key and a new request, like the first time. A certificate valid for less time than its
renew days renews when a third of its life is left.

**Revoke** asks the CA to revoke the serial number. That needs **Issue and Manage Certificates** on the CA for the
device's computer account, which it usually does not have: the certificate is then marked revoked here, and the
message gives the serial number to revoke in the Certification Authority console.

## Installing on devices

Every certificate has a list of places to install it. After each renewal HyperX RMM installs the new certificate
everywhere by itself (unless automatic install is turned off for that certificate), and **Install now** and
**Install everywhere** do it on demand.

| Where | Device | What happens |
| --- | --- | --- |
| nginx, Apache, HAProxy, lighttpd | Linux | Certificate, chain and key written atomically (the old files kept as `.hxbak`), configuration tested (`nginx -t`, `apachectl configtest`, `haproxy -c`, `lighttpd -tt`), then reloaded. A failed test or reload puts the old files back |
| Postfix, Dovecot | Linux | Same, tested with `postfix check` and `doveconf -n` |
| Proxmox VE, Cockpit | Linux | Their own certificate files, then the service is restarted |
| Files | Linux | PEM files and/or a PFX in the paths you choose, with an optional service to reload |
| IIS site binding | Windows | Imported to `LocalMachine\My` and bound to the site (IP, port, host name, SNI); the old binding is restored if binding fails |
| Remote Desktop | Windows | Imported and set on the RDP listener, with read access to the key for NETWORK SERVICE |
| Certificate store | Windows | Imported into the store you choose, optionally removing older HyperX copies |
| Files | Windows | A password-protected PFX and/or PEM files in the paths you choose, for any other program |

Default paths on Linux are `/etc/ssl/hyperx/<certificate>/fullchain.pem` and `privkey.pem`. Installing needs the
device online with a working remote channel (Linux: the device SSH account; Windows: the HyperX agent).

![One certificate opened: facts, export buttons, installed on nginx and IIS, and where it was seen](assets/screenshot-cert-detail.png)

## Renewals

The certificate service runs every five minutes. It renews a certificate (ACME, Windows Server CA or internal CA) a set number of days before it expires
(30 by default, per certificate), retries failures after 1, 3, 6, 12 and then every 24 hours, and installs the new
certificate wherever it is listed. Older versions are kept for the history, and a renewal interrupted by a restart
picks up where it stopped.

## Discovery and SSL scans

**Discovery** reads, never changes, the certificates in use on each device: `nginx -T`, Apache virtual hosts,
HAProxy, lighttpd, Postfix and Dovecot settings, Proxmox VE, Cockpit, certbot's `live` folder and
`/etc/ssl/hyperx` on Linux; IIS bindings, `netsh http` SSL bindings, the Remote Desktop certificate and the
`LocalMachine\My` and `WebHosting` stores on Windows. Only certificates are read, never private keys. Every device
is checked every seven days by itself (a few per round), and **Discover** checks one now.

**SSL scans** connect from the server to host names, addresses or ranges (up to a /22) on the ports you list.
Each answer shows the certificate, whether it is publicly trusted, whether the name matches, which TLS versions
are accepted and the cipher. Problems found: expired or expiring, wrong name, self-signed, incomplete chain,
TLS 1.0/1.1 accepted, no TLS 1.2 or 1.3, weak keys, weak signatures and weak ciphers. Targets are rescanned every
24 hours.

![Discovery: certificates found on Linux and Windows devices, managed ones linked, self-signed and expiring ones flagged](assets/screenshot-cert-discovery.png)

![SSL scans: a range and a host name, with TLS versions, trust and problems per endpoint](assets/screenshot-ssl-scans.png)

**Manage** on a discovered certificate opens a new managed certificate for the same names (ACME for public names,
the internal CA for private ones) with, for Linux services, the place it was found as its first install target.

## Expiry alerts

Expiry monitoring lists everything, soonest first. Warnings at the thresholds of **Settings > Warnings &
thresholds** (30 and 7 days by default) go to your notification channels once per certificate and level, and the
webhook events `certificate.expiring`, `certificate.renewed`, `certificate.deployed` and `certificate.failed` let
other systems follow along.

![Expiry monitoring: managed and discovered certificates, soonest first](assets/screenshot-cert-expiry.png)

## Setup

![Setup: an ACME account, a Cloudflare DNS provider and the internal CA](assets/screenshot-cert-setup.png)

1. **ACME account**: choose the CA, enter a contact e-mail and accept its terms. CAs marked *EAB* in the
   [list](#acme-certificate-authorities) need External Account Binding: the key ID and HMAC key from the CA's
   dashboard. The form shows where to find them for each CA.
2. **Windows Server CA** (optional): see [above](#windows-server-ca-active-directory-certificate-services).
3. **DNS provider** (for DNS-01): add a token or key with permission to edit DNS records in the zone, then **Test**.
4. **Internal CA** (optional): **Create** makes an ECDSA P-384 CA valid for ten years. Download its certificate and
   CRL, and trust it on devices with **Trust**.
5. **Settings**: days before expiry to renew, automatic discovery and how often, how often to scan, how long to
   wait for DNS and which resolvers to check.

## Permissions

| Permission | Allows |
| --- | --- |
| Certificates | See the Certificate Management pages (Read-only roles see them too) |
| Manage certificates | Request, renew, import and revoke certificates; ACME accounts, Windows Server CAs, DNS providers, the internal CA, SSL scans and settings. Can need four-eyes approval |
| Install certificates | Install certificates on devices, discover certificates on them and trust the internal CA there. Device permission, limited to the role's device groups. Can need four-eyes approval |
| Export private keys | Download a certificate with its private key (PEM or PFX); every export is written to the audit log first. Can need four-eyes approval |

See [ROLES.md](ROLES.md). Every change is in the audit log.

## Turning it off

Create `/etc/hyperx-rmm/remote/certificates.disabled` to switch Certificate Management off (the pages say so);
delete it to switch it back on. The alerts timer is `hyperx-rmm-certs.timer`.

## Backups

Certificates, keys, accounts and settings are in `/var/lib/hyperx-rmm/remote/vault/certs.sqlite3` and are part of
the nightly self-backup. Private keys and DNS credentials in it are sealed with the vault key, so a restore checks
that the two belong together.
