# Cloudflare Tunnel: reach HyperX RMM from the internet

HyperX RMM normally answers only your private administrator networks. **Integrations › Cloudflare Tunnel** opens the
dashboard and the client portal to the internet without opening a port on your router. You choose who reaches the
sign-in pages:

- **Everyone on the internet.** Only the HyperX RMM sign-in protects the dashboard: password plus two-factor or a
  passkey, which HyperX RMM requires for every local and Active Directory account (single sign-on accounts rely on
  your identity provider's MFA). Customers sign in to the client portal with their
  portal accounts.
- **Only people Cloudflare Access lets in.** Cloudflare signs every visitor in first, and HyperX RMM checks
  Cloudflare's proof of that sign-in on every request, before its own sign-in. Attackers never reach your sign-in
  page. This is the safer choice, and the client portal can still be left open to customers.

```
browser ── [Cloudflare Access] ── Cloudflare ── cloudflared on the RMM server ── Nginx Proxy Manager ── RMM
```

- **Optional.** Nothing changes until you turn it on, and turning it off closes everything again.
- **Same address.** The public hostname is the hostname of your HyperX RMM URL. Inside your network, your DNS keeps
  pointing that name at the server's LAN address. Outside, Cloudflare's DNS points it at the tunnel.
- **Agents do not use the tunnel.** Agents keep their signed SSH channel to the server on port 22, and agent
  downloads, updates and relays still refuse requests that come through Cloudflare. Devices outside your network need
  port 22 forwarded to the server (with the **server address** setting pointing at a public name), a VPN, or an
  [agent relay](HIGH-AVAILABILITY.md).

## What it protects

| Path | Everyone on the internet | Behind Cloudflare Access |
| --- | --- | --- |
| Dashboard, sign-in, Command, remote tools, Update Center, `/api/v1` | Yes, then the HyperX RMM sign-in | Only with a valid Cloudflare Access token |
| Client portal `/portal/` | Yes, then the portal sign-in | Cloudflare Access too, unless you tick **Customers reach the client portal without Cloudflare Access** |
| Agent downloads `/deploy/`, updates `/agents/stable/`, relays `/agents/relay/link` | Never | Never |

These checks happen in two places:

1. **Nginx Proxy Manager** accepts requests that carry Cloudflare headers only from cloudflared on the server itself
   (`127.0.0.1`). From anywhere else they are refused with 403, as before. It passes the visitor's address
   (`CF-Connecting-IP`) on as the client address, so the audit log shows the real address.
2. **Every service** accepts a tunnel request only from cloudflared on the server, for the HyperX RMM hostname. Behind
   Cloudflare Access it also checks the `Cf-Access-Jwt-Assertion` header on every request: an RS256 signature by your team's
   current Access signing keys, the issuer `https://<team>.cloudflareaccess.com`, your application's AUD tag, and the
   expiry. A request without a valid token is refused, whatever its address. The keys are refreshed every hour
   (`hyperx-rmm-tunnel-keys.timer`).

The tunnel token is kept only in `/etc/hyperx-rmm/tunnel/token.env` (root, mode 0600). It is never sent back to your
browser, never written to a job record, and never recorded in the audit log. cloudflared runs as
`hyperx-rmm-tunnel.service` under its own unprivileged user.

## Before you start

- A domain whose DNS is hosted at Cloudflare, and a Cloudflare Zero Trust account. The free plan is enough.
- **Strong, unique passwords** for every HyperX RMM account. HyperX RMM already requires two-factor or a passkey for
  local and Active Directory sign-ins; make sure your single sign-on provider requires MFA too. Without Cloudflare Access, anyone on the internet can reach the sign-in page.
- The server must be able to reach Cloudflare on outbound port 7844 (TCP and UDP).

## Set it up

Open **Integrations › Cloudflare Tunnel** from a computer on an administrator network. The page shows these steps
with your own hostname filled in and copy buttons.

### 1. Create the tunnel

1. In the Cloudflare dashboard, open **Zero Trust › Networks › Tunnels** and choose **Create a tunnel ›
   Cloudflared**. Name it, for example `hyperx-rmm`.
2. Under **Install and run a connector**, copy the command that ends in a long token. You don't have to run it: HyperX
   RMM installs cloudflared from Cloudflare's Debian repository and runs it. If you already ran
   `cloudflared service install`, the wizard switches that service off so the tunnel doesn't run twice.

### 2. Publish the server through it

On the tunnel's **Public Hostname** tab, add a public hostname:

| Field | Value |
| --- | --- |
| Hostname | The hostname of your HyperX RMM URL, for example `rmm.example.com` |
| Service | `HTTPS` and `127.0.0.1:443` (use the IP address, not `localhost`) |
| Additional application settings › TLS › Origin Server Name | The same hostname |
| No TLS Verify | On, while the URL still uses the installer's self-signed certificate |

### 3. Choose who reaches the sign-in pages

Pick **Everyone on the internet** and go on to step 4, or pick **Only people Cloudflare Access lets in** and set up
Cloudflare Access:

1. Open **Zero Trust › Access › Applications**, choose **Add an application › Self-hosted**, and enter the same
   hostname.
2. Add a policy with the action **Allow** for your administrators only, by e-mail address or group. If you can,
   require MFA at your identity provider.
3. Copy the application's **Application Audience (AUD) tag** from its overview, and your **team name** (the `example`
   in `example.cloudflareaccess.com`).
4. Only if customers should reach the client portal without a Cloudflare Access sign-in: add a second
   self-hosted application for the same hostname with the path `portal/`, and a policy with the action **Bypass** for
   Everyone. Then tick the portal box in step 4.

### 4. Turn it on

Paste the tunnel token (or the whole `cloudflared service install …` command) and, behind Cloudflare Access, the team
name and the AUD tag. Then choose **Turn on Cloudflare Tunnel**. Update Center then makes these changes as root, in its own unit:

1. Installs cloudflared from `pkg.cloudflare.com`, if it isn't installed yet.
2. Behind Cloudflare Access: downloads your Access team's signing keys. A wrong team name stops here, and nothing
   else changes.
3. Saves the token (root only).
4. Updates the proxy host's locations in Nginx Proxy Manager. If Nginx refuses them, the old ones stay.
5. Starts `hyperx-rmm-tunnel.service` and waits until cloudflared reports a connection to Cloudflare.

Then open `https://<your hostname>` from outside your network and sign in. Behind Cloudflare Access, Cloudflare asks
you to sign in first.

The tunnel can be changed or turned off only from an administrator network, never through the tunnel itself.
**Turn off the tunnel** stops cloudflared, deletes the saved token and closes Nginx Proxy Manager to Cloudflare
again.

## On the server

```
hyperx-rmm-tunnel status
hyperx-rmm-tunnel setup --no-access                                      # everyone; asks for the token
hyperx-rmm-tunnel setup --team example --aud <AUD tag> [--portal-open]   # behind Cloudflare Access
hyperx-rmm-tunnel setup --team example --aud <AUD tag> --keep-token      # change settings, keep the token
hyperx-rmm-tunnel disable
journalctl -u hyperx-rmm-tunnel
```

## Troubleshooting

| What you see | What to do |
| --- | --- |
| Cloudflare error 1033 or 502 | cloudflared is not connected, or the public hostname's service is wrong. Check `journalctl -u hyperx-rmm-tunnel` and that the service is `HTTPS` `127.0.0.1:443`. |
| 403 from HyperX RMM without Cloudflare Access | The public hostname differs from the HyperX RMM URL's hostname, or the service is not `127.0.0.1:443`. |
| 403 after the Cloudflare Access sign-in | The AUD tag or the team name differs from the Access application, or the Access application does not cover the hostname. Check both on the page, or run `hyperx-rmm-tunnel status`. |
| Cloudflare error 526 or a TLS error | The URL still uses the self-signed certificate: turn on **No TLS Verify** for the public hostname, and set **Origin Server Name** to the hostname. |
| "Not connected" on the page | The token doesn't belong to this tunnel, or outbound port 7844 is blocked. |
| Agents outside your network don't report | Expected: agents don't use the tunnel. See the start of this page. |
