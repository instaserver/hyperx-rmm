# Use a trusted certificate for HyperX RMM

A new HyperX RMM server publishes its URL (for example `https://rmm.example.com`) with a **self-signed
certificate**. Everything works with it: agents and the enrollment commands trust exactly that certificate. Browsers
show a warning, though, until you give the URL a trusted certificate.

**Nginx Proxy Manager (NPM) manages the certificates.** HyperX RMM never asks you for one. Whatever certificate NPM
serves for the HyperX RMM URL, HyperX RMM notices within a minute and passes it on to its agents over their own
secure SSH channel. Nothing needs to be reinstalled, and agents never lose contact during the change.

You have three options:

| Option | Use it when | Needs |
| --- | --- | --- |
| [A. Let's Encrypt with Cloudflare DNS](#a-lets-encrypt-with-cloudflare-dns-recommended) | Your domain's DNS is at Cloudflare. Works for servers that are **not** reachable from the internet. | A Cloudflare API token |
| [B. Let's Encrypt with HTTP validation](#b-lets-encrypt-with-http-validation) | The name is in public DNS and port 80 of the server is reachable from the internet | Port 80 forwarded to the server |
| [C. Your own certificate](#c-your-own-certificate) | You already have a certificate (commercial, or from your company's internal CA) | The certificate and its private key |

NPM also supports DNS validation with many other DNS providers. They work like option A; only the token step
differs.

This page is about the HyperX RMM URL itself. To issue, renew and install certificates on the devices you manage
(web servers, IIS, Remote Desktop and more), see [Certificate Management](SSL-AUTOMATION.md).

## Before you start

1. **Open Nginx Proxy Manager** at `http://SERVER-IP:81` (the server's address, port 81). The setup wizard showed
   the e-mail address and password at the end. They are also on the server, readable by root only:

   ```
   sudo cat /etc/hyperx-rmm/npm/admin.json
   ```

2. **Find the HyperX RMM proxy host.** In NPM, open **Hosts → Proxy Hosts**. There is one entry with your HyperX RMM
   name (for example `rmm.example.com`). This is the one you will change.

3. **Never change its Advanced tab.** The setup wizard put the HyperX RMM routing there. Only the SSL tab changes.

## A. Let's Encrypt with Cloudflare DNS (recommended)

Let's Encrypt checks that you own the domain by a temporary DNS record that NPM creates through the Cloudflare API.
No port needs to be open to the internet, so this also works for a server that is only reachable on your network.

### Step 1: Create a Cloudflare API token

1. Sign in to the Cloudflare dashboard at `https://dash.cloudflare.com`.
2. Open **My Profile** (top right) → **API Tokens**, then select **Create Token**.
3. Next to **Edit zone DNS**, select **Use template**.
4. Check the permissions: **Zone → DNS → Edit**.
5. Under **Zone Resources**, choose **Include → Specific zone → your domain** (for example `example.com`).
   Do not give the token access to all zones.
6. Select **Continue to summary**, then **Create Token**.
7. **Copy the token now.** Cloudflare shows it only once. Keep it in your password manager.

### Step 2: Make sure the name exists in DNS

Your HyperX RMM name (for example `rmm.example.com`) must resolve to the server for your computers and agents.
Most setups use an internal DNS record that points to the server's LAN address. A Cloudflare record is **not**
needed for this option; Let's Encrypt only checks a temporary TXT record. If you do add the name in Cloudflare,
set it to **DNS only** (grey cloud), never **Proxied** (orange cloud).

### Step 3: Request the certificate in NPM

1. In NPM, open **SSL Certificates**, then **Add Certificate** (or **Add SSL Certificate**) → **Let's Encrypt**.
2. **Domain Names:** type your HyperX RMM name exactly (for example `rmm.example.com`) and press Enter.
3. Turn on **Use a DNS Challenge**.
4. **DNS Provider:** choose **Cloudflare**.
5. **Credentials File Content:** replace the example with your token:

   ```
   dns_cloudflare_api_token=PASTE-YOUR-TOKEN-HERE
   ```

6. **Propagation Seconds:** enter `60` (or leave it empty).
7. Enter an e-mail address for expiry notices if NPM asks for one, agree to the Let's Encrypt terms, and select
   **Save**.
8. Wait up to two minutes. The certificate then appears in the list with its expiry date. If NPM shows an error,
   see [Troubleshooting](#troubleshooting).

### Step 4: Use the certificate for HyperX RMM

Continue with [Switch the HyperX RMM URL to the new certificate](#switch-the-hyperx-rmm-url-to-the-new-certificate).

NPM renews Let's Encrypt certificates by itself before they expire. HyperX RMM follows each renewal.

## B. Let's Encrypt with HTTP validation

Let's Encrypt connects to `http://YOUR-NAME/` from the internet to check that you own the name.

Requirements:

- The HyperX RMM name is in **public** DNS and points to your public IP address.
- Port **80** of that public address is forwarded to the HyperX RMM server.

Steps:

1. In NPM, open **SSL Certificates**, then **Add Certificate** → **Let's Encrypt**.
2. **Domain Names:** type your HyperX RMM name (for example `rmm.example.com`) and press Enter.
3. Leave **Use a DNS Challenge** off.
4. Enter an e-mail address if asked, agree to the terms and select **Save**.
5. Continue with [Switch the HyperX RMM URL to the new certificate](#switch-the-hyperx-rmm-url-to-the-new-certificate).

Port 80 only answers the Let's Encrypt check and redirects to HTTPS. HyperX RMM itself still answers only the
administrator and agent networks chosen in setup. Close the port forward again if you prefer option A.

## C. Your own certificate

1. In NPM, open **SSL Certificates**, then **Add Certificate** → **Custom Certificate**.
2. **Name:** for example `HyperX RMM`.
3. Upload the **Certificate Key** (private key), the **Certificate** and, if you have one, the
   **Intermediate Certificate** (the chain). The certificate must include your HyperX RMM name.
4. Select **Save**, then continue below.

A certificate from your company's internal CA works too. Agents receive and trust it automatically. Browsers trust it
once your computers trust that CA (usually through group policy).

## Switch the HyperX RMM URL to the new certificate

1. In NPM, open **Hosts → Proxy Hosts**.
2. On the HyperX RMM host (for example `rmm.example.com`), open the menu (**⋮**) and select **Edit**.
3. Open the **SSL** tab.
4. **SSL Certificate:** choose the new certificate.
5. Keep **Force SSL** and **HTTP/2 Support** on. Leave the other settings as they are.
6. Select **Save**. Do not change the **Details** or **Advanced** tabs.
7. Reload HyperX RMM in your browser. The certificate warning is gone.

Within a minute, HyperX RMM sees the new certificate:

- On the **Overview**, the **Getting started** step **Use a trusted certificate** shows as done.
- On **Add an agent**, the install commands go back to normal certificate checks (no pinned key).
- Agents keep reporting without interruption.

You can delete the old self-signed certificate from **SSL Certificates** afterwards (optional).

## Changing or renewing certificates later

Renewals and replacements need no steps in HyperX RMM. About once a minute, HyperX RMM reads the certificate that
NPM serves for its URL:

- **Publicly trusted** (Let's Encrypt or a commercial CA): agents use normal certificate checks.
- **Not publicly trusted** (self-signed or internal CA): HyperX RMM pins exactly that certificate and sends it to
  every agent over its authenticated SSH channel. Only this server's own proxy can set the pin.

## Troubleshooting

**NPM says the DNS challenge failed.** Check that the token has **Zone → DNS → Edit** for the right zone and that
the credentials line reads `dns_cloudflare_api_token=` followed by the token, with no quotes or spaces. Try again
with **Propagation Seconds** set to `120`.

**NPM says the HTTP challenge failed.** Let's Encrypt could not reach port 80. Check the public DNS record and the
port forward, or use option A instead.

**The browser still warns after the switch.** Make sure you chose the new certificate on the HyperX RMM proxy
host's **SSL** tab and saved it, then reload the page. For an internal-CA certificate, your computer must trust that
CA.

**An agent stopped updating after a change.** Agents receive the new certificate within a minute or two through
their SSH channel. If an agent was offline during several certificate changes, it catches up on its next contact.
