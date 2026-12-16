# Active Directory, Entra ID and OpenID Connect sign-in

People can sign in to HyperX RMM with their on-premises Active Directory account, their Microsoft Entra ID account,
an account at any OpenID Connect provider (authentik, Keycloak, Okta and others), or a local account. Set it up at
**Administration › User Management**, on the **Active Directory**, **Entra ID** and **OpenID Connect** tabs. Each tab is
a step-by-step wizard with a GUI and a CLI way to do every step on the directory or provider side. **Integrations ›
All integrations** has a card that leads there.

## Roles

| Role | Can |
| --- | --- |
| Administrator | Everything |
| Read-only | See every page. Cannot run commands, open remote sessions (terminal, desktop, file transfer), run scripts, install updates or change any setting. Every service refuses their changes (`hxrbac.gate`), and the consoles hide the buttons and make the forms read-only for them (`src/identity/readonly.js` and `readonly.css`). |
| Custom roles | Chosen permissions, optionally only on some device groups, optionally with four-eyes approval. See [ROLES.md](ROLES.md). |

Local accounts get their role on the Users tab. Directory accounts get it from their groups at every sign-in (a group
can map to a custom role too); when someone is in several mapped groups, Administrator wins, then the first mapped
custom role, then Read-only. A role change ends the person's open sessions. Someone in
no mapped group cannot sign in, and their open sessions end at their next sign-in attempt.

## Active Directory

- One service account (a normal domain user) looks people up. Passwords are checked by binding as the person.
- LDAPS (port 636) or StartTLS (port 389) only. The domain controller's certificate is checked against the system CAs,
  a pasted CA certificate, or a SHA-256 fingerprint the administrator confirmed in the wizard.
- Nested groups work (`LDAP_MATCHING_RULE_IN_CHAIN`). The primary group (Domain Users) cannot be mapped.
- People type `name`, `DOMAIN\name` or `name@domain`. After the Windows password they use the HyperX RMM authenticator
  code, exactly like local accounts (set up at their first sign-in).
- Expired, must-change, locked and disabled Windows accounts get a clear message.

## Entra ID

- OpenID Connect authorization code flow with PKCE, single tenant, one app registration with one client secret.
- Roles from the groups claim (group object IDs) or the app roles claim. For people in more than 200 groups, map an
  app role.
- Multifactor authentication is Entra ID's job (Conditional Access or security defaults); HyperX RMM does not ask
  for its own code after a Microsoft sign-in.
- The wizard warns 30 days before the client secret expires when its expiry date is recorded.
- The RMM server needs outbound HTTPS to `login.microsoftonline.com`.

## OpenID Connect (authentik, Keycloak, Okta, Entra ID and others)

- Authorization code flow with PKCE (S256) and a confidential client: one client ID and one client secret. The
  provider's endpoints come from `ISSUER/.well-known/openid-configuration`, whose `issuer` must be the configured one.
- The ID token's signature is checked: RS256/RS384/RS512 against the provider's published keys (`jwks_uri`, read again
  when the provider rotates its keys), HS256/HS384/HS512 against the client secret. Unsigned tokens are refused. Other
  algorithms (ES256, PS256, EdDSA) rely on the token coming straight from the token endpoint over verified TLS, as
  OpenID Connect Core 3.1.3.7 allows. Issuer, audience (`azp` too when there are several), expiry, not-before and
  the nonce are checked as well.
- **Roles from one claim**, normally `groups`. Nested claims use dots, such as Keycloak's `realm_access.roles`. A
  Keycloak full group path (`/HyperX RMM Administrators`) matches a mapping without the slash. When the ID token has
  no such claim, HyperX RMM asks the provider's user info endpoint (only for the same `sub`). The higher role wins;
  someone in no mapped group cannot sign in and their open sessions end.
- The wizard has presets for **authentik**, **Keycloak**, **Okta**, **Microsoft Entra ID** and **Other provider**, each
  with GUI steps and, where the provider has one, a CLI (`kcadm.sh` for Keycloak, the management API with `curl` for
  Okta, the Azure CLI for Entra ID; authentik has no CLI for this, so the CLI tab checks the issuer). The **Connect**
  step has its own CLI tab: `hxoidc.py set` on the RMM server does the whole setup from a terminal.
- **Multifactor authentication is the provider's job**, as with Entra ID. Optionally HyperX RMM refuses sign-ins the
  provider does not report as multifactor: the `amr` claim must say `mfa` or name two kinds of factor (RFC 8176).
  Turn this on only after checking that your provider sends `amr`.
- A provider with a certificate from your own CA: paste the CA certificate (PEM) in the wizard. HTTPS only.
- The person's account name is the part before `@` of the user name claim (`preferred_username` by default). The
  account is tied to the provider's `sub` and issuer, so a renamed person keeps their HyperX RMM account.
- The RMM server needs outbound HTTPS to the provider. The redirect URI is `https://RMM-ADDRESS/auth/sso/oidc/callback`.
- **Test connection** reads the configuration and keys and proves the client ID and secret with a client
  credentials request (a refused grant such as `unauthorized_client` still means the credentials were accepted). Nothing
  changes at the provider. Saving needs a passing test.

Command line (as root on the RMM server):

```
python3 /opt/hyperx-rmm/identity/hxoidc.py status
python3 /opt/hyperx-rmm/identity/hxoidc.py test
python3 /opt/hyperx-rmm/identity/hxoidc.py set --provider keycloak --issuer https://keycloak.example.com/realms/example \
  --client-id hyperx-rmm --map 'HyperX RMM Administrators=admin' --map 'HyperX RMM Read-only=viewer' --enable
python3 /opt/hyperx-rmm/identity/hxoidc.py disable
```

`set` asks for the client secret (or reads it from standard input), tests, and saves only when the test passes.

## Break-glass

Local accounts always keep working. The last enabled local administrator can be neither disabled nor demoted. If a
directory setting goes wrong, sign in with the local administrator, or on the server as root:

```
python3 /opt/hyperx-rmm/identity/hxdirectory.py status
python3 /opt/hyperx-rmm/identity/hxdirectory.py disable ad      # or: disable entra
python3 /opt/hyperx-rmm/identity/hxdirectory.py check-ad alice  # would alice get in, and with which role?
python3 /opt/hyperx-rmm/identity/hxoidc.py disable              # OpenID Connect
```

## Files

- `/etc/hyperx-rmm/identity/directory/directory.json` (owner `hxops-identity`, mode 0600): both configurations,
  including the service account password and the client secret.
- `/etc/hyperx-rmm/identity/directory/oidc.json` (owner `hxops-identity`, mode 0600): the OpenID Connect settings,
  including its client secret. The secret is never sent back to a browser.
- Directory accounts are stored in `/var/lib/hyperx-rmm/identity/users.json` with `source` `ad`, `entra` or `oidc` and the
  directory's ID for the person, so a renamed account keeps its HyperX RMM account. A directory person whose name is
  already taken (for example by a local account) gets `name-ad`, `name-entra` or `name-oidc`; a local account is never taken over.
