# Active Directory and Entra ID sign-in

People can sign in to HyperX RMM with their on-premises Active Directory account, their Microsoft Entra ID account,
or a local account. Set it up at **Ops › Users**, on the **Active Directory** and **Entra ID** tabs. Each tab is a
step-by-step wizard with a GUI and a CLI way to do every step on the Microsoft side.

## Roles

| Role | Can |
| --- | --- |
| Administrator | Everything |
| Read-only | See every page. Cannot run commands, open remote sessions (terminal, desktop, file transfer), run scripts, install updates or change any setting. Every service refuses their changes (`identity_session.read_only`), and the consoles hide the buttons and make the forms read-only for them (`src/identity/readonly.js` and `readonly.css`). |

Local accounts get their role on the Users tab. Directory accounts get it from their groups at every sign-in; the
higher role wins when someone is in several mapped groups. A role change ends the person's open sessions. Someone in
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

## Break-glass

Local accounts always keep working. The last enabled local administrator can be neither disabled nor demoted. If a
directory setting goes wrong, sign in with the local administrator, or on the server as root:

```
python3 /opt/hyperx-rmm/identity/hxdirectory.py status
python3 /opt/hyperx-rmm/identity/hxdirectory.py disable ad      # or: disable entra
python3 /opt/hyperx-rmm/identity/hxdirectory.py check-ad alice  # would alice get in, and with which role?
```

## Files

- `/etc/hyperx-rmm/identity/directory/directory.json` (owner `hxops-identity`, mode 0600): both configurations,
  including the service account password and the client secret.
- Directory accounts are stored in `/var/lib/hyperx-rmm/identity/users.json` with `source` `ad` or `entra` and the
  directory's ID for the person, so a renamed account keeps its HyperX RMM account. A directory person whose name is
  already taken (for example by a local account) gets `name-ad` or `name-entra`; a local account is never taken over.
