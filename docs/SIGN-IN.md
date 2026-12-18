# Signing in: passwords, authenticator codes and passkeys

Local accounts and Active Directory accounts sign in with a password and then a second factor. Accounts from Entra ID
or another OpenID Connect provider sign in at that provider instead, with its own second factor.

## Authenticator app

The first sign-in shows a QR code for an authenticator app (Microsoft Authenticator, Google Authenticator or any TOTP
app) and then ten recovery codes. Each later sign-in asks for the current 6-digit code, or one recovery code.
**Users › Move 2FA to a new phone** starts again on a new phone; an Administrator can **Reset 2FA** for someone else.

## Passkeys

A passkey (Windows Hello, Touch ID or Face ID, a phone, or a security key such as a YubiKey) can replace the 6-digit
code after the password. The authenticator app keeps working too, so a lost passkey never locks anyone out.

To add one, open **Users**, go to **Your passkeys**, give it a name such as *Work laptop*, enter a current
authenticator code and press **Add a passkey**. Follow the browser's prompt. Up to ten passkeys per account.

To use one, sign in with your password as usual, then press **Use a passkey** instead of typing the code.

- The passkey belongs to the dashboard's address (its host name). Moving HyperX RMM to another host name means adding
  passkeys again; the authenticator code still works in the meantime.
- **Remove** next to a passkey deletes it. **Reset 2FA** (by an Administrator) or **Move 2FA to a new phone** also
  removes every passkey of that account.
- Each sign-in checks the browser's answer against a challenge that this server issued for this sign-in, the
  dashboard's address, and the passkey's public key. When the passkey keeps a counter, it must go up each time; a
  counter that goes back is refused, as it suggests a copied passkey.
- Adding and removing passkeys, and signing in with one, are recorded in the audit log.

Passkeys need the `python3-cryptography` package on the server, which the installer adds.
