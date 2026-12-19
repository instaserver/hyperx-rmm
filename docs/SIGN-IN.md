# Signing in: passwords, authenticator codes and passkeys

Local accounts and Active Directory accounts sign in with a password and then a second factor. Accounts from Entra ID
or another OpenID Connect provider sign in at that provider instead, with its own second factor.

## Your account security

Click your name at the top right of the dashboard and choose **Security**. Everyone has this page, also Read-only and
custom-role accounts, and it only ever changes your own account:

- **Authenticator apps**: add another app, such as a spare phone, a password manager or a programmable hardware TOTP
  token, so a lost phone never locks you out. A code from any of them signs you in. Up to five per account. Adding one
  needs a current code from an app you already have; removing one is refused while it is your only one. When the first
  app goes, the next one takes its place and keeps your recovery codes.
- **Passkeys and security keys**: see below.
- **Recovery codes**: shows how many are left and makes ten new ones (the old ones stop working) after a current code.
- **Password** (local accounts): change it after entering the current one. Your other sessions end; this one stays.
  Active Directory, Entra ID and single sign-on accounts change their password at the directory.
- **Where you are signed in**: **Sign out everywhere else** ends every other session of your account.
- **Lost every authenticator app?**: after signing in with a recovery code or a passkey, removes every authenticator
  app and passkey and signs you out; the next sign-in shows a new QR code.

Entra ID and OpenID Connect accounts see only their sessions: their provider handles two-factor and passkeys.

## Authenticator app

The first sign-in shows a QR code for an authenticator app (Microsoft Authenticator, Google Authenticator or any TOTP
app) and then ten recovery codes. Each later sign-in asks for the current 6-digit code from any of your authenticator
apps, or one recovery code. An Administrator can **Reset 2FA** for someone else on **Users & roles**.

## Passkeys

A passkey (Windows Hello, Touch ID or Face ID, a phone, or a hardware security key such as a YubiKey) can replace the
6-digit code after the password. The authenticator apps keep working too, so a lost passkey never locks anyone out.

To add one, click your name, choose **Security**, go to **Passkeys and security keys**, pick **This computer or a
phone** or **A security key (USB, NFC or Bluetooth)**, give it a name such as *Work laptop* or *YubiKey 5 NFC*, enter a
current authenticator code and press **Add a passkey**. Follow the browser's prompt: for a security key, insert or tap
it, then touch it or enter its PIN. Up to ten passkeys per account.

To use one, sign in with your password as usual, then press **Use a passkey or security key** instead of typing the code.

### Signing in with a passkey alone

Local accounts can skip the password: on the sign-in page, press **Sign in with a passkey** (or pick the passkey that
the browser offers in the Username box) and confirm with your fingerprint, face or PIN. The passkey has to check you
itself, so it still counts as two factors; a passkey or security key that does not (a security key without a PIN) is
refused and works only after the password.

- The **Without password** column under **Security** says which of your passkeys can do this. A passkey added before
  this feature, or one the browser saved as not discoverable, may need to be removed and added again.
- Active Directory accounts always enter their password first, so the directory can still refuse a disabled account;
  then the passkey replaces the code. Entra ID and OpenID Connect accounts use their provider's passkeys.
- A disabled HX RMM account is refused. Failed attempts are recorded in the audit log and lock the account's passkey and
  code sign-in for 15 minutes after five failures, as wrong codes do.

- The passkey belongs to the dashboard's address (its host name). Moving HX RMM to another host name means adding
  passkeys again; the authenticator code still works in the meantime.
- **Remove** next to a passkey deletes it. **Reset 2FA** (by an Administrator) or **Lost every authenticator app?**
  also removes every passkey and authenticator app of that account. A password reset keeps them.
- Each sign-in checks the browser's answer against a challenge that this server issued for this sign-in, the
  dashboard's address, and the passkey's public key. When the passkey keeps a counter, it must go up each time; a
  counter that goes back is refused, as it suggests a copied passkey.
- Adding and removing passkeys and authenticator apps, new recovery codes, password changes and signing in are
  recorded in the audit log.

Passkeys need the `python3-cryptography` package on the server, which the installer adds.
