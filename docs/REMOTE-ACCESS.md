# Remote access

After installation, every enrolled agent can be reached from **All Agents → a device**. Nothing else needs to be
turned on.

| Tool | Windows | Linux |
| --- | --- | --- |
| Terminal | PowerShell as SYSTEM through the agent's command channel | SSH as root, with a short-lived key the agent grants to this server only |
| Remote desktop | Through the agent, with an on-screen banner for the signed-in user | Not available |
| File transfer and clipboard | In the remote desktop window | Not available (use the terminal) |
| Script Library | PowerShell scripts | Bash scripts |

Scripts can use passwords and keys from the [secrets vault](VAULT.md) (`$HX_SECRET_NAME` in Bash,
`$env:HX_SECRET_NAME` in PowerShell) without the values ever appearing in the script or its history.

Every session is recorded with the operator, device and duration. Open **Administration → User Management → Remote session audit** to see them.

Requirements:

- Windows: any current agent. The terminal needs Windows 10 1809 or Server 2019 or later; remote desktop needs
  64-bit Windows 8 or Server 2012 or later.
- Linux: the device's SSH server must allow root key logins (`PermitRootLogin prohibit-password`, the Debian and
  Ubuntu default). The agent renews the key every few minutes; it only works from this server's address.

## Limiting or turning off remote access

Windows terminal, remote desktop, scripts and patching all need **Remote Management → Command Center → Enable private commands**, which setup turns on. Turning it off there stops them all.

Run these on the HyperX RMM server as root. Changes apply to open sessions within seconds.

```bash
# Windows terminal
sudo hxremote-winshell status
sudo hxremote-winshell only WS01 WS02     # only these devices
sudo hxremote-winshell all                # every enrolled Windows device (the default)
sudo hxremote-winshell disable            # off everywhere

# Windows remote desktop
sudo hxremote-windesk status
sudo hxremote-windesk files off           # no file transfer
sudo hxremote-windesk clipboard off       # no clipboard sync
sudo hxremote-windesk disable             # off everywhere

# Linux terminal and Linux scripts: set "enabled" to false
sudo sed -i 's/"enabled": true/"enabled": false/' /etc/hyperx-rmm/remote/trust-policy.json
```
