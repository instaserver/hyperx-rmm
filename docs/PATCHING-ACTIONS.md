# Custom Patching Actions

A patching action wraps a device's restart in steps you choose: steps **before the restart**, the restart, then steps
**after** it. Open **Remote Management → Patch management → Patching actions**.

An action runs on every restart of its devices:

- after a patch install that needs a restart (the device then never restarts on its own; the action's restart is used),
- a ring restart in a maintenance window,
- **Restart…** on the Hosts tab,
- **Test run…** on the action, which runs the whole action now, restart included, after a confirmation. Test runs
  are allowed outside a maintenance window.
- a Proxmox VE node's restart in **Virtualization → Node maintenance**: the before steps run before the node's guests
  move away, the after steps once the node and its guests are back (see [PROXMOX.md](PROXMOX.md#rolling-node-maintenance)).
  Test run does not apply to Proxmox VE nodes; run the readiness checks and a maintenance run instead.

Each device has at most one action. One action can cover many devices; "This device" in a step then means the device
that is restarting.

## Gates

| Where | What happens when a step fails |
| --- | --- |
| Before restart | The remaining before steps are skipped and the device is **not restarted**. If at least one before step had passed (something may have been stopped), the after steps run anyway, so it is started again. |
| After restart | The run is marked failed, but every remaining after step still runs. The next restart of that device with an action waits until you choose **Run the failed steps again** or **Mark resolved**. |

A failed run, or a restart that the device refused or did not report back from, sends a notice by e-mail and Teams
when `/etc/hyperx-rmm/notify.json` is set up (the same file Sentinel uses; see below). Every run is kept under
**Run history** with each step's state (passed, failed, skipped), duration, message and output.

## Steps

| Step | What it does | Default time limit |
| --- | --- | --- |
| Run a saved script | Runs a Script Library script on a device. Passes on exit code 0. A Bash script needs Linux devices, a PowerShell script Windows devices. | 10 min |
| Wait for device | Waits until the device's agent reports and its command channel is connected. | 5 min |
| Wait for a TCP port | Waits until `address:port` answers from the RMM server. An empty address means the device's own address. | 5 min |
| Check a mount | Waits until a path on a Linux device is a mounted CIFS, SMB or NFS share (from the expected server, when given) that answers. | 5 min |
| Start or stop a service | A Windows service or a Linux systemd unit. Stop waits until it is stopped; start waits until it runs. SSH and the HyperX agent cannot be stopped. | 5 min |
| Pause | Waits a number of minutes. | |
| Stop or start Portainer stacks | Through the Portainer API. Needs Portainer connected on the Integrations page. | 5 min (stop), 10 min (start) |
| Stop or start Docker containers | Single containers or whole Compose projects on a Docker host (an enrolled Linux agent). | 5 min (stop), 10 min (start) |

Values are carried between steps: a stop step records whether the service was running, and the matching start step
after the restart starts it only if it was (untick **Only if a stop step found it running** to always start it).

The Portainer and Docker steps, their wizards and the templates (**File server** with Portainer stacks or Docker
containers, **Linux service**) are described in [INTEGRATIONS.md](INTEGRATIONS.md).

## How steps reach a device

Steps that touch a device (script, service, mount) run through the Script Library over its existing, audited paths:
root SSH with the managed trust on Linux, the agent's PowerShell session on Windows. Patch Center hands them to the
Remote service over a local socket (`/run/hyperx-remote/actions.sock`, root only). They show up in the Script
Library's run history and in **Users → Remote session audit** with the operator "Patch Center". The browser never
sends a command: steps come from the fixed list above and every setting is checked when you save.

So a device needs what the Script Library needs: Linux SSH trust ready (the agent renews it every few minutes), or on
Windows agent 1.4.9 or later with PowerShell enabled (the default on a new install). If the Script Library is turned
off (`/etc/hyperx-rmm/remote/script-library.disabled`), these steps fail.

## Notifications

`/etc/hyperx-rmm/notify.json` (root only, mode 0600) holds the e-mail and Teams settings for Sentinel and Patch
Center:

```json
{
  "smtp":  {"enabled": true, "host": "smtp.example.com", "port": 587, "security": "starttls",
            "username": "rmm@example.com", "password": "...", "from": "rmm@example.com", "to": ["ops@example.com"]},
  "teams": {"enabled": true, "url": "https://example.webhook.office.com/..."}
}
```

## The old file-server sequence

Patch Center 1.6.0 turns an existing `/etc/hyperx-rmm/patch-dependencies.json` into a **File server** action and the
Portainer connection, once, on its first start. See [INTEGRATIONS.md](INTEGRATIONS.md#moving-from-hyperx-ops).
