# Releases and updates

HX RMM ships as **one cumulative release**. Each release carries every component. Installing it from Update
Center brings all of them up to date at once. Nobody installs components one by one.

## Versions

A version reads `MAJOR.MINOR.PATCH-BuildNNN`, for example `1.0.0-Build001`.

- The **build number** goes up by one with every release, pre-releases included.
- Every **component** (platform, dashboard, sign-in, Command and Patch Center, remote access, Update Center, agent,
  Proxmox, mirror status) has its own version in [`RELEASE.json`](../RELEASE.json). A component's version changes
  only in a release that changes it. Its build number is the release it last changed in. Update Center lists the
  components under the installed version and under every offered update.
- The **RMM version moves at least as far as its largest component change**. If the agent gets a minor bump, RMM
  gets at least a minor bump too.
- HX RMM 1.0 starts every component at `1.0.0-Build001`.

The agent also has an internal **update number** (`VERSION` in `linux-agent.py`, `version` in `windows-agent.ps1`;
`1.0.0` in RMM 1.0). Installed agents accept a new payload only when this number is higher than their own, and
features check it (for example node maintenance needs agent 1.0.0). It is never shown on screen: `agent_labels` in
`RELEASE.json` maps it to the label the dashboard shows, such as `1.0.0-Build001`.

`python3 tools/release.py check` (CI) enforces these rules. The release workflow runs it with `--strict`, which also
refuses a release when a component's files changed without a new version.

## Making a release

```
python3 tools/release.py changed                       # which components changed since the last release
python3 tools/release.py bump                          # patch bumps, a new build number, a CHANGELOG.md entry
python3 tools/release.py bump --component agent=minor  # pick the level per component (the RMM version follows)
```

When the agent changed, first raise its update number in both agent sources and `READY_VERSION` in
`src/command/command.py`. `bump` refuses otherwise. Then write the new entry in `CHANGELOG.md`. Merge the pull
request after that: when `VERSION` changes on `main`, the **Release** workflow builds the release and uploads it to the
release server's files folder, `https://releases.hxrmm.app/v1/files/`:

| File | Contents |
| --- | --- |
| `hxrmm-<VERSION>.tar.gz` | The whole product. It is reproducible: the same files always give the same bytes |
| `hxrmm-<VERSION>-release.json` | Version, component versions, the full changelog, and the archive's size and SHA-256 |
| `hxrmm-<VERSION>-SHA256SUMS` | Checksums of both |

An upload offers the release to nobody. You publish it from your own computer, where the release-signing key lives:

```
python3 tools/release_feed.py publish --key release-signing.key --version <VERSION> --target hxdeploy@<release server> --prerelease
```

`publish` downloads the manifest and the archive, checks one against the other, signs the manifest into the live
`releases.json`, verifies every entry and uploads the new feed. Servers see the release at their next check (every
few hours, or **Check now** in Update Center). Up to 1.12, releases were GitHub releases; the install command in
`README.md` and `docs/INSTALL.md` points at the release server from 2.0.

The workflow needs three repository secrets: `HXDEPLOY_SSH_KEY` (the private key of the `hxdeploy` account, whose
`authorized_keys` limits it to rsync in `/srv/hxrmm` with `rrsync`), `HXDEPLOY_TARGET` (`hxdeploy@<host>`) and
`HXDEPLOY_KNOWN_HOSTS` (the server's host key line). Your own key for `publish` goes in the same `authorized_keys`.

## Pre-releases

To test a build before everyone gets it, run the **Release** workflow by hand (Actions → Release → Run workflow) on
the branch, then publish it with `--prerelease`. Servers list it only in Update Center's **Pre-release builds**
section, so nobody is offered it as a normal update. When the branch merges unchanged, the upload from `main` finds the
same archive already there; run `publish` again without `--prerelease` to make it a general release. If the contents
changed, the workflow refuses the upload: run `bump` again so the release gets a new build.

A build can also be handed over as a file. Upload `hxrmm-<VERSION>.tar.gz` under **Pre-release builds**,
compare the SHA-256 the page shows with the one you were given, and install it.

## What an install does

Update Center downloads the archive and checks it before anything is installed. A release from the HX RMM release
feed must carry a valid Ed25519 signature over its manifest by a key built into Update Center, and the download must
match the manifest's size and SHA-256 (see [HX RMM release feed](#hx-rmm-release-feed)). A 1.x GitHub release must agree
three ways: the manifest, `SHA256SUMS` and GitHub's own asset digest, and only releases made by the release workflow
are accepted. It then starts
`installer/upgrade.py` in its own systemd unit (`hxrmm-upgrade-<job>`), which keeps running when the install
restarts Update Center itself:

1. **Checks**: the archive is an HX RMM release newer than the installed one, and every Python file compiles.
   Command and Patch Center pause until the install ends.
2. **Backup**: program files, units and commands that the install replaces go to `/var/lib/hxrmm/backups`.
   The newest three backups are kept. Settings, keys, accounts and data are never replaced, so they are not part
   of the backup.
3. **Install**: `installer/provision.py install` from the new release, the same as a fresh install.
4. **Services running**: every service that ran before the install must run again within two minutes.
5. **Agents published**: if the agent changed, the new agents are signed and published. Enrolled agents pick them
   up on their own within a few minutes. This replaces the old *Publish agent update* button.

If step 3 or 4 fails, the backup is put back and the services restart. The job ends as **Rolled back**.
**Roll back** on the page (or `hxrmm-upgrade rollback`) restores the newest backup by hand. Agents that
already updated keep their newer version: agents never accept an older payload.

From a shell, as root:

```
hxrmm-upgrade install hxrmm-<VERSION>.tar.gz
hxrmm-upgrade rollback
hxrmm-upgrade backups
hxrmm-upgrade publish-agents
```

## Downloading a release by hand

Every release is on the release server as three files, `https://releases.hxrmm.app/v1/files/hxrmm-<VERSION>.tar.gz`,
`hxrmm-<VERSION>-release.json` and `hxrmm-<VERSION>-SHA256SUMS`. To download and check one (here 2.1.0-Build020):

```
V=2.1.0-Build020
curl -fsSLO https://releases.hxrmm.app/v1/files/hxrmm-$V.tar.gz
curl -fsSLO https://releases.hxrmm.app/v1/files/hxrmm-$V-SHA256SUMS
sha256sum -c --ignore-missing hxrmm-$V-SHA256SUMS
```

`sha256sum` prints `hxrmm-2.1.0-Build020.tar.gz: OK`. Then install it as a new server
(`tar xzf hxrmm-$V.tar.gz && ./hxrmm-$V/installer/install.sh`) or upgrade one (`hxrmm-upgrade install hxrmm-$V.tar.gz`).
The checksum file comes from the same server as the archive; the publisher's signature is in the release feed, and
Update Center checks it for every release it installs.

## GitHub access

Releases up to 1.12 were GitHub releases, and servers up to 1.11 look for updates only there. From 2.0, releases are
published only on the release server and Update Center gets them from the release feed below, so no GitHub access is
needed, even when the GitHub repository is private.
Update Center's **GitHub access** section still accepts a read-only token, for a private fork.

## HX RMM release feed

The one-line installer, `https://releases.hxrmm.app/install.sh` (`installer/bootstrap.sh`, uploaded by the
Install script workflow whenever it changes on main), reads the same feed: it installs the newest general release whose
signature checks out against the key in the script, so publishing to the feed is what changes what new installs get.
Keep its `KEYS` equal to `FEED_KEYS` (the tests check it).

From HX RMM 2.0 on, releases are published at `releases.hxrmm.app` instead of GitHub. Update Center checks both:
GitHub for the releases already there, and the feed at `https://releases.hxrmm.app/v1/releases.json`. A server can
point at another feed, or turn it off, in `/etc/hxrmm/update-center/release-feed.json`:

```
{"url": "https://releases.example.com/v1/", "enabled": true}
```

Each feed entry carries the release manifest as text, an Ed25519 signature over it and the archive's https URL on
the feed's own host. Update Center offers a release only when the signature matches a key in `FEED_KEYS`
(`src/update-center/releases.py`), and installs it only when the download matches the manifest's size and SHA-256.
The private signing key stays with the publisher and is never committed.

`tools/release_feed.py publish` (above) does all of it. Its parts are there for a feed kept somewhere else:

```
python3 tools/release_feed.py sign --key release-signing.key --manifest hxrmm-<VERSION>-release.json \
    --base-url https://releases.hxrmm.app/v1/files/ --feed releases.json
python3 tools/release_feed.py verify --feed releases.json
```

Once the feed answers, a GitHub error (for example because the repository is private) is shown only as a note.

### Releases that install themselves

A release whose `RELEASE.json` has `"upgrade": {"handoff": 1}` and ships `installer/upgrade.py` takes over the install
after this version's checks and backup. The installed upgrade tool runs
`python3 -I <release>/installer/upgrade.py handoff <job dir> <release dir> <archive> <backup name>` while it holds the
upgrade lock, and the new tool installs, checks services, publishes agents, rolls back on failure and finishes the
job's `state.json`. HX RMM 2.0 uses this to move the install to its new paths. Archives named `hxrmm-<VERSION>` are
accepted as well as `hyperx-rmm-<VERSION>`.

## From HyperX RMM 1.x to HX RMM 2.0

HX RMM 2.0 renames the server's folders, units and commands. The upgrade does it in place, from Update Center or
`hyperx-rmm-upgrade install`, and needs nothing from you:

| HyperX RMM 1.x | HX RMM 2.0 |
| --- | --- |
| `/opt/hyperx-rmm`, `/etc/hyperx-rmm`, `/var/lib/hyperx-rmm` | `/opt/hxrmm`, `/etc/hxrmm`, `/var/lib/hxrmm` |
| `/usr/local/libexec/hyperx-rmm`, `/var/backups/hyperx-rmm` | `/usr/local/libexec/hxrmm`, `/var/backups/hxrmm` |
| `hyperx-rmm-*.service` and `.timer` | `hxrmm-*.service` and `.timer` (the `hx*` units keep their names) |
| `hyperx-rmm-backup`, `hyperx-rmm-upgrade` and the other commands | `hxrmm-backup`, `hxrmm-upgrade`, … |
| Docker container `hyperx-rmm-npm` | `hxrmm-npm` (same Nginx Proxy Manager data) |

The 1.x upgrade tool checks the release and takes its usual backup, then hands over to the 2.0 installer
(`installer/layout.py`), which stops the services, renames the folders on the same disk and leaves a link at each old
path. Anything that still names an old path or command keeps working through 2.x. If the install fails, the 1.x
layout and the backup are put back automatically, and **Roll back** in Update Center does the same later.

Self-backups made by 1.x (`hyperx-rmm-*.hxbak`) restore into the new folders, and backup copies keep their
retention across both names.

### Agents

Agents move themselves when they take the 2.0 agent update; nothing needs doing on the devices.

| | HyperX RMM 1.x | HX RMM 2.0 |
| --- | --- | --- |
| Linux and macOS | `/opt/hyperx-agent`, `/var/log/hyperx-agent.log` | `/opt/hxagent`, `/var/log/hxagent.log` |
| Linux Help app | `/opt/hyperx-help`, `/var/lib/hyperx-help` | `/opt/hxhelp`, `/var/lib/hxhelp` |
| macOS LaunchDaemons | `com.hyperx.agent.*` | `app.hxrmm.agent.*` |
| Windows | `C:\ProgramData\HyperXAgent`, `HyperXHelp` | `C:\ProgramData\HXAgent`, `HXHelp` |
| Windows tasks | `HyperX Agent Heartbeat`, `Patch`, `Update`, `Command`, `HyperX Anti-Virus`, `HyperX Help` | `HX Agent …`, `HX Anti-Virus`, `HX Help` |
| Windows MSI | `HyperX-Agent.msi` | `HX-Agent.msi` (same upgrade code: it replaces the 1.x MSI) |

On Linux and macOS the first heartbeat of the new agent renames its folders and leaves a link at each old path, then
points its units or LaunchDaemons at the new ones. On Windows it copies its folder (links such as file backup's
shadow-copy links are skipped), registers its tasks under the new names and removes the old ones; a later heartbeat
removes the old folder and Help app, after moving any help request not sent yet. If a step fails, the agent keeps
running from its old folder and tries again on the next heartbeat. An agent installed from the 1.x MSI gets the new
uninstaller in that MSI's folder, so removing the MSI still removes the agent. New certificates installed by SSL
automation go to `/etc/ssl/hxrmm` on Linux; existing targets keep their paths.
