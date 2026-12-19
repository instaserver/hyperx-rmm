# Testing a release on a throwaway VM

Each pre-release is checked once on a fresh Debian 13 VM before it becomes a general release. With Proxmox the whole
test is reversible.

1. In Proxmox, create a VM from the Debian 13 netinst ISO (2 CPUs, 4 GB, 20 GB disk) and install Debian with the
   "SSH server" and "standard system utilities" options. Give it a name in DNS, for example `rmm-test.example.com`.
2. Take a snapshot named `clean`.
3. Build the pre-release: in GitHub, **Actions › Release › Run workflow** on the pull request's branch. When it ends,
   its summary names the version it uploaded to the release server, for example `2.0.1-Build017`. It is not offered
   to any server until it is published.
4. In the VM console as root, paste these lines, with that version in the first one:

   ```
   V=2.0.1-Build017
   apt-get update && apt-get install -y curl ca-certificates
   cd /root && rm -rf "hxrmm-$V" "hxrmm-$V.tar.gz" "hxrmm-$V-SHA256SUMS"
   curl -fsSLO "https://releases.hxrmm.app/v1/files/hxrmm-$V.tar.gz"
   curl -fsSLO "https://releases.hxrmm.app/v1/files/hxrmm-$V-SHA256SUMS"
   sha256sum -c --ignore-missing "hxrmm-$V-SHA256SUMS"
   tar xzf "hxrmm-$V.tar.gz" && "./hxrmm-$V/installer/install.sh"
   ```

   `sha256sum` must print `hxrmm-2.0.1-Build017.tar.gz: OK` (with your version) before the installer runs.

5. Open the setup link it prints and finish the wizard. Then check:
   - HX RMM opens at its URL from a computer in the administrator networks, and is refused from anywhere else.
   - The first sign-in asks for two-factor setup, and sign-in works afterwards.
   - Nginx Proxy Manager at `http://<vm-ip>:81` shows one proxy host for the HX RMM URL, status Online, with the
     self-signed certificate.
   - `hxrmm-setup-url` says setup has finished, and port 8440 no longer answers.
   - **Administration › License** shows the 30-day trial (`hxrmm-license status` on the server says the same).
   - `cat /opt/hxrmm/VERSION` names the version you installed.
6. Roll the VM back to `clean` when you are done.

If anything fails, the wizard shows the step and the error. `journalctl -u hxrmm-setup` has the details.

To test an upgrade instead, install the current general release from [INSTALL.md](INSTALL.md) on the clean VM, finish
setup, take a second snapshot, then on the VM as root (after the `V=`, download and `sha256sum` lines above):

```
hxrmm-upgrade install "hxrmm-$V.tar.gz"
```

or upload the archive under **Update Center › Pre-release builds** and compare the SHA-256 the page shows with
`sha256sum "hxrmm-$V.tar.gz"`.
