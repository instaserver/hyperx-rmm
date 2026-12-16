# Testing a release on a throwaway VM

Each phase is checked once on a fresh Debian 13 VM before it merges. With Proxmox the whole test is reversible.

1. In Proxmox, create a VM from the Debian 13 netinst ISO (2 CPUs, 4 GB, 20 GB disk) and install Debian with the
   "SSH server" and "standard system utilities" options. Give it a name in DNS, for example `rmm-test.example.com`.
2. Take a snapshot named `clean`.
3. In the VM console as root, paste this line. Replace BRANCH with the pull request's branch (or `main`):

   ```
   rm -rf rmm && mkdir rmm && curl -fsSL https://api.github.com/repos/instaserver/hyperx-rmm/tarball/BRANCH | tar xz -C rmm --strip-components=1 && ./rmm/installer/install.sh
   ```

4. Open the setup link it prints and finish the wizard. Then check:
   - Ops opens at the Ops URL from a computer in the administrator networks, and is refused from anywhere else.
   - The first sign-in asks for two-factor setup, and sign-in works afterwards.
   - Nginx Proxy Manager at `http://<vm-ip>:81` shows one proxy host for the Ops URL, status Online, with the
     self-signed certificate.
   - `hyperx-rmm-setup-url` says setup has finished, and port 8440 no longer answers.
5. Roll the VM back to `clean` when you are done.

If anything fails, the wizard shows the step and the error. `journalctl -u hyperx-rmm-setup` has the details.
