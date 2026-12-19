# HyperX RMM: rules for contributors and coding agents

HyperX RMM is a source-available remote monitoring and management server, free for non-commercial use (PolyForm
Noncommercial 1.0.0).

## Non-negotiable

1. **No lab data.** Never add host names, IP addresses, domains, share names, Docker stack names, e-mail addresses,
   tokens or paths from any real site. Use `example.com`, `192.0.2.0/24` (RFC 5737) and names such as `FS01`.
   `python3 tools/check_lab_data.py` must pass; CI enforces it.
2. **No secrets.** Keys, tokens and passwords live only on the installed server (`/etc/hyperx-rmm/`, mode 0600),
   never in the repository.
3. **Settings, not constants.** Anything that differs between installs is read through `src/common/hxsettings.py`
   (or a module-specific file in `/etc/hyperx-rmm/`), never hardcoded.
4. **One cumulative release.** Every release carries every component; see `docs/RELEASES.md`. Start a release
   with `python3 tools/release.py bump`: it also puts the new version in the install command of `README.md` and
   `docs/INSTALL.md`, which must always name the current public release (`tools/release.py check` enforces it).
5. **Scope.** The core supports Windows and Linux agents. Proxmox and every other integration (Synology, Portainer,
   mirrors) are optional, added through a setup wizard, and never required for the core to
   install or run.

## Conventions

- Python 3 standard library where possible (aiohttp for Identity and the Remote broker). SQLite for state.
- Services listen on 127.0.0.1 and are published only through Nginx Proxy Manager.
- The console has a dark and a light theme. The light one is generated: after changing any console stylesheet (or the
  stylesheets a page links), run `python3 tools/build_theme.py`; the tests fail while it is out of date. Hand-made
  light-theme exceptions go in `src/ops/web/theme.css` under `:root[data-theme=light]`.
- Agent sources keep `__HX_*__` placeholders; `src/agent-release/prepare_payload.py` fills them before signing.
- Run `python3 -m unittest discover -s tests`, `python3 tools/release.py check` and the lab-data check before opening
  a pull request.
- Changes land through pull requests; the owner approves every merge.
- When the owner is asked to test on a VM, give the exact commands to paste, assuming a clean Debian 13 system
  (including how to download the build). No "follow the doc" steps.
