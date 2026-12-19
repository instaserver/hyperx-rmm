#!/usr/bin/env python3
"""Render the signed agent payloads for this HX RMM server.

Usage: prepare_payload.py OUT_DIR COMMAND_SIGNING_KEY [REMOTE_BROKER_PUBLIC_KEY]

The agent sources in this folder carry placeholders instead of one lab's addresses. This fills them from
/etc/hxrmm/rmm.json (hxsettings) and the server's keys, writes linux-agent.py, windows-agent.ps1 and macos-agent.py to OUT_DIR,
and refuses if any placeholder is left. `hxagent-release publish OUT_DIR` then signs and publishes them.

Placeholders
  __HX_OPS_URL__                https URL chosen in setup (update downloads)
  __HX_SERVER__                 address agents reach this server at over SSH (server_address)
  __HX_SERVER_IP__              IPv4 address this server connects to agents from (server_ip)
  __HX_PROTECTED_RE__           regular expression for Settings > protected hosts ((?!) when none)
  __HX_COMMAND_PEM_B64__        Command signing public key, PEM, for the Linux agent
  __HX_COMMAND_XML_B64__        the same key as .NET RSAKeyValue XML, for the Windows agent
  __HX_REMOTE_PUBLIC_KEY__      Remote broker SSH public key (Linux terminal sessions)
  __HX_HELP_LINUX_B64__         the HX Help app for Linux desktops (linux-help.py), base64
  __HX_HELP_WINDOWS_B64__       the HX Help tray app for Windows (windows-help.ps1), base64
  __HX_MSI_UNINSTALL_B64__      the MSI's uninstaller (windows-msi-uninstall.ps1), base64: a Windows agent moved from
                                HyperX RMM 1.x gives it to the 1.x MSI it came from
"""
import base64, fnmatch, pathlib, re, subprocess, sys
import hxsettings as HXS

HERE = pathlib.Path(__file__).resolve().parent
AGENTS = ('linux-agent.py', 'windows-agent.ps1', 'macos-agent.py')


def protected_re():
    pats = HXS.S['protected_hosts']
    return '|'.join('(?:' + fnmatch.translate(p) + ')' for p in pats) if pats else '(?!)'


def render_text(s, extra=None):
    """Fill the address and policy placeholders (also used for installers, updaters and runners)."""
    values = {'__HX_OPS_URL__': HXS.OPS_URL, '__HX_SERVER__': HXS.SERVER_ADDRESS, '__HX_PROTECTED_RE__': protected_re()}
    # While the URL uses the installer's self-signed certificate, agents pin it (next to the public CAs).
    import hxtls
    tls = hxtls.load()
    values['__HX_TLS_PEM_B64__'] = base64.b64encode(tls['pem'].encode()).decode('ascii') if tls else ''
    values['__HX_TLS_SHA256__'] = tls['sha256'] if tls else ''
    if '__HX_SERVER_IP__' in s:
        if not HXS.SERVER_IP:
            raise ValueError('server_ip is not set in /etc/hxrmm/rmm.json')
        values['__HX_SERVER_IP__'] = HXS.SERVER_IP
    # HX HELP 1.0.0: the end-user app travels inside the signed agent payload, which installs it when it is turned on.
    for k, f in (('__HX_HELP_LINUX_B64__', 'linux-help.py'), ('__HX_HELP_WINDOWS_B64__', 'windows-help.ps1'),
                 ('__HX_MSI_UNINSTALL_B64__', 'windows-msi-uninstall.ps1')):
        if k in s:
            values[k] = base64.b64encode((HERE / f).read_bytes()).decode('ascii')
    values.update(extra or {})
    for k, v in values.items():
        if "'" in v or '"' in v or '\n' in v:
            raise ValueError('Unsafe value for ' + k)
        s = s.replace(k, v)
    return s


def main(out, key, remote=None):
    out = pathlib.Path(out); key = pathlib.Path(key)
    b = lambda x: base64.b64encode(x).decode('ascii')
    pem = subprocess.check_output(['/usr/bin/openssl', 'pkey', '-in', str(key), '-pubout'], timeout=10)
    mod = subprocess.check_output(['/usr/bin/openssl', 'rsa', '-in', str(key), '-noout', '-modulus'], timeout=10).decode().strip().split('=', 1)[1]
    if len(mod) != 768:
        raise ValueError('Command signing key must be RSA 3072')
    xml = ('<RSAKeyValue><Modulus>' + b(bytes.fromhex(mod)) + '</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>').encode()
    extra = {'__HX_COMMAND_PEM_B64__': b(pem), '__HX_COMMAND_XML_B64__': b(xml)}
    if remote:
        sys.path.insert(0, '/opt/hxrmm/command')
        from remote_trust import key as ssh_key
        extra['__HX_REMOTE_PUBLIC_KEY__'] = ssh_key(' '.join(pathlib.Path(remote).read_text().split()[:2]))
    for name in AGENTS:
        s = render_text((HERE / name).read_text(), extra)
        left = sorted(set(re.findall(r'__HX_[A-Z0-9_]+__', s)))
        if left:
            raise ValueError(f'Unreplaced placeholder in {name}: {", ".join(left)}')
        if name.endswith('.py'):
            compile(s, name, 'exec')
        (out / name).write_text(s)
    print('Rendered', ', '.join(AGENTS), 'for', HXS.OPS_URL)


if __name__ == '__main__':
    if len(sys.argv) not in (3, 4):
        raise SystemExit(__doc__)
    main(*sys.argv[1:])
