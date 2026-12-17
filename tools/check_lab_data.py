#!/usr/bin/env python3
"""Fail if lab-specific data from the private HyperX Ops build reaches this repository.

HyperX RMM is the public product. Nothing in it may name the original lab: its hosts, addresses, domain, Docker
stacks or file shares. Run by CI on every pull request, and locally with:  python3 tools/check_lab_data.py

Rules
  1. Private IPv4 addresses (10/8, 172.16/12, 192.168/16, 100.64/10). Documentation uses 192.0.2.0/24 (RFC 5737).
     The default administrator networks in hxsettings.py and examples inside 172.16.0.0/16 are allowed.
  2. Host names in the lab's naming scheme: HX- followed by letters and a two-digit number.
  3. A denylist of lab names (domain, stacks, shares, paths), stored only as SHA-256 prefixes so this file does not
     publish them. To add one: python3 tools/check_lab_data.py --hash "name"
  4. E-mail addresses other than example domains, vCenter's built-in vsphere.local and commit trailers.

Generated output (for example the documentation site) is checked with:  python3 tools/check_lab_data.py --dir _site
"""
import hashlib, ipaddress, pathlib, re, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DENY = {
    '22065e487ef52f9b0f65ecab', 'a277e19c4a7c561cc2942507', '55bf9a95aeb2dfccdf6513a5', '1d86d2ba1573c6a84a9ae1e6',
    '52268af0e03c0dd9120ce91a', '2a69cf197a90c94773139bf1', '6916dbf6e480fb4af8c6c6e9', '748246b39e99021c9aacf703',
    'e88536d92623d4b42bb88d15', '0872bd790780223475fde461', '871308c4e192d66a1bba656f',
}
ALLOWED_NETS = {'10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'}
# Examples of private networks in docs, form hints and tests use 172.16.0.0/16 only (no real site uses it here).
EXAMPLE_NET = ipaddress.ip_network('172.16.0.0/16')
PRIVATE = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10')]
IPV4 = re.compile(r'(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(/\d{1,2})?(?![\d.])')
LAB_HOST = re.compile(r'\bHX-[A-Z]{2,}[0-9]{2}\b', re.I)
TOKEN = re.compile(r'[a-z0-9+_-]+(?:[./][a-z0-9+_-]+)*')
EMAIL = re.compile(r'[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)')
# vsphere.local is the built-in vCenter Single Sign-On domain every vCenter has (user names such as hx-rmm@vsphere.local).
EMAIL_OK = re.compile(r'(?:^|\.)(?:example\.(?:com|org|net)|anthropic\.com)$|^vsphere\.local$', re.I)
SKIP_SUFFIX = ('.png', '.ico', '.jpg', '.jpeg', '.gif', '.woff', '.woff2')


def h(s):
    return hashlib.sha256(s.encode()).hexdigest()[:24]


def files(directory=None):
    if directory is not None:
        base = pathlib.Path(directory).resolve()
        return [p for p in sorted(base.rglob('*')) if p.is_file() and not p.name.endswith(SKIP_SUFFIX)]
    out = subprocess.run(['git', 'ls-files', '-co', '--exclude-standard'], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return [ROOT / f for f in out.splitlines() if f and not f.endswith(SKIP_SUFFIX) and (ROOT / f).is_file()]


def scan(path):
    problems = []
    try:
        text = path.read_text(encoding='utf-8')
    except UnicodeDecodeError:
        return problems
    for no, line in enumerate(text.splitlines(), 1):
        for m in IPV4.finditer(line):
            try:
                a = ipaddress.ip_address(m.group(1))
            except ValueError:
                continue
            if any(a in n for n in PRIVATE) and a not in EXAMPLE_NET and (m.group(1) + (m.group(2) or '')) not in ALLOWED_NETS:
                problems.append((no, 'private IPv4 address ' + m.group(0)))
        for m in LAB_HOST.finditer(line):
            problems.append((no, 'lab host name ' + m.group(0)))
        for m in EMAIL.finditer(line):
            if not EMAIL_OK.search(m.group(1)):
                problems.append((no, 'e-mail address'))
        for tok in TOKEN.findall(line.lower()):
            parts = re.split(r'([./])', tok)
            segs = parts[::2]; seps = parts[1::2]
            for i in range(len(segs)):
                acc = ''
                for j in range(i, len(segs)):
                    acc = segs[j] if j == i else acc + seps[j - 1] + segs[j]
                    for cand in (acc, '/' + acc):
                        if h(cand) in DENY:
                            problems.append((no, 'denylisted lab name (hash ' + h(cand) + ')'))
    return problems


def main():
    if sys.argv[1:2] == ['--hash']:
        print(h(sys.argv[2].lower())); return 0
    directory = sys.argv[2] if sys.argv[1:2] == ['--dir'] and len(sys.argv) > 2 else None
    if directory is not None and not pathlib.Path(directory).is_dir():
        print(f'{directory} is not a directory.'); return 2
    bad = 0
    for f in files(directory):
        if f.resolve() == pathlib.Path(__file__).resolve():
            continue
        shown = f.relative_to(ROOT) if f.is_relative_to(ROOT) else f
        for no, why in scan(f):
            print(f'{shown}:{no}: {why}'); bad += 1
    if bad:
        print(f'\n{bad} lab-data finding(s). HyperX RMM must not contain the private lab\'s names, addresses or paths.')
        return 1
    print('No lab data found.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
