"""HX POSTURE 1.0: security posture of every agent, for the Posture page.

Agents report facts (protocol.validate_posture); this module decides what is healthy, a warning or critical, using
/etc/hyperx-rmm/ops/posture.json when an administrator has written one. Read-only: nothing here changes a device,
and nothing is remediated automatically.
"""
import fnmatch, json, pathlib, time
import protocol as p

CONF = pathlib.Path('/etc/hyperx-rmm/ops/posture.json')
OUT = pathlib.Path('/var/lib/hyperx-rmm/ops/posture.json')
CHECKS = ('antivirus', 'firewall', 'encryption', 'secure_boot', 'admins', 'updates')
SEVERITIES = ('critical', 'warning', 'off')
DEFAULTS = {
    # What a failed check raises: critical, warning or off ("off" still shows the finding, as information).
    'severity': {'antivirus': 'critical', 'firewall': 'warning', 'encryption': 'warning', 'secure_boot': 'warning',
                 'admins': 'warning', 'updates': 'warning'},
    'signature_warning_hours': 72,     # Microsoft Defender signatures older than this: warning
    'signature_critical_hours': 168,   # ... older than this: the antivirus severity
    'admin_allow': [],                 # names expected in Administrators or with sudo rights; * and ? allowed
    'unattended_upgrades': 'required',  # required, forbidden (patching only through Patch management) or either
    'stale_hours': 3,                  # a posture report older than this is shown as stale
}
LEVELS = {'critical': 0, 'warning': 1, 'unknown': 2, 'info': 3, 'healthy': 4, 'na': 5}


def settings(path=CONF):
    cfg = json.loads(json.dumps(DEFAULTS))
    try:
        raw = p.read_json(path, 65536) if path.exists() else {}
    except (OSError, ValueError):
        raw = {}
    if not isinstance(raw, dict):
        return cfg
    sev = raw.get('severity')
    if isinstance(sev, dict):
        for k, v in sev.items():
            if k in CHECKS and v in SEVERITIES:
                cfg['severity'][k] = v
    for k, hi in (('signature_warning_hours', 8760), ('signature_critical_hours', 8760), ('stale_hours', 168)):
        if type(raw.get(k)) is int and 1 <= raw[k] <= hi:
            cfg[k] = raw[k]
    if cfg['signature_critical_hours'] < cfg['signature_warning_hours']:
        cfg['signature_critical_hours'] = cfg['signature_warning_hours']
    allow = raw.get('admin_allow')
    if isinstance(allow, list):
        cfg['admin_allow'] = [x for x in allow if isinstance(x, str) and 0 < len(x) <= 160][:200]
    if raw.get('unattended_upgrades') in ('required', 'forbidden', 'either'):
        cfg['unattended_upgrades'] = raw['unattended_upgrades']
    return cfg


def cell(level, text, detail=()):
    return dict(level=level, text=text, detail=[d for d in detail if d])


def failed(check, cfg, text, detail=()):
    sev = cfg['severity'][check]
    return cell('info' if sev == 'off' else sev, text, detail)


def hours(h):
    return f'{h} h' if h < 48 else f'{h // 24} days'


def antivirus(r, cfg):
    d = r.get('defender')
    if d is None:
        return cell('unknown', 'No data')
    others = d.get('others', [])
    good = [o['name'] for o in others if o['enabled'] and o['current']]
    stale = [o['name'] for o in others if o['enabled'] and not o['current']]
    lines = [f"Also registered: {o['name']} ({'on' if o['enabled'] else 'off'}, {'up to date' if o['current'] else 'out of date'})" for o in others]
    if d['present']:
        mode = d.get('mode') or ''
        lines.insert(0, 'Microsoft Defender: ' + ', '.join(x for x in (
            ('mode ' + mode) if mode else '', 'real-time protection ' + ('on' if d.get('realtime') else 'off'),
            'tamper protection ' + ('on' if d.get('tamper') else 'off'),
            ('signatures ' + d['signature_version']) if d.get('signature_version') else '') if x))
        active = d.get('antivirus') and d.get('realtime') and 'passive' not in mode.lower()
        if active:
            age = d.get('signature_age_hours')
            if age is None:
                return cell('warning', 'Defender · age unknown', lines)
            if age > cfg['signature_critical_hours']:
                return failed('antivirus', cfg, 'Signatures ' + hours(age) + ' old', lines)
            if age > cfg['signature_warning_hours']:
                return cell('warning', 'Signatures ' + hours(age) + ' old', lines)
            return cell('healthy', 'Defender · ' + hours(age) + ' old', lines)
    if good:
        return cell('healthy', good[0] + ' on', lines)
    if stale:
        return failed('antivirus', cfg, stale[0] + ' out of date', lines)
    if d['present'] and 'passive' in (d.get('mode') or '').lower():
        return cell('warning', 'Defender passive, no other antivirus reported', lines + ['Windows Server does not report other antivirus products. Check the product that put Defender in passive mode.'])
    if d['present']:
        return failed('antivirus', cfg, 'Defender real-time protection off' if d.get('antivirus') else 'Defender antivirus off', lines)
    return failed('antivirus', cfg, 'No antivirus reported', lines)


def firewall(r, cfg, kind):
    f = r.get('firewall')
    if f is None:
        return cell('unknown', 'No data')
    if kind == 'macos':   # HX MACOS 1.0: the application firewall
        lines = [f"Application firewall {'on' if f['enabled'] else 'off'}", f"Stealth mode {'on' if f['stealth'] else 'off'}",
                 f"Block all incoming connections {'on' if f['block_all'] else 'off'}"]
        return cell('healthy', 'On' + (', stealth' if f['stealth'] else ''), lines) if f['enabled'] else failed('firewall', cfg, 'Application firewall off', lines)
    if kind == 'linux':
        lines = [f"ufw {f['ufw']}", f"firewalld {f['firewalld']}",
                 {'drop': 'Inbound traffic that matches no rule is dropped', 'accept': 'Inbound traffic that matches no rule is accepted',
                  'none': 'No input filter chain', 'unknown': 'Packet filter not readable'}[f['input']], f"{f['rules']} packet filter rules"]
        if f['ufw'] == 'active':
            return cell('healthy', 'ufw active', lines)
        if f['firewalld'] == 'running':
            return cell('healthy', 'firewalld running', lines)
        if f['input'] == 'drop':
            return cell('healthy', 'nftables, inbound dropped', lines)
        if f['input'] == 'unknown':
            return cell('unknown', 'Not readable', lines)
        return failed('firewall', cfg, 'No host firewall', lines)
    prof, active = f['profiles'], f['active']
    if not prof:
        return cell('unknown', 'No profiles reported')
    inbound = {'block': ', blocks inbound connections by default', 'allow': ', ALLOWS inbound connections by default'}
    lines = [f"{n}: {'on' if x['enabled'] else 'OFF'}" + inbound.get(x['inbound'].lower(), '') + (' (in use)' if n in active else '')
             for n, x in sorted(prof.items())]
    off = sorted(n for n, x in prof.items() if not x['enabled'])
    open_ = sorted(n for n, x in prof.items() if x['enabled'] and x['inbound'].lower() == 'allow')
    if [n for n in off if n in active] or (off and not active):
        return failed('firewall', cfg, 'Off: ' + ', '.join(off), lines)
    if off:
        return cell('warning', ', '.join(off) + ' off (not in use)', lines)
    if open_:
        return cell('warning', 'Inbound allowed: ' + ', '.join(open_), lines)
    return cell('healthy', 'On' + (' (' + ', '.join(active) + ')' if active else ''), lines)


CONVERSION = ('not encrypted', 'encrypted', 'encrypting', 'decrypting', 'encryption paused', 'decryption paused')


def encryption(r, cfg, kind):
    if kind == 'macos':
        v = r.get('filevault')
        if v in (None, 'unknown'):
            return cell('unknown', 'No data' if v is None else 'Unknown')
        if v == 'on':
            return cell('healthy', 'FileVault on')
        if v == 'encrypting':
            return cell('warning', 'FileVault encrypting', ['FileVault is turned on and still encrypting the disk.'])
        return failed('encryption', cfg, 'FileVault ' + ('decrypting' if v == 'decrypting' else 'off'), ['Turn on FileVault in System Settings > Privacy & Security.'])
    if kind == 'linux':
        if r.get('container'):
            return cell('na', 'Container')
        rows = r.get('encryption')
        if rows is None:
            return cell('unknown', 'No data')
        if not rows:
            return cell('unknown', 'No file systems found')
        name = {'luks': 'LUKS', 'dm-crypt': 'dm-crypt', 'zfs': 'ZFS encryption', 'none': 'not encrypted', 'unknown': 'unknown'}
        lines = [f'{m}: {name[v]}' for m, v in rows]
        plain = [m for m, v in rows if v == 'none']
        if plain:
            return failed('encryption', cfg, 'Not encrypted: ' + ', '.join(plain), lines)
        if all(v == 'unknown' for _, v in rows):
            return cell('unknown', 'Not readable', lines)
        kinds = sorted({name[v] for _, v in rows if v != 'unknown'})
        return cell('healthy', ', '.join(kinds), lines)
    b = r.get('bitlocker')
    if b is None:
        return cell('unknown', 'No data')
    if not b['available']:
        return failed('encryption', cfg, 'BitLocker not installed', ['The BitLocker feature is not installed, so no volume can be encrypted.'])
    vols = sorted(b['volumes'], key=lambda v: (not v['os'], v['mount']))
    if not vols:
        return cell('unknown', 'No fixed volumes reported')
    lines = [f"{v['mount']} {'Windows' if v['os'] else 'data'} volume: protection {('off', 'on', 'unknown')[v['protection']]}"
             + (f", {CONVERSION[v['conversion']]}" if v['conversion'] is not None else '') for v in vols]
    plain = [v['mount'] for v in vols if v['protection'] != 1 and v['conversion'] in (0, 3, 5)]
    if plain:
        return failed('encryption', cfg, 'Not encrypted: ' + ', '.join(plain), lines)
    busy = [v['mount'] for v in vols if v['conversion'] in (2, 4)]
    if busy:
        return cell('warning', 'Encrypting: ' + ', '.join(busy), lines)
    suspended = [v['mount'] for v in vols if v['protection'] == 0]
    if suspended:
        return cell('warning', 'Protection suspended: ' + ', '.join(suspended), lines)
    if any(v['protection'] == 2 for v in vols):
        return cell('unknown', 'Locked or unknown volumes', lines)
    return cell('healthy', 'BitLocker on (' + ', '.join(v['mount'] for v in vols) + ')', lines)


def secure_boot(r, cfg, kind=None):
    if kind == 'macos':   # System Integrity Protection plays the part of Secure Boot on a Mac
        v = r.get('sip')
        if v in (None, 'unknown'):
            return cell('unknown', 'No data' if v is None else 'Unknown')
        if v == 'on':
            return cell('healthy', 'System Integrity Protection on')
        return failed('secure_boot', cfg, 'System Integrity Protection off', ['csrutil reports SIP disabled. Turn it on again from macOS Recovery (csrutil enable).'])
    v = r.get('secure_boot')
    if v is None or v == 'unknown':
        return cell('unknown', 'No data' if v is None else 'Unknown')
    if v == 'container':
        return cell('na', 'Container')
    if v == 'on':
        return cell('healthy', 'On')
    if v == 'bios':
        return failed('secure_boot', cfg, 'BIOS boot', ['The device starts in legacy BIOS mode. Secure Boot needs UEFI firmware (OVMF on a Proxmox VM).'])
    return failed('secure_boot', cfg, 'Off', ['UEFI firmware with Secure Boot turned off or not set up.'])


def allowed(name, cfg):
    short = name.split('\\')[-1]
    return any(fnmatch.fnmatchcase(n.lower(), pat.lower()) for pat in cfg['admin_allow'] for n in (name, short))


def admins(r, cfg, kind):
    a = r.get('admins')
    if a is None:
        return cell('unknown', 'No data')
    if kind == 'windows':
        members, extra, lines = a['members'], [], []
        for m in members:
            # Expected by default: the built-in Administrator (RID 500), Domain Admins (RID 512) and the Entra ID
            # roles Windows adds when a device joins (groups with S-1-12-1 SIDs).
            builtin = m['sid'].endswith('-500') or m['sid'].endswith('-512') or (m['sid'].startswith('S-1-12-1-') and m['type'].lower() == 'group')
            ok = builtin or allowed(m['name'], cfg)
            lines.append(f"{m['name']} ({', '.join(x for x in (m['type'], m['source']) if x)})" + ('' if ok else ' · review'))
            if not ok:
                extra.append(m['name'])
        if a['domain_controller']:
            lines.insert(0, 'Domain controller: this is the domain\'s built-in Administrators group.')
        count = f"{len(members)} member{'s' if len(members) != 1 else ''}"
        if extra:
            return failed('admins', cfg, f'{count}, {len(extra)} to review', lines)
        return cell('healthy', count, lines)
    lines, extra = [], set()
    for u in a['uid0']:
        lines.append(f'{u}: user ID 0 (full root rights)')
    for g, members in sorted(a['groups'].items()):
        for u in members:
            ok = allowed(u, cfg)
            lines.append(f'{u}: member of {g}' + ('' if ok else ' · review'))
            if not ok:
                extra.add(u)
    for who, nopasswd in a['sudoers']:
        if who in ('%sudo', '%wheel', '%admin'):
            continue
        ok = allowed(who, cfg)
        lines.append(f'{who}: sudoers rule' + (' without password' if nopasswd else '') + ('' if ok else ' · review'))
        if not ok:
            extra.add(who)
    if a['uid0']:
        lev = 'info' if cfg['severity']['admins'] == 'off' else 'critical'
        return cell(lev, 'Second root account: ' + ', '.join(a['uid0']), lines)
    people = {u for m in a['groups'].values() for u in m} | {w for w, _ in a['sudoers'] if w not in ('%sudo', '%wheel', '%admin')}
    if not people:
        return cell('healthy', 'Only root', lines)
    count = f"{len(people)} with sudo"
    if extra:
        return failed('admins', cfg, f'{count}, {len(extra)} to review', lines)
    return cell('healthy', count, lines)


def updates(r, cfg, kind):
    if kind == 'windows':
        return cell('na', 'Patch management')
    u = r.get('updates')
    if u is None:
        return cell('unknown', 'No data')
    lines = [u['detail']] if u['detail'] else []
    if u['enabled'] is None:
        return cell('unknown', 'Not supported', lines)
    tool = {'apt': 'unattended-upgrades', 'dnf': 'dnf-automatic', 'softwareupdate': 'Automatic macOS updates'}.get(u['manager'], 'Automatic updates')
    lines.insert(0, tool + (' is on' if u['enabled'] else ' is installed but off' if u['installed'] else ' is not installed'))
    state = 'On' if u['enabled'] else 'Off' if u['installed'] else 'Not installed'
    want = cfg['unattended_upgrades']
    if want == 'either':
        return cell('info', state, lines)
    if u['enabled'] == (want == 'required'):
        return cell('healthy', state, lines)
    if want == 'forbidden':
        return failed('updates', cfg, state, lines + ['This server approves updates in Patch management; automatic installs bypass that.'])
    return failed('updates', cfg, state, lines)


def gatekeeper(r, cfg):
    v = r.get('gatekeeper')
    lines = ['XProtect is built into macOS and cannot be turned off; Gatekeeper decides which apps may open.']
    if v in (None, 'unknown'):
        return cell('unknown', 'No data' if v is None else 'Unknown', lines)
    return cell('healthy', 'XProtect, Gatekeeper on', lines) if v == 'on' else failed('antivirus', cfg, 'Gatekeeper off', lines + ['spctl reports assessments disabled (spctl --master-enable turns them on).'])


def evaluate(r, kind, cfg):
    av = antivirus(r, cfg) if kind == 'windows' else gatekeeper(r, cfg) if kind == 'macos' else cell('na', 'Not checked on Linux')
    return dict(antivirus=av,
                firewall=firewall(r, cfg, kind), encryption=encryption(r, cfg, kind), secure_boot=secure_boot(r, cfg, kind),
                admins=admins(r, cfg, kind), updates=updates(r, cfg, kind))


def os_name(hb):
    o = (hb or {}).get('os') or {}
    return o.get('pretty') or o.get('caption') or ' '.join(x for x in (o.get('name'), o.get('version_id')) if x) or ''


def build(agents, reports, heartbeats, cfg, now):
    hosts = []
    for host, kind in sorted(agents.items()):
        r = reports.get(host)
        row = dict(name=host, kind=kind, os=os_name(heartbeats.get(host)), sampled=None, state='waiting', level='unknown', checks={})
        if r:
            row.update(sampled=r['sampled'], version=r.get('version'), checks=evaluate(r, kind, cfg))
            fresh = 0 <= now - r['received'] <= cfg['stale_hours'] * 3600
            row['state'] = 'current' if fresh else 'stale'
            row['level'] = min((c['level'] for c in row['checks'].values()), key=LEVELS.get) if fresh else 'unknown'
        hosts.append(row)
    counts = {c: {lev: 0 for lev in LEVELS} for c in CHECKS}
    for h in hosts:
        for c, v in h['checks'].items():
            counts[c][v['level']] += 1
    return dict(schema=1, sampled=now, settings=cfg, hosts=hosts, counts=counts,
                waiting=sum(1 for h in hosts if h['state'] == 'waiting'), stale=sum(1 for h in hosts if h['state'] == 'stale'))


def write(agents, now=None, out=OUT):
    now = time.time() if now is None else now
    result = build(agents, {h: p.report(h, 'posture') for h in agents}, {h: p.report(h, 'heartbeat') for h in agents}, settings(), now)
    p.atomic(out, json.dumps(result, allow_nan=False), 0o644)
    return result
