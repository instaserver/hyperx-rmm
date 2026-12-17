"""HyperX RMM warning settings: which conditions raise a warning or a critical alert, and at what thresholds.

One file for every feature, /etc/hyperx-rmm/alerts.json (root-owned, world-readable, no secrets in it), written by
Update Center when an administrator saves Settings -> Warnings & thresholds. Read-only users can view it. Every
collector reads it through this module on each run (cached by modification time), so a change applies at the next
collection without a restart. A missing or damaged file means the built-in defaults below, which are the values
HyperX RMM used before this setting existed.

{
  "schema": 1,
  "rules": {"backup.aging": {"severity": "warning", "value": 26}, "patch.pending": {"severity": "off"}},
  "replication_vms": {"105": {"hours": 744, "note": "Replicated monthly"}, "9000": {"hours": 0, "note": "Template"}},
  "smart": {"sensitivity": "normal", "learn_days": 7, "flap_count": 3, "flap_minutes": 60, "storm_devices": 5}
}

severity is what the condition raises: "critical", "warning" or "off" (the row is still shown with its status, but it
counts as healthy: no warning, no Sentinel incident, no notification). It is the same critical/warning scale the
notification channels route on (hxnotify severities). value is the rule's threshold, in the unit RULES gives.

replication_vms sets the expected replication interval of single VMs or containers (by VM ID): hours is how old the
last successful replication may get before the "replication.stale" rule applies; 0 means never warn about its age
(templates and VMs that are replicated by hand). Failed jobs still alert.

smart tunes the smart alerting of HyperX RMM 1.5 (SMART below): how unusual a value must be against a device's learned
normal (hxbaselines), and when incidents count as flapping or are folded into one notice (hxcorrelate).
"""
import json, os, pathlib, re, tempfile

FILE = pathlib.Path(os.environ.get('HXRMM_ALERTS', '/etc/hyperx-rmm/alerts.json'))
SEVERITIES = ('critical', 'warning', 'off')
MAX_VMS = 2000

# key, group, label, help, default severity, threshold (unit, default, min, max) or None
RULES = (
    ('replication.failed', 'Replication', 'A replication job fails', 'Proxmox reports an error or a failure count for the job.', 'critical', None),
    ('replication.stale', 'Replication', 'Last replication is older than', 'For VMs without their own interval. Set a VM\'s own interval on Cluster & replication.', 'warning', ('minutes', 45, 5, 44640)),
    ('replication.template_stale', 'Replication', 'Templates: last replication is older than', 'For VMs that Proxmox marks as templates.', 'warning', ('hours', 48, 1, 8784)),
    ('replication.missing_ha', 'Replication', 'An HA guest has no replication job', 'High availability needs the disks on the other node.', 'critical', None),
    ('backup.failed', 'Backups', 'A backup task fails', 'A vzdump task of the last 7 days that did not end OK.', 'critical', None),
    ('backup.verify_failed', 'Backups', 'Backup verification fails', 'Proxmox Backup Server could not verify the newest backup.', 'critical', None),
    ('backup.aging', 'Backups', 'Newest backup is older than', '', 'warning', ('hours', 26, 1, 8784)),
    ('backup.overdue', 'Backups', 'Newest backup is overdue after', '', 'critical', ('hours', 48, 1, 8784)),
    ('backup.missing', 'Backups', 'A VM or container has no backup', '', 'warning', None),
    ('snapshot.old', 'Snapshots', 'An open Proxmox snapshot is older than', 'Old snapshots grow and slow the VM down. 0: every open snapshot.', 'warning', ('days', 0, 0, 365)),
    ('cert.expiring', 'Certificates', 'A certificate expires within', '', 'warning', ('days', 30, 1, 365)),
    ('cert.expiring_soon', 'Certificates', 'A certificate expires within (critical)', '', 'critical', ('days', 7, 0, 90)),
    ('cert.expired', 'Certificates', 'A certificate has expired', '', 'critical', None),
    ('patch.pending', 'Patching', 'Updates are available', 'Windows Update or Linux packages waiting to be installed.', 'warning', None),
    ('patch.reboot', 'Patching', 'A restart is required', 'Updates were installed and wait for a restart.', 'warning', None),
    ('resource.cpu_warning', 'Device resources', 'CPU use reaches', '', 'warning', ('percent', 75, 1, 100)),
    ('resource.cpu_critical', 'Device resources', 'CPU use reaches (critical)', '', 'critical', ('percent', 90, 1, 100)),
    ('resource.memory_warning', 'Device resources', 'Memory use reaches', '', 'warning', ('percent', 80, 1, 100)),
    ('resource.memory_critical', 'Device resources', 'Memory use reaches (critical)', '', 'critical', ('percent', 90, 1, 100)),
    ('resource.disk_warning', 'Device resources', 'A disk is full to', '', 'warning', ('percent', 80, 1, 100)),
    ('resource.disk_critical', 'Device resources', 'A disk is full to (critical)', '', 'critical', ('percent', 90, 1, 100)),
    ('agent.offline', 'Agents', 'An agent has not reported for', '', 'critical', ('minutes', 4, 2, 30)),
    ('agent.outdated', 'Agents', 'An agent runs an older version than the release', '', 'warning', None),
    ('storage.capacity_warning', 'Storage', 'ZFS, backup or NAS storage is full to', 'Proxmox ZFS pools, Proxmox Backup Server datastores and Synology volumes.', 'warning', ('percent', 80, 1, 100)),
    ('storage.capacity_critical', 'Storage', 'Storage is full to (critical)', '', 'critical', ('percent', 90, 1, 100)),
    ('synology.drive_warning', 'Synology', 'A NAS drive reports a warning', 'DSM marks the drive as abnormal or warning.', 'warning', None),
    ('synology.drive_failing', 'Synology', 'A NAS drive is failing or crashed', '', 'critical', None),
    ('cluster.ha_transitional', 'Cluster', 'High availability is in maintenance or a transitional state', '', 'warning', None),
    ('netdev.unreachable', 'Network devices', 'A network device does not answer', 'No SNMP or ping answer, two checks in a row.', 'critical', None),
    ('netdev.port_down', 'Network devices', 'A watched switch port goes down', 'Only the ports listed on the device. A port an administrator turned off is not a fault.', 'warning', None),
    ('netdev.printer_error', 'Network devices', 'A printer reports a fault', 'Paper jam, no paper, door open, offline, no toner or service requested.', 'warning', None),
    ('netdev.printer_supply', 'Network devices', 'A printer supply is down to', 'Toner, ink, drums and other supplies the printer reports.', 'warning', ('percent', 10, 1, 99)),
    ('netdev.ups_on_battery', 'Network devices', 'A UPS runs on battery', 'UPS read over SNMP (UPS-MIB). UPS read through Network UPS Tools follow Integrations > UPS.', 'warning', None),
    ('netdev.ups_battery_low', 'Network devices', 'A UPS battery charge is down to', 'Also when the UPS itself reports a low or depleted battery.', 'critical', ('percent', 30, 1, 99)),
    ('netdev.ups_load', 'Network devices', 'A UPS load reaches', '', 'warning', ('percent', 90, 1, 100)),
    ('baseline.cpu', 'Learned baselines', 'CPU use is above the device\'s normal by at least', 'Normal is learned per device and hour of the day over the last 4 weeks (hxbaselines). Quiet while it is still learning.', 'warning', ('points', 25, 5, 90)),
    ('baseline.memory', 'Learned baselines', 'Memory use is above the device\'s normal by at least', '', 'warning', ('points', 20, 5, 90)),
    ('forecast.disk_full', 'Learned baselines', 'A disk will be full within', 'Forecast from the growth of the last 7 days.', 'warning', ('days', 7, 1, 90)),
)
BY_KEY = {r[0]: r for r in RULES}
UNITS = {'minutes': 60, 'hours': 3600, 'days': 86400, 'percent': 1, 'points': 1}
VMID = re.compile(r'[1-9][0-9]{2,8}\Z')   # Proxmox VM IDs are 100 to 999999999
# Smart alerting (Settings -> Warnings & thresholds -> Smart alerting): how baselines learn and how incidents are grouped.
#   key: (label, default, min, max) for whole numbers, or (label, default, choices) for a choice
SMART = {
    'sensitivity': ('How far from normal counts as unusual', 'normal', ('low', 'normal', 'high')),
    'learn_days': ('Days of history before a device\'s normal is used', 7, 3, 28),
    'flap_count': ('An incident is flapping when it opens this many times', 3, 2, 20),
    'flap_minutes': ('... within this many minutes', 60, 10, 1440),
    'storm_devices': ('Agents going offline together that become one notice', 5, 2, 500),
    'group_related': ('Fold the incidents of an offline device into its offline notice', 'on', ('on', 'off')),
}

_cache = {'key': None, 'value': None}


def defaults():
    return {'schema': 1, 'rules': {k: dict(severity=r[4], **({'value': r[5][1]} if r[5] else {})) for k, r in BY_KEY.items()},
            'replication_vms': {}, 'smart': {k: v[1] for k, v in SMART.items()}}


def _smart(raw, out):
    if raw in (None, {}):
        return
    if not isinstance(raw, dict):
        raise ValueError('smart must be an object')
    for k, v in raw.items():
        if k not in SMART:
            continue       # a setting a newer release added or an older one removed
        spec = SMART[k]
        if len(spec) == 3:
            if v not in spec[2]:
                raise ValueError('%s: choose %s' % (spec[0], ', '.join(spec[2])))
            out[k] = v
        else:
            out[k] = _int(v, spec[2], spec[3], spec[0])


def _int(v, lo, hi, what):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v != int(v) or not lo <= v <= hi:
        raise ValueError('%s must be a whole number from %d to %d' % (what, lo, hi))
    return int(v)


def normalize(raw):
    """Validate settings and fill defaults. Raises ValueError on anything invalid. Unknown rule keys are dropped
    (a rule a newer release removed), so an older file always loads."""
    d = defaults()
    if raw in (None, {}):
        return d
    if not isinstance(raw, dict) or raw.get('schema', 1) != 1:
        raise ValueError('Unknown warning settings format')
    rules = raw.get('rules') or {}
    if not isinstance(rules, dict):
        raise ValueError('rules must be an object')
    for k, v in rules.items():
        if k not in BY_KEY:
            continue
        if not isinstance(v, dict):
            raise ValueError(k + ': expected an object')
        r = BY_KEY[k]; out = d['rules'][k]
        if 'severity' in v:
            if v['severity'] not in SEVERITIES:
                raise ValueError(k + ': severity must be critical, warning or off')
            out['severity'] = v['severity']
        if r[5] and v.get('value') is not None:
            out['value'] = _int(v['value'], r[5][2], r[5][3], r[2] + ' (' + r[5][0] + ')')
    if d['rules']['cert.expiring_soon']['value'] > d['rules']['cert.expiring']['value']:
        raise ValueError('The critical certificate warning (days) must not be more than the first warning (days)')
    if d['rules']['backup.aging']['value'] > d['rules']['backup.overdue']['value']:
        raise ValueError('The backup warning (hours) must not be more than the overdue (critical) hours')
    for kind in ('cpu', 'memory', 'disk'):
        if d['rules']['resource.%s_warning' % kind]['value'] > d['rules']['resource.%s_critical' % kind]['value']:
            raise ValueError('The %s warning level must not be above its critical level' % kind)
    if d['rules']['storage.capacity_warning']['value'] > d['rules']['storage.capacity_critical']['value']:
        raise ValueError('The storage warning level must not be above its critical level')
    _smart(raw.get('smart'), d['smart'])
    vms = raw.get('replication_vms') or {}
    if not isinstance(vms, dict) or len(vms) > MAX_VMS:
        raise ValueError('replication_vms must be an object with up to %d VMs' % MAX_VMS)
    for vmid, v in vms.items():
        vmid = str(vmid)
        if not VMID.fullmatch(vmid) or not isinstance(v, dict):
            raise ValueError('Invalid VM ID ' + vmid[:12])
        note = v.get('note') or ''
        if not isinstance(note, str) or len(note) > 80 or any(ord(c) < 32 for c in note):
            raise ValueError('VM %s: the note must be up to 80 characters' % vmid)
        d['replication_vms'][vmid] = {'hours': _int(v.get('hours'), 0, 8784, 'VM %s interval (hours)' % vmid), 'note': note}
    return d


def load(path=None):
    """The current settings. Never raises: a missing, unreadable or invalid file gives the defaults."""
    p = pathlib.Path(path or FILE)
    try:
        st = p.stat(); key = (str(p), st.st_mtime_ns, st.st_size)
    except OSError:
        return defaults()
    if _cache['key'] == key:
        return _cache['value']
    try:
        value = normalize(json.loads(p.read_text()))
    except (OSError, ValueError):
        value = defaults()
    _cache.update(key=key, value=value)
    return value


def severity(key, cfg=None):
    return (cfg or load())['rules'][key]['severity']


def value(key, cfg=None):
    return (cfg or load())['rules'][key].get('value')


def seconds(key, cfg=None):
    return value(key, cfg) * UNITS[BY_KEY[key][5][0]]


def level(key, cfg=None):
    """The level a condition gives a row: 'critical', 'warning', or 'healthy' when it is set to off."""
    s = severity(key, cfg)
    return 'healthy' if s == 'off' else s


def on(key, cfg=None):
    return severity(key, cfg) != 'off'


def tiered(v, warn_key, crit_key, cfg=None):
    """Level of a percentage against a warning rule and a critical rule; None gives 'unknown'."""
    cfg = cfg or load()
    if v is None:
        return 'unknown'
    if on(crit_key, cfg) and v >= value(crit_key, cfg):
        return level(crit_key, cfg)
    if on(warn_key, cfg) and v >= value(warn_key, cfg):
        return level(warn_key, cfg)
    return 'healthy'


def replication_policy(vmid, template, cfg=None):
    """(limit in seconds or None for never, source) for one guest: its own interval, the template rule or the default."""
    cfg = cfg or load()
    own = cfg['replication_vms'].get(str(vmid))
    if own:
        return (own['hours'] * 3600 or None), 'vm'
    if template:
        return seconds('replication.template_stale', cfg), 'template'
    return seconds('replication.stale', cfg), 'default'


def smart(key, cfg=None):
    """One smart alerting setting (see SMART)."""
    return (cfg or load()).get('smart', {}).get(key, SMART[key][1])


def public(cfg=None):
    """Settings plus the rule catalog, for the settings pane (no secrets in either)."""
    cfg = cfg or load()
    catalog = [dict(key=k, group=g, label=lb, help=h, default=s, unit=t[0] if t else None, default_value=t[1] if t else None,
                    min=t[2] if t else None, max=t[3] if t else None) for k, g, lb, h, s, t in RULES]
    smart_catalog = [dict(key=k, label=v[0], default=v[1], choices=list(v[2])) if len(v) == 3 else
                     dict(key=k, label=v[0], default=v[1], min=v[2], max=v[3]) for k, v in SMART.items()]
    return dict(cfg, catalog=catalog, severities=list(SEVERITIES), smart_catalog=smart_catalog)


def save(cfg, path=None):
    """Write validated settings (root only: Update Center). Returns the normalized settings."""
    cfg = normalize(cfg); p = pathlib.Path(path or FILE)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix='.alerts.')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(cfg, f, indent=2, sort_keys=True); f.write('\n'); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp, 0o644); os.replace(tmp, p)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    _cache.update(key=None, value=None)
    return cfg


def apply(change, path=None):
    """One change from the settings pane: {"rules": {...}} (merged), {"smart": {...}} (merged), {"reset": true} (all
    rules and smart alerting back to defaults; VM intervals kept) or {"vm": {"vmid": "105", "hours": 744 | null, "note": "..."}} (null removes the VM's own interval)."""
    if not isinstance(change, dict):
        raise ValueError('Expected an object')
    cur = load(path); new = {'schema': 1, 'rules': {k: dict(v) for k, v in cur['rules'].items()},
                              'replication_vms': {k: dict(v) for k, v in cur['replication_vms'].items()},
                              'smart': dict(cur.get('smart') or {})}
    if change.get('reset') is True:
        new['rules'] = defaults()['rules']; new['smart'] = defaults()['smart']
    if 'smart' in change:
        if not isinstance(change['smart'], dict) or set(change['smart']) - set(SMART):
            raise ValueError('Unknown smart alerting setting')
        new['smart'].update(change['smart'])
    if 'rules' in change:
        if not isinstance(change['rules'], dict) or set(change['rules']) - set(BY_KEY):
            raise ValueError('Unknown warning rule')
        for k, v in change['rules'].items():
            if not isinstance(v, dict) or set(v) - {'severity', 'value'}:
                raise ValueError(k + ': expected severity and value')
            new['rules'][k].update(v)
    if 'vm' in change:
        v = change['vm']
        if not isinstance(v, dict) or not VMID.fullmatch(str(v.get('vmid', ''))):
            raise ValueError('Invalid VM ID')
        vmid = str(v['vmid'])
        if v.get('hours') is None:
            new['replication_vms'].pop(vmid, None)
        else:
            new['replication_vms'][vmid] = {'hours': v['hours'], 'note': v.get('note') or ''}
    return save(new, path)
