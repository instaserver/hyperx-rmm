#!/usr/bin/env python3
"""HyperX RMM image backup: full-machine images of Windows and Linux devices in S3-compatible storage, on a
schedule, with bare-metal restore through a recovery kit.

It is built on endpoint file backup (hxfilebackup.py) and shares its storage targets, its database, its run history
and its scheduler in hxcommand (src/command/file_backup.py): one run per device at a time, whether it backs up files
or makes an image. A device can have a file backup plan and an image plan.

How a run works
  The same as a file backup run: a generated script through the Remote broker's action socket, with the storage
  secret and the encryption key named as vault secrets (HX_SECRET_<NAME>), audited and masked by the broker. The
  device programs are hximagebackup_device.py (Linux; the file backup program goes in front of it for its S3 client
  and seal) and hximagebackup_device.ps1 (Windows; the file backup program's C# goes inside it). Nothing is installed.
  Windows: NTFS volumes from a shadow copy, used clusters only. Linux: whole partitions, LVM logical volumes from a
  snapshot when the volume group has room. Every object is encrypted on the device; see the device program for the
  format.

Bare-metal restore
  The recovery kit (kit()) is one Python file: the two device programs' Python and the image's manifest and storage
  target (never a secret). The administrator starts the computer to restore from a Linux live USB and runs it as
  root; it asks for the storage secret and the passphrase, then writes the disks. It works without this server too:
  it can list and restore every image of the device in the bucket.

Where things are
  /var/lib/hyperx-rmm/command/file-backup.sqlite3   table image_plans; runs (op image, image_test) and points
                                                    (kind image, the manifest in archives) with file backup's
"""
import base64, datetime, json, re, secrets, time

import hxfilebackup as HX
from hxfilebackup import need, host_of

HOURS = (2, 4, 8, 12)              # the Remote broker's limit for one run is 12 hours
DISKS = ('system', 'all')
MAX_KEEP = 60

db = HX.db                         # the image_plans table is in hxfilebackup.SCHEMA


# ---------------------------------------------------------------------------------------------- plans
def clean_plan(d, platform):
    need(isinstance(d, dict), 'Invalid request')
    tid = d.get('target'); need(isinstance(tid, str) and HX.TARGET_ID.fullmatch(tid), 'Choose a storage target')
    t = HX.target(tid)
    need(t['kind'] == 's3', 'Images are kept in S3 storage: Proxmox Backup Server cannot put an image back on bare metal')
    disks = d.get('disks', 'system'); need(disks in DISKS, 'Choose which disks to image')
    days = d.get('days')
    need(isinstance(days, list) and days and all(type(x) is int and 0 <= x <= 6 for x in days), 'Choose at least one day')
    at = d.get('at'); need(isinstance(at, str) and re.fullmatch(r'([01][0-9]|2[0-3]):[0-5][0-9]', at), 'Choose a time such as 01:30')
    keep = d.get('keep'); need(type(keep) is int and 1 <= keep <= MAX_KEEP, 'Keep between 1 and %d images' % MAX_KEEP)
    hours = d.get('hours', 8); need(type(hours) is int and hours in HOURS, 'Invalid time limit')
    return dict(platform=platform, target=tid, disks=disks, days=sorted(set(days)), at=at, keep=keep, hours=hours,
                enabled=d.get('enabled', True) is not False)


def plan_row(r):
    if r is None:
        return None
    p = dict(r); p['days'] = json.loads(p['days']); p['enabled'] = bool(p['enabled'])
    return p


def plan(host):
    with db() as c:
        return plan_row(c.execute('SELECT * FROM image_plans WHERE host=?', (host_of(host),)).fetchone())


def save_plan(host, platform, d, actor, now=None):
    host = host_of(host); need(platform in ('linux', 'windows'), 'Image backup supports Windows and Linux devices')
    p = clean_plan(d, platform); now = now or time.time()
    with db() as c:
        old = c.execute('SELECT last_slot FROM image_plans WHERE host=?', (host,)).fetchone()
        c.execute('INSERT OR REPLACE INTO image_plans(host,platform,target,disks,days,at,keep,hours,enabled,updated,updated_by,last_slot,retry_at) '
                  'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,0)',
                  (host, platform, p['target'], p['disks'], json.dumps(p['days']), p['at'], p['keep'], p['hours'], int(p['enabled']), now, actor,
                   max(HX.slot(p, now) or 0, old['last_slot'] if old else 0)))
    return plan(host)


def delete_plan(host):
    with db() as c:
        need(c.execute('DELETE FROM image_plans WHERE host=?', (host_of(host),)).rowcount == 1, 'This device has no image plan')


def uses_target(tid):
    with db() as c:
        return [r['host'] for r in c.execute('SELECT host FROM image_plans WHERE target=?', (tid,))]


def due(now=None):
    now = now or time.time(); out = []
    with db() as c:
        busy = {r['host'] for r in c.execute("SELECT host FROM runs WHERE state IN ('queued','running')")}
        for r in c.execute('SELECT * FROM image_plans WHERE enabled=1 ORDER BY host'):
            p = plan_row(r); s = HX.slot(p, now)
            if s is None or s <= p['last_slot'] or p['host'] in busy or now < p['retry_at']:
                continue
            out.append((p, s))
    return out


def slot_done(host, s):
    with db() as c:
        c.execute('UPDATE image_plans SET last_slot=?, retry_at=0 WHERE host=?', (s, host))


def retry_later(host, when):
    with db() as c:
        c.execute('UPDATE image_plans SET retry_at=? WHERE host=?', (when, host))


def give_up(host, s, why, now=None):
    now = now or time.time(); p = plan(host)
    slot_done(host, s)
    with db() as c:
        c.execute('INSERT INTO runs(id,host,op,trigger,actor,target,created,started,finished,state,message) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                  (secrets.token_hex(8), host, 'image', 'schedule', 'Schedule', p['target'] if p else '', now, None, now, 'missed', why[:500]))


# ---------------------------------------------------------------------------------------------- jobs and scripts
def base_of(t, host, now):
    return (t.get('prefix') or '') + host + '/image-' + datetime.datetime.fromtimestamp(now, datetime.timezone.utc).strftime('%Y%m%d-%H%M%S') + '/'


def object_keys(location, manifest):
    """Every object of an image (the names follow from its layout; see hximagebackup_device.obj_key)."""
    keys = []
    for d in (manifest or {}).get('disks') or []:
        if d.get('head'):
            keys.append(location + 'disk%d-head.hximg' % d['n'])
        keys += [location + 'disk%d-p%d.hximg' % (d['n'], p['n']) for p in d.get('parts') or [] if p.get('method') != 'skip']
    return keys + [location + 'manifest.hxfb']


def expired(host, tid, keep):
    """Images to delete once this run's image is stored, so that keep remain: [{'location', 'keys'}]."""
    with db() as c:
        rows = c.execute("SELECT location, archives FROM points WHERE host=? AND target=? AND kind='image' AND state='present' "
                         "ORDER BY created DESC, id DESC", (host, tid)).fetchall()
    return [dict(location=r['location'], keys=object_keys(r['location'], json.loads(r['archives'] or '{}'))) for r in rows[max(0, keep - 1):]]


def job_for(op, host, p, t, now, platform=None):
    tgt = {k: t.get(k, '') for k in ('endpoint', 'region', 'bucket', 'prefix', 'access_key')}
    tgt['kind'] = t['kind']
    job = {'v': 1, 'op': op, 'host': host, 'target': tgt, 'secret_env': 'HX_SECRET_' + t['secret_name'], 'key_env': 'HX_SECRET_' + t['key_name'],
           'base': base_of(t, host, now), 'time': int(now), 'disks': (p or {}).get('disks', 'system'), 'platform': (p or {}).get('platform', platform)}
    if op == 'image':
        job['delete'] = expired(host, t['id'], p['keep'])
    return job


# What a device run never calls: file backup's own operations and the recovery kit's restore. The script sent to a
# device leaves them out, with every docstring and comment, to stay within the Script Library's 64 KB.
NOT_ON_DEVICE = {'excluded', 'walk', 'write_tar', 's3_backup', 'safe_member', '_step', 'open_folder', 'write_member', 'destination',
                 's3_restore', 's3_test', 'label', 'PBS', 'pbs_snapshot', 'pbs_backup', 'pbs_restore', 'pbs_test', 'OPS', 'Parser', 'fetch',
                 'load_manifest', 'Target', 'needed', 'restore_disk', 'partition_device', 'KIT_HELP', 'block_devices', 'kit_main'}


def python_program(device=False):
    """The file backup program (without its entry point) followed by the image program. device: the compact form for a
    run on a device (see NOT_ON_DEVICE); the recovery kit keeps the readable source."""
    fb = HX._program('hxfilebackup_device.py')
    cut = fb.rfind("\nif __name__ == '__main__':")
    need(cut > 0, 'Device program is not valid')
    src = fb[:cut] + '\n\n# ' + '-' * 108 + ' image backup\n' + HX._program('hximagebackup_device.py')
    if not device:
        return src
    import ast
    tree = ast.parse(src)
    names = lambda n: [n.name] if isinstance(n, (ast.FunctionDef, ast.ClassDef)) else [t.id for t in getattr(n, 'targets', []) if isinstance(t, ast.Name)]
    last = {}
    for i, n in enumerate(tree.body):
        for x in names(n):
            last[x] = i
    keep = []
    for i, n in enumerate(tree.body):
        own = names(n)
        if own and (any(x in NOT_ON_DEVICE for x in own) or any(last[x] != i for x in own)):
            continue          # left out, or defined again further down (file backup's main: the image program has its own)
        keep.append(n)
    for n in ast.walk(ast.Module(body=keep, type_ignores=[])):
        b = getattr(n, 'body', None)
        if isinstance(b, list) and b and isinstance(b[0], ast.Expr) and isinstance(getattr(b[0], 'value', None), ast.Constant) \
                and isinstance(b[0].value.value, str):
            n.body = b[1:] or [ast.Pass()]
    tree.body = [n for n in keep if not (isinstance(n, ast.Expr) and isinstance(getattr(n, 'value', None), ast.Constant))]
    return ast.unparse(tree) + '\n'


def windows_program():
    fb = HX._program('hxfilebackup_device.ps1')
    m = re.search(r"-TypeDefinition @'\n(.*?)\n'@", fb, re.S)
    need(m, 'Device program is not valid')
    return HX._program('hximagebackup_device.ps1').replace('__HXFB_CSHARP__', m.group(1), 1)


def script(platform, job, t):
    spec = base64.b64encode(json.dumps(job, separators=(',', ':')).encode()).decode()
    title = {'image': 'Image backup', 'image_test': 'Image backup check'}[job['op']]
    name = '%s · %s' % (title, t['name'])
    s, k = 'HX_SECRET_' + t['secret_name'], 'HX_SECRET_' + t['key_name']
    if platform == 'linux':
        program = python_program(device=True)
        need('\nHXIMG_PROGRAM\n' not in program, 'Device program is not valid')
        body = ('#!/bin/bash\n# HyperX RMM %s for %s, generated by the server (docs/IMAGE-BACKUP.md).\n'
                '# Vault secrets for this run: $%s (storage) and $%s (encryption key)\n'
                "command -v python3 >/dev/null 2>&1 || { echo 'Failed: python3 is not installed on this device'; "
                "echo 'HXFB-RESULT {\"ok\":false,\"error\":\"python3 is not installed on this device\"}'; exit 2; }\n"
                "HXIMG_JOB='%s' exec python3 -I - <<'HXIMG_PROGRAM'\n%s\nimport os as _os, sys as _sys\n"
                "_sys.exit(main(_os.environ.get('HXIMG_JOB', '')))\nHXIMG_PROGRAM\n") % (title.lower(), job['host'], s, k, spec, program)
        shell = 'bash'
    else:
        body = windows_program().replace('__HXIMG_SECRETS__', '$hxSecret = $env:%s\n$hxKey = $env:%s' % (s, k), 1).replace('__HXIMG_JOB__', spec, 1)
        shell = 'powershell'
    need(len(body.encode()) <= 64 * 1024, 'The generated script is larger than the Script Library allows')
    return shell, name[:80], body


def kit(host, pt, t):
    """(file name, text) of the recovery kit for one image."""
    need(pt['kind'] == 'image', 'Choose an image')
    manifest = json.loads(pt['archives'] or '{}')
    need(manifest.get('disks'), 'This image has no layout')
    tgt = {k: t.get(k, '') for k in ('endpoint', 'region', 'bucket', 'prefix', 'access_key')}
    data = dict(host=host, target=tgt, location=pt['location'], manifest=manifest, images=(t.get('prefix') or '') + host + '/image-')
    stamp = datetime.datetime.fromtimestamp(pt['created']).strftime('%Y%m%d-%H%M')
    name = 'hx-recovery-%s-%s.py' % (host, stamp)
    text = ('#!/usr/bin/env python3\n# HyperX RMM recovery kit for %s, image of %s (docs/IMAGE-BACKUP.md).\n'
            '# Start the computer from a Linux live USB, then: sudo python3 %s --help\n'
            '# It holds no secret: the storage secret and the encryption passphrase are asked for when it runs.\n'
            '# fmt: off\n%s\n'
            'KIT = json.loads(base64.b64decode(%r))\n'
            "if __name__ == '__main__':\n    sys.exit(kit_main(KIT, sys.argv[1:]))\n") % (
        host, stamp, name, python_program(), base64.b64encode(json.dumps(data, separators=(',', ':')).encode()).decode())
    return name, text


# ---------------------------------------------------------------------------------------------- runs
def points(host, all_states=False):
    with db() as c:
        rows = c.execute("SELECT * FROM points WHERE host=? AND kind='image'" + ('' if all_states else " AND state='present'") +
                         ' ORDER BY created DESC, id DESC LIMIT 200', (host_of(host),)).fetchall()
    out = []
    for r in rows:
        d = dict(r); m = json.loads(d.pop('archives') or '{}')
        d['disks'] = [dict(n=x['n'], model=x.get('model', ''), size=x['size'], label=x['label'],
                           parts=[{k: p.get(k) for k in ('n', 'size', 'fs', 'mount', 'method', 'live')} for p in x.get('parts') or []])
                      for x in m.get('disks') or []]
        d['live'] = any(p.get('live') for x in m.get('disks') or [] for p in x.get('parts') or [])
        d['paths'] = json.loads(d['paths'])
        out.append(d)
    return out


def point(pid, host):
    need(type(pid) is int, 'Choose an image')
    with db() as c:
        r = c.execute("SELECT * FROM points WHERE id=? AND host=? AND kind='image' AND state='present'", (pid, host_of(host))).fetchone()
    need(r, 'That image is no longer available')
    return dict(r)


def overview(now=None):
    now = now or time.time(); out = []
    with db() as c:
        for r in c.execute('SELECT * FROM image_plans ORDER BY host'):
            p = plan_row(r)
            last = c.execute("SELECT state,finished,message FROM runs WHERE host=? AND op='image' AND state IN (%s) ORDER BY created DESC LIMIT 1"
                             % ','.join('?' * len(HX.FINAL)), (p['host'],) + HX.FINAL).fetchone()
            ok = c.execute("SELECT max(finished) FROM runs WHERE host=? AND op='image' AND state IN ('success','warning')", (p['host'],)).fetchone()[0]
            out.append(dict(host=p['host'], platform=p['platform'], target=p['target'], enabled=p['enabled'], next=HX.next_slot(p, now) if p['enabled'] else None,
                            last_state=last['state'] if last else None, last_finished=last['finished'] if last else None,
                            last_message=last['message'] if last else '', last_success=ok))
    return out
