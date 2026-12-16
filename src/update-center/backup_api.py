"""Administration › Backups: the self-backup status page's API, served by Update Center (root, administrators only).

  GET  /updates/api/backup                       status, settings, archives on this server, targets (no secrets)
  POST /updates/api/backup {"action": "run"}     start a backup now (hyperx-rmm-backup.service)
  POST {"action": "settings", "enabled": true, "keep": 14, "max_age_hours": 36}
  POST {"action": "target", "kind": "s3", "settings": {...}, "trust": "<sha256>"}   test, then save a copy target
  POST {"action": "remove-target", "kind": "s3"}
Restores are made on the server's console (hyperx-rmm-backup restore), never from the browser.
"""
import subprocess, time
import hxbackup as B
import hxbackup_targets as T


def running(run=subprocess.run):
    r = run(['systemctl', 'is-active', B.UNIT], capture_output=True, text=True, timeout=10)
    return r.stdout.strip() in ('active', 'activating')


def view():
    cfg = B.settings()
    status = B.read_status()
    level, message = B.health(status)
    try:
        kid = B.key_id(B.load_key())
    except B.Problem:
        kid = None
    try:
        busy = running()
    except (OSError, subprocess.SubprocessError):
        busy = False
    return {'settings': B.public_settings(cfg), 'health': {'level': level, 'message': message},
            'last_attempt': status.get('last_attempt'), 'last_success': status.get('last_success'),
            'restored': status.get('restored'), 'running': busy, 'key_id': kid,
            'archives': [{k: r.get(k) for k in ('name', 'size', 'created', 'version', 'damaged')} for r in B.archives(cfg['directory'])[:100]],
            'kinds': [{'kind': k, 'label': T.LABELS[k], 'fields': [{'name': f, 'label': lab, 'secret': sec} for f, lab, sec in T.FIELDS[k]]}
                      for k in T.KINDS],
            'now': time.time()}


def start():
    r = subprocess.run(['systemctl', 'start', '--no-block', B.UNIT], capture_output=True, text=True, timeout=30)
    if r.returncode:
        raise B.Problem('Could not start the backup: ' + (r.stderr or r.stdout).strip()[-300:])


def handle(post, data, actor):
    """Returns (status, body). Raises B.Problem / T.Problem with a message for the page."""
    if not post:
        return 200, view()
    action = data.get('action')
    if action == 'run':
        if running():
            raise B.Problem('A backup is already running')
        start()
        return 202, view()
    cfg = B.settings()
    if action == 'settings':
        for k in ('enabled', 'keep', 'max_age_hours'):
            if k in data:
                cfg[k] = data[k]
        B.save_settings(cfg)
        return 200, view()
    kind = data.get('kind')
    if kind not in T.KINDS:
        raise B.Problem('Unknown backup target')
    if action == 'remove-target':
        cfg['targets'].pop(kind, None); B.save_settings(cfg)
        return 200, view()
    if action == 'target':
        fields = data.get('settings')
        if not isinstance(fields, dict):
            raise B.Problem('Missing target settings')
        fields = {k: v for k, v in fields.items() if isinstance(k, str) and isinstance(v, (str, int, bool))}
        if data.get('trust'):
            fields['pin'] = str(data['trust'])
        old = cfg['targets'].get(kind)
        try:
            target = T.validate(kind, fields, old)
            result = T.test(kind, target)
        except T.CertificateProblem as e:
            return 409, {'error': str(e), 'certificate': e.certificate}
        target['added_by'] = (actor or {}).get('user', '')
        cfg['targets'][kind] = target
        B.save_settings(cfg)
        out = view(); out['saved'] = f'{T.LABELS[kind]} saved. {result}'
        return 200, out
    raise B.Problem('Unknown action')
