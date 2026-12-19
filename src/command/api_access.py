"""HyperX RMM API access 1.0.0 in HyperX Command: API tokens, approval requests and webhooks.

Served by hxcommand under /updates/command/api-access/ (Administration > API & webhooks in the dashboard), after the
same private-network, administrator-workstation and sign-in checks as every Command page. Everyone signed in can
look. Tokens and webhooks are Administrator-only; deciding a request needs the permission of the action itself for the
request's devices (hxrbac.classify), checked by hxcommand's role gate before this module sees the POST.
Every POST is in the audit log (hxcommand records it); token secrets and webhook addresses are not.

An approved request runs here, in-process, through Patch management's own checks, as the administrator who approved
it. Nothing an API token sends runs without that decision.

This module also writes /var/lib/hyperx-rmm/api/patches.json once a minute: the Patch management summary the API
service (which cannot read Command's database) serves at /api/v1/patches.
"""
import json, os, pathlib, threading, time, urllib.parse
import hxsettings as HXS, hxapi, hxwebhooks

VERSION = '1.1.0'
EXPORT_EVERY = 60
C = None; PC = None


class Error(ValueError): pass


def need(ok, msg):
    if not ok: raise Error(msg)


def run_request(kind, params, actor):
    """Perform an approved request with Patch management's own validation (raises ValueError when refused)."""
    now = time.time()
    if kind == 'patch.approve':
        return PC.api('approve', {'ids': params['ids'], 'state': 'approved'}, actor, now)
    if kind == 'patch.install':
        return PC.api('install', {'hosts': params['hosts'], 'updates': params.get('updates'), 'reboot': params.get('reboot', 'ring'), 'confirm': True}, actor, now)
    if kind == 'patch.reboot':
        return PC.api('reboot', {'host': params['host'], 'confirm': True}, actor, now)
    raise Error('Unknown request kind')


def group_names():
    try:
        import hxgroups
        return [{'id': g['id'], 'name': g['name'], 'members': len(g['members'])} for g in hxgroups.snapshot()['groups']]
    except Exception:
        return []


def client_names():   # HX CLIENTS 1.0: tokens and webhook receivers can be limited to clients
    try:
        import hxclients
        return [{'id': c['id'], 'name': c['name'], 'members': c['devices']} for c in hxclients.snapshot()['clients']]
    except Exception:
        return []


def state():
    try: hooks = hxwebhooks.hooks(); deliveries = hxwebhooks.recent(40)
    except Exception: hooks = []; deliveries = []
    return dict(version=VERSION, tokens=hxapi.tokens(), requests=hxapi.requests(limit=200), pending=hxapi.pending_count(),
                kinds=list(hxapi.KINDS), roles=list(hxapi.ROLES), groups=group_names(), clients=client_names(), default_networks=[str(n) for n in HXS.ADMIN_NETWORKS],
                hooks=hooks, deliveries=deliveries, events=list(hxwebhooks.EVENTS), api_url=HXS.OPS_URL + '/api/v1/',
                patches_export=hxapi.patches().get('sampled'))


def web(h, post, path, actor):
    """Called by hxcommand's route() after the private-network, workstation and sign-in checks."""
    sub = path[len(C.PREFIX + 'api-access/'):]
    need(h.headers.get('X-HX-Api') == '1', 'Request guard missing')
    who = actor['user'] + ' @ ' + h.headers.get('X-HX-Client', '?')
    if not post:
        need(sub == 'api/state', 'Unknown route'); h.reply(200, state()); return
    need(h.headers.get('Origin') == 'https://' + C.HOST, 'Invalid origin')
    d = h.data(16384)
    h.hx_body = {k: v for k, v in d.items() if k not in ('url',)}   # a webhook address is a secret: not in the audit log
    try:
        if sub == 'api/token_create':
            t, secret = hxapi.create_token(d, who, [str(n) for n in HXS.ADMIN_NETWORKS])
            h.hx_body['id'] = t['prefix']
            h.reply(200, {'token': t, 'secret': secret}); return
        if sub == 'api/token_revoke':
            h.reply(200, hxapi.revoke_token(d.get('id'), who)); return
        if sub == 'api/decide':
            need(type(d.get('approve')) is bool, 'Approve or reject')
            r = hxapi.decide(d.get('id'), d['approve'], who, run_request, d.get('note') or '')
            h.reply(200, r); return
        if sub == 'api/webhook_save':
            hook, secret = hxwebhooks.save_hook(d, who)
            h.reply(200, {'hook': hook, 'secret': secret}); return
        if sub == 'api/webhook_delete':
            h.reply(200, {'deleted': hxwebhooks.delete_hook(d.get('id'))}); return
        if sub == 'api/webhook_test':
            h.reply(200, hxwebhooks.test_hook(d.get('id'), actor['user'])); return
        if sub == 'api/webhook_retry':
            h.reply(200, {'queued': hxwebhooks.retry(d.get('delivery'), d.get('hook'))}); return
    except (hxapi.Error, hxwebhooks.Error) as e:
        raise Error(str(e))
    raise Error('Unknown route')


# ---------------------------------------------------------------------------------------------- patches export

def export_view(c, now):
    hs, fleet_ok = PC.hosts()
    members = {r['host']: r['ring'] for r in c.execute('SELECT * FROM members')}
    approvals = {r['id']: dict(r) for r in c.execute('SELECT * FROM approvals')}
    names = sorted(set(hs) | set(members) | {r['host'] for r in c.execute('SELECT host FROM inventory')})
    needed = {}; hosts = []
    for name in names:
        inv, fetched = PC.inventory(c, name)
        pend = (inv or {}).get('updates', []) or []
        for uid in pend: needed.setdefault(uid, []).append(name)
        h = hs.get(name) or {}
        last = c.execute(f"SELECT id,kind,state,finished FROM runs WHERE host=? AND state IN ({','.join('?' * len(PC.FINAL))}) ORDER BY finished DESC LIMIT 1", (name, *PC.FINAL)).fetchone()
        active = c.execute(f"SELECT id,kind,state,created FROM runs WHERE host=? AND state IN ({','.join('?' * len(PC.ACTIVE))}) ORDER BY created DESC LIMIT 1", (name, *PC.ACTIVE)).fetchone()
        hosts.append(dict(name=name, platform=h.get('kind'), online=h.get('online'), capable=h.get('capable'), ring=members.get(name),
                          scanned=(inv or {}).get('scanned'), fetched=fetched, reboot_pending=(inv or {}).get('reboot_pending'), pending=pend,
                          approved=sum(1 for u in pend if approvals.get(u, {}).get('state') == 'approved'),
                          active=dict(active) if active else None, last=dict(last) if last else None))
    ups = []
    if needed:
        for r in c.execute('SELECT id,kb,title,classification,severity,reboot,published,source FROM catalog WHERE id IN (%s)' % ','.join('?' * len(needed)), list(needed)):
            a = approvals.get(r['id'])
            ups.append(dict(r, hosts=sorted(needed[r['id']]), approval=a['state'] if a else 'unreviewed', approved_at=a['at'] if a else None, approved_by=a['actor'] if a else None))
    runs = [dict(id=r['id'], kind=r['kind'], host=r['host'], ring=r['ring'], state=r['state'], trigger=r['trigger'], actor=r['actor'], created=r['created'],
                 finished=r['finished'], reboot=r['reboot'], updates=json.loads(r['updates'] or '[]'), error=r['error'], reboot_needed=bool(r['reboot_needed']))
            for r in c.execute('SELECT * FROM runs ORDER BY created DESC LIMIT 300')]
    return dict(schema=1, sampled=now, fleet_ok=fleet_ok, paused=PC.setting(c, 'paused', False), hosts=hosts, updates=ups, runs=runs)


def export(now=None):
    now = time.time() if now is None else now
    with PC.PLOCK, PC.db() as c: view = export_view(c, now)
    path = hxapi.PATCHES
    if not path.parent.is_dir(): return False
    tmp = path.with_name('.patches.json.new')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, 'w') as f:
        os.fchmod(f.fileno(), 0o640)   # group hxapi (the folder is setgid): the API service reads it
        json.dump(view, f, allow_nan=False, default=str)
    os.replace(tmp, path)
    return True


def announce(now=None):
    """approval.requested for each pending API request, once. The API service cannot write the root-only webhook store,
    so HyperX Command (root) queues the event here, within a minute of the request. Returns how many were queued."""
    n = 0
    for r in hxapi.requests(state='pending', limit=200, now=now):
        n += hxwebhooks.emit_once('approval:' + r['id'], 'approval.requested',
                                  {k: r[k] for k in ('id', 'kind', 'params', 'hosts', 'reason', 'token_name', 'created', 'expires')}
                                  | {'url': HXS.OPS_URL + '/#api'}, [], now)
    return n


def loop():
    while True:
        try: export()
        except Exception as e: print('API access: patches export failed: ' + type(e).__name__, flush=True)
        try: announce()
        except Exception as e: print('API access: approval webhooks not queued: ' + type(e).__name__, flush=True)
        time.sleep(EXPORT_EVERY)


def start(cmd, patch_center):
    global C, PC
    C = cmd; PC = patch_center
    threading.Thread(target=loop, daemon=True, name='api-export').start()
    print(f'API access {VERSION} started', flush=True)


# ---------------------------------------------------------------------------------------------- patch run events

def run_event(event, run, message=''):
    """patch_run.queued / patch_run.finished for webhooks. Never raises."""
    try:
        r = dict(run)
        hxwebhooks.emit(event, dict(id=r.get('id'), kind=r.get('kind'), host=r.get('host'), ring=r.get('ring'), state=r.get('state'),
                                    trigger=r.get('trigger'), actor=r.get('actor'), created=r.get('created'), finished=r.get('finished'),
                                    updates=len(json.loads(r.get('updates') or '[]')) if isinstance(r.get('updates'), str) else len(r.get('updates') or []),
                                    message=str(message)[:300], url=HXS.OPS_URL + '/#patches'), [r.get('host')])
    except Exception:
        pass
