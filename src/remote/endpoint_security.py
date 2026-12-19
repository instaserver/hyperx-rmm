"""HX ENDPOINT SECURITY 1.0.0: antivirus actions and disk encryption recovery keys, on the device page's Security tab
(the "Antivirus & encryption" card) and on Protection > Recovery keys.

Lives in the Remote broker (hxremote-native) next to Remote tools and uses the same two already-authorised paths to the
device, with the same runner, so agents need no update:
  * Windows: endpoint_security_windows.ps1 through the agent's signed PowerShell channel, as SYSTEM. Microsoft Defender
    status, threats, quick and full scans, signature updates, real-time protection on, threat removal; BitLocker
    volumes and protectors; recovery password escrow and rotation.
  * Linux: endpoint_security_linux.py over the managed root SSH trust. ClamAV and Microsoft Defender for Endpoint
    status, scans and signature updates; LUKS volumes.
  * macOS: no remote path yet. FileVault state comes from Security posture; FileVault keys are typed in.
The browser never sends code: it names an action, which is checked against a fixed list, and its arguments, which the
device program uses only as data.

Recovery keys are kept encrypted by hxrecovery (the secrets vault's key and cipher). BitLocker keys are escrowed:
  * by hand (Store recovery keys, on the card),
  * by itself: every 10 minutes the broker picks up to `per_round` Windows devices that Security posture reports
    with BitLocker protection on and that are due (no try yet, a failed try more than 6 hours ago, or a good one more
    than `escrow_days` ago), and reads their recovery passwords. Settings: /etc/hyperx-rmm/remote/endpoint-security.json
    {"auto_escrow": true, "escrow_days": 7, "per_round": 5}.
A key's value never goes to the browser except through keys/reveal, which needs Show recovery keys and is written to
the audit log before the key is released.

Permissions (hxrbac, all device permissions):
  security          see the card (asks the device), and which recovery keys are stored
  security.manage   scans, signature updates, real-time protection, threat removal, escrow, rotation, typing in a key
                    (four-eyes approvable)
  security.keys     reveal a stored recovery key (four-eyes approvable)
  Administrator     delete a stored key

Routes (prefix /updates/remote/security/api/):
  GET  state?host=H              what this device offers now, what the role may do, the stored keys (no values)
  POST status    {"host"}        live antivirus and encryption state from the device
  POST action    {"host", "action", ["volume"]}   scan_quick, scan_full, update_signatures, realtime_on,
                                                   remove_threats, escrow, rotate
  POST keys/list {}              every stored key the role may see (no values) and the escrow state per device
  POST keys/add  {"host", "kind", "volume", "protector", "label", "recovery_key"}
  POST keys/reveal {"host", "id"}
  POST keys/delete {"host", "id"}
"""
import asyncio, base64, json, logging, os, pathlib, re, time
from aiohttp import web
import device_tools
import win_seal  # HX SEALED HAND-OVER 1.0
from device_tools import Refused, need
import hxrecovery

MARK = 'HX ENDPOINT SECURITY 1.0.0'
APP = pathlib.Path(__file__).resolve().parent
DISABLED = pathlib.Path(os.environ.get('HX_ENDPOINT_SECURITY_DISABLED', '/etc/hyperx-rmm/remote/endpoint-security.disabled'))
SETTINGS = pathlib.Path(os.environ.get('HX_ENDPOINT_SECURITY', '/etc/hyperx-rmm/remote/endpoint-security.json'))
POSTURE = pathlib.Path(os.environ.get('HX_POSTURE_OUT', '/var/lib/hyperx-rmm/ops/posture.json'))
FLEET = pathlib.Path('/var/lib/hyperx-rmm/ops/agent-fleet.json')
LOG = logging.getLogger('hyperx-remote')
DEFAULTS = {'auto_escrow': True, 'escrow_days': 7, 'per_round': 5}
ROUND = 600

# action -> (permission, platforms, seconds)
L, W, LW = ('linux',), ('windows',), ('linux', 'windows')
ACTIONS = {
    'status': ('security', LW, 180),
    'scan_quick': ('security.manage', LW, 120), 'scan_full': ('security.manage', LW, 120),
    'update_signatures': ('security.manage', LW, 360), 'realtime_on': ('security.manage', LW, 150),
    'remove_threats': ('security.manage', W, 300),
    'escrow': ('security.manage', W, 180), 'rotate': ('security.manage', W, 240),
}
DEVICE_STEPS = {'rotate_add': ('security.manage', W, 180), 'rotate_remove': ('security.manage', W, 180)}
LABELS = {'status': 'Status', 'scan_quick': 'Quick scan', 'scan_full': 'Full scan', 'update_signatures': 'Update signatures',
          'realtime_on': 'Turn on real-time protection', 'remove_threats': 'Remove threats', 'escrow': 'Store recovery keys',
          'rotate': 'New recovery password', 'rotate_add': 'New recovery password', 'rotate_remove': 'New recovery password'}
VOLUME = re.compile(r'[A-Za-z]:\Z')
NAME = device_tools.NAME


def settings():
    try:
        d = json.loads(SETTINGS.read_text())
    except (OSError, ValueError):
        d = {}
    d = d if isinstance(d, dict) else {}
    out = dict(DEFAULTS)
    if isinstance(d.get('auto_escrow'), bool):
        out['auto_escrow'] = d['auto_escrow']
    for k, lo, hi in (('escrow_days', 1, 90), ('per_round', 1, 50)):
        if type(d.get(k)) is int and lo <= d[k] <= hi:
            out[k] = d[k]
    return out


def program(kind, args):
    payload = base64.b64encode(json.dumps(args).encode()).decode()
    if kind == 'linux':
        src = (APP / 'endpoint_security_linux.py').read_text()
        return ("exec /usr/bin/env python3 -I - <<'HXTOOLEOF'\n" + "HX_ARGS = '" + payload + "'\n" + src.rstrip('\n') + "\nHXTOOLEOF\n")
    # HX SEALED HAND-OVER 1.0: (script, sealed environment); the arguments never become script text.
    return win_seal.tool_program((APP / 'endpoint_security_windows.ps1').read_text(), args)


def bitlocker_hosts(now=None):
    """Windows devices that Security posture reports with BitLocker protection on (or encrypting)."""
    try:
        d = json.loads(POSTURE.read_text())
    except (OSError, ValueError):
        return []
    out = []
    for h in d.get('hosts') or ():
        c = ((h.get('checks') or {}).get('encryption') or {}) if isinstance(h, dict) else {}
        if h.get('kind') != 'windows' or not isinstance(h.get('name'), str) or not NAME.fullmatch(h['name'].upper()):
            continue
        lines = ' '.join(str(x) for x in c.get('detail') or ())
        if 'protection on' in lines or str(c.get('text', '')).startswith(('BitLocker on', 'Encrypting')):
            out.append(h['name'].upper())
    return out


def known_host(host):
    """Every enrolled device (Mac included): keys can be typed in for devices that cannot be reached."""
    try:
        d = json.loads(FLEET.read_text())
    except (OSError, ValueError):
        return True   # the device list cannot be read: do not block typing in a key
    rows = d.get('agents') if isinstance(d, dict) else None
    return any(isinstance(x, dict) and str(x.get('name', '')).upper() == host for x in rows or ())


class Security(device_tools.Tools):
    OFF = 'Antivirus and encryption actions are turned off on this server'

    def disabled(self):
        return DISABLED.exists()

    def spec(self, args):
        return ACTIONS.get(args['action']) or DEVICE_STEPS[args['action']]

    def label(self, args):
        return LABELS.get(args['action'], 'Security')

    def program(self, kind, args):
        return program(kind, args)

    def state(self, host, session):
        import hxrbac
        need(isinstance(host, str) and NAME.fullmatch(host), 'Invalid device')
        kind, why = self.kind(host)
        perms = {p: hxrbac.can(session, p, [host]) for p in ('security', 'security.manage', 'security.keys')}
        keys = hxrecovery.listing([host]) if perms['security'] else []
        escrow = hxrecovery.summary()[1].get(host) if perms['security'] else None
        return {'host': host, 'kind': kind, 'available': bool(kind) and not why and not self.disabled(),
                'reason': self.OFF if self.disabled() else why,
                'actions': sorted(a for a, s in ACTIONS.items() if kind in s[1]) if kind else [],
                'can_view': perms['security'], 'can_act': perms['security.manage'], 'can_reveal': perms['security.keys'],
                'can_delete': hxrbac.is_admin(session),
                'act_needs_approval': perms['security.manage'] and hxrbac.needs_approval(session, 'security.manage'),
                'reveal_needs_approval': perms['security.keys'] and hxrbac.needs_approval(session, 'security.keys'),
                'keys': keys, 'escrow': escrow, 'settings': settings(), 'kinds': hxrecovery.KINDS}

    async def escrow(self, host, operator):
        answer = await self.run(host, {'tool': 'security', 'action': 'escrow'}, ACTIONS['escrow'][2], operator)
        found = answer.get('keys') or []
        need(isinstance(found, list), 'The device answer could not be read')
        try:
            counts = await asyncio.to_thread(hxrecovery.escrow, host, found, operator)
        except hxrecovery.Error as e:
            raise Refused(str(e))
        counts['without_recovery_password'] = [v for v in answer.get('without_recovery_password') or () if isinstance(v, str)][:26]
        parts = ['%d recovery key%s stored' % (counts['found'], '' if counts['found'] == 1 else 's')]
        if counts['new']:
            parts.append('%d new' % counts['new'])
        if counts['retired']:
            parts.append('%d no longer on the device (kept as previous)' % counts['retired'])
        if counts['without_recovery_password']:
            parts.append('no recovery password on ' + ', '.join(counts['without_recovery_password']) + ' (use New recovery password)')
        counts['message'] = '; '.join(parts)
        return counts

    async def rotate(self, host, volume, operator):
        need(isinstance(volume, str) and VOLUME.fullmatch(volume), 'Choose a volume such as C:')
        volume = volume.upper()
        added = await self.run(host, {'tool': 'security', 'action': 'rotate_add', 'volume': volume}, DEVICE_STEPS['rotate_add'][2], operator)
        new = added.get('added')
        keys = [k for k in added.get('keys') or () if isinstance(k, dict)]
        need(isinstance(new, str) and keys, 'The device did not report the new recovery password')
        # Store first. Only a key the store confirms lets the old ones go.
        await asyncio.to_thread(hxrecovery.escrow, host, keys, operator, None, [volume])
        value = next((k.get('key') for k in keys if str(k.get('protector', '')).upper() == new.upper()), None)
        need(value and await asyncio.to_thread(hxrecovery.stored, host, new, value),
             'The new recovery password was added on the device but could not be confirmed here; the old ones were kept')
        old = [k['protector'] for k in keys if k.get('volume', '').upper() == volume and str(k.get('protector', '')).upper() != new.upper()]
        if not old:
            return {'ok': True, 'message': 'Recovery password added to %s and stored' % volume}
        try:
            after = await self.run(host, {'tool': 'security', 'action': 'rotate_remove', 'volume': volume, 'keep': new, 'protectors': old},
                                   DEVICE_STEPS['rotate_remove'][2], operator)
        except Refused as e:
            raise Refused('The new recovery password is stored, but the old one could not be removed: ' + str(e))
        rest = [k for k in after.get('keys') or () if isinstance(k, dict)]
        counts = await asyncio.to_thread(hxrecovery.escrow, host, rest, operator, None, [volume])
        return {'ok': True, 'removed': after.get('removed') or [], 'message': 'New recovery password on %s stored; %d old one%s removed and kept as previous'
                % (volume, counts['retired'], '' if counts['retired'] == 1 else 's')}

    async def sweep(self):
        """One round of automatic BitLocker escrow."""
        s = settings()
        if not s['auto_escrow'] or self.disabled():
            return 0
        done = 0
        for host in bitlocker_hosts():
            if done >= s['per_round']:
                break
            if not await asyncio.to_thread(hxrecovery.escrow_due, host, s['escrow_days']):
                continue
            kind, why = self.kind(host)
            if kind != 'windows' or why:
                continue
            done += 1
            try:
                r = await self.escrow(host, 'system')
                LOG.info('Recovery key escrow host=%s found=%d new=%d', host, r['found'], r['new'])
                self.audit('system', '', host, 'ok', {'found': r['found'], 'new': r['new'], 'retired': r['retired'], 'automatic': True})
            except (Refused, hxrecovery.Error) as e:
                await asyncio.to_thread(hxrecovery.escrow_failed, host, str(e))
                LOG.warning('Recovery key escrow host=%s failed: %s', host, str(e)[:200])
                self.audit('system', '', host, 'failed', {'error': str(e)[:200], 'automatic': True})
        return done

    def audit(self, actor, client, host, result, detail):
        try:
            import hxaudit
            hxaudit.record('remote', 'security.escrow', actor, client, host, result, detail)
        except Exception:
            pass

    async def loop(self, app):
        await asyncio.sleep(120)
        while True:
            try:
                await self.sweep()
            except Exception as e:   # never stop the loop; the next round tries again
                LOG.warning('Recovery key escrow round failed: %s', type(e).__name__)
            await asyncio.sleep(ROUND)


def routes(app, prefix, broker, g, lib):
    sec = Security(broker, g, lib)
    p = prefix + 'security/api/'
    headers = {'Cache-Control': 'no-store'}

    def operator(r):
        return broker.session(r)[1][1]

    def session(r):
        return g['ops_identity'](r.headers)

    def fail(e, status=400):
        return web.json_response({'error': str(e)}, status=status, headers=headers)

    def ok(d):
        return web.json_response(d, headers=headers)

    def host_of(d):
        h = d.get('host') if isinstance(d, dict) else None
        need(isinstance(h, str) and NAME.fullmatch(h), 'Invalid device')
        return h

    async def state(r):
        try:
            return ok(await asyncio.to_thread(sec.state, r.query.get('host'), session(r)))
        except (Refused, hxrecovery.Error) as e:
            return fail(e)

    async def status(r):
        try:
            d = await device_tools.json_body(r)
            return ok(await sec.run(host_of(d), {'tool': 'security', 'action': 'status'}, ACTIONS['status'][2], operator(r)))
        except Refused as e:
            return fail(e)

    async def action(r):
        try:
            d = await device_tools.json_body(r)
            host, act = host_of(d), d.get('action')
            need(isinstance(act, str) and act in ACTIONS and act != 'status', 'Unknown action')
            need(set(d) <= {'host', 'action', 'volume'}, 'Unknown field')
            if act == 'escrow':
                return ok(await sec.escrow(host, operator(r)))
            if act == 'rotate':
                return ok(await sec.rotate(host, d.get('volume'), operator(r)))
            return ok(await sec.run(host, {'tool': 'security', 'action': act}, ACTIONS[act][2], operator(r)))
        except (Refused, hxrecovery.Error) as e:
            return fail(e)

    async def keys_list(r):
        import hxrbac
        try:
            await device_tools.json_body(r)
            who = session(r)
            rows, escrow = await asyncio.to_thread(lambda: (hxrecovery.listing(), hxrecovery.summary()[1]))
            allowed = {}
            def may(h):
                if h not in allowed:
                    allowed[h] = hxrbac.can(who, 'security', [h])
                return allowed[h]
            return ok({'keys': [k for k in rows if may(k['host'])], 'escrow': {h: v for h, v in escrow.items() if may(h)},
                       'bitlocker': [h for h in bitlocker_hosts() if may(h)], 'settings': settings(), 'kinds': hxrecovery.KINDS,
                       'can_delete': hxrbac.is_admin(who)})
        except (Refused, hxrecovery.Error) as e:
            return fail(e)

    async def keys_add(r):
        try:
            d = await device_tools.json_body(r)
            host = host_of(d)
            need(set(d) <= {'host', 'kind', 'volume', 'protector', 'label', 'recovery_key'}, 'Unknown field')
            need(known_host(host), 'Device not found in the device list')
            return ok(await asyncio.to_thread(hxrecovery.add, host, d.get('kind'), d.get('volume'), d.get('protector'), d.get('label'),
                                              d.get('recovery_key'), operator(r)))
        except (Refused, hxrecovery.Error) as e:
            return fail(e)

    async def keys_reveal(r):
        try:
            d = await device_tools.json_body(r)
            return ok(await asyncio.to_thread(hxrecovery.reveal, host_of(d), d.get('id'), operator(r), r.headers.get('X-HX-Client', '')[:45]))
        except (Refused, hxrecovery.Error) as e:
            return fail(e)

    async def keys_delete(r):
        try:
            d = await device_tools.json_body(r)
            return ok(await asyncio.to_thread(hxrecovery.delete, host_of(d), d.get('id')))
        except (Refused, hxrecovery.Error) as e:
            return fail(e)

    async def start(app):
        app['hx_escrow'] = asyncio.get_running_loop().create_task(sec.loop(app))

    async def stop(app):
        t = app.get('hx_escrow')
        if t:
            t.cancel()

    app.router.add_get(p + 'state', state)
    app.router.add_post(p + 'status', status)
    app.router.add_post(p + 'action', action)
    app.router.add_post(p + 'keys/list', keys_list)
    app.router.add_post(p + 'keys/add', keys_add)
    app.router.add_post(p + 'keys/reveal', keys_reveal)
    app.router.add_post(p + 'keys/delete', keys_delete)
    if g.get('HX_ESCROW_LOOP', True):
        app.on_startup.append(start)
        app.on_cleanup.append(stop)
    return sec
