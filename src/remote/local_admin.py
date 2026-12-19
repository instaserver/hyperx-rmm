"""HX LOCAL ADMIN PASSWORDS 1.0.0: a unique local administrator password for every Windows and Linux device, changed on
a schedule and kept encrypted in the secrets vault (LAPS-style). Security > Local admin passwords, and the "Local
administrator password" card on the device page's Security tab.

Lives in the Remote broker (hxremote-native) next to Remote tools and uses the same two already-authorised paths to the
device, with the same runner, so agents need no update:
  * Windows: local_admin_windows.ps1 through the agent's signed PowerShell channel, as SYSTEM (ADSI). The built-in
    Administrator by default (found by its SID, so a renamed one is found too), or a named local account. Domain
    controllers have no local accounts and are skipped.
  * Linux: local_admin_linux.py over the managed root SSH trust (chpasswd). root by default, or a named account.
  * macOS: no remote path yet.
The browser never sends a password or code: it names a device. The server makes the password (hxlaps.generate) and
stores it as pending before the device is asked to use it, so a password is never in use on a device without being
stored here first:
  device confirms        -> current; the one before it becomes previous
  device says it failed  -> the new password is dropped; the old one stays current
  no answer              -> kept as "unconfirmed" (it may be in use) until a later change is confirmed

Every 10 minutes the broker changes the passwords that are due (policy in hxlaps: off until an Administrator turns
it on), at most `per_round` devices a round, online devices only. A password that was shown can be changed again a
set number of hours later (after_reveal_hours), whether or not the schedule is on.

Permissions (hxrbac, all device permissions):
  laps           see which devices have a managed password, its account and dates, and ask a device for its account
  laps.rotate    change a device's password now (four-eyes approvable)
  laps.reveal    show a stored password (four-eyes approvable; written to the audit log before it is released)
  Administrator  the policy, deleting an earlier password

Routes (prefix /updates/remote/laps/api/):
  GET  state?host=H         the device's account, stored passwords (no values) and what the role may do
  POST status   {"host"}    the account as the device reports it now (exists, enabled, administrator, last set)
  POST rotate   {"host"}    a new password now
  POST reveal   {"host", "id"}
  POST list     {}          every device the role may see, with its password state, and the policy
  POST policy   {"policy"}  (Administrators)
  POST delete   {"host", "id"}   an earlier password (Administrators)
"""
import asyncio, base64, json, logging, os, pathlib, time
from aiohttp import web
import device_tools
import win_seal  # HX SEALED HAND-OVER 1.0
from device_tools import Refused, need
import hxlaps

MARK = 'HX LOCAL ADMIN PASSWORDS 1.0.0'
APP = pathlib.Path(__file__).resolve().parent
DISABLED = pathlib.Path(os.environ.get('HX_LAPS_DISABLED', '/etc/hyperx-rmm/remote/local-admin.disabled'))
LOG = logging.getLogger('hyperx-remote')
ROUND = 600
L, W, LW = ('linux',), ('windows',), ('linux', 'windows')
# action -> (permission, platforms, seconds)
ACTIONS = {'status': ('laps', LW, 120), 'set': ('laps.rotate', LW, 180)}
NAME = device_tools.NAME


def program(kind, args):
    payload = base64.b64encode(json.dumps(args).encode()).decode()
    if kind == 'linux':
        src = (APP / 'local_admin_linux.py').read_text()
        return ("exec /usr/bin/env python3 -I - <<'HXTOOLEOF'\n" + "HX_ARGS = '" + payload + "'\n" + src.rstrip('\n') + "\nHXTOOLEOF\n")
    # HX SEALED HAND-OVER 1.0: (script, sealed environment); the arguments never become script text.
    return win_seal.tool_program((APP / 'local_admin_windows.ps1').read_text(), args)


def group_names():
    """{id: name} of the device groups, for the policy editor."""
    try:
        import hxgroups
        with hxgroups.db() as c:
            return {r['id']: r['name'] for r in c.execute('SELECT id, name FROM groups ORDER BY name COLLATE NOCASE')}
    except Exception:
        return {}


def in_scope(pol, kind, host, scope):
    return kind in pol['platforms'] and (scope is None or host in scope)


def scope_of(pol):
    """Device names in the policy's groups, or None when the policy covers every device of its platforms."""
    if not pol['groups']:
        return None
    import hxrbac
    return hxrbac.scope_hosts(pol['groups'])


def next_change(pol, cur, managed):
    if not cur:
        return None
    times = []
    if managed and pol['enabled']:
        times.append((cur['confirmed'] or cur['created']) + pol['days'] * 86400)
    if pol['after_reveal_hours'] and cur['last_revealed'] and cur['last_revealed'] >= (cur['confirmed'] or 0):
        times.append(cur['last_revealed'] + pol['after_reveal_hours'] * 3600)
    return min(times) if times else None


class LocalAdmin(device_tools.Tools):
    OFF = 'Local admin password changes are turned off on this server'

    def disabled(self):
        return DISABLED.exists()

    def spec(self, args):
        return ACTIONS[args['action']]

    def label(self, args):
        return 'Local admin password'

    def program(self, kind, args):
        return program(kind, args)

    def state(self, host, session):
        import hxrbac
        need(isinstance(host, str) and NAME.fullmatch(host), 'Invalid device')
        kind, why = self.kind(host)
        perms = {p: hxrbac.can(session, p, [host]) for p in ('laps', 'laps.rotate', 'laps.reveal')}
        pol = hxlaps.policy()
        rows = hxlaps.listing([host]) if perms['laps'] else []
        cur = next((r for r in rows if r['state'] == 'current'), None)
        managed = kind in hxlaps.PLATFORMS and in_scope(pol, kind, host, scope_of(pol)) if perms['laps'] else False
        return {'host': host, 'kind': kind, 'supported': kind in hxlaps.PLATFORMS,
                'available': kind in hxlaps.PLATFORMS and not why and not self.disabled(),
                'reason': self.OFF if self.disabled() else why,
                'account': hxlaps.account_for(pol, kind) if kind in hxlaps.PLATFORMS else None,
                'passwords': rows, 'device': hxlaps.devices([host]).get(host) if perms['laps'] else None,
                'managed': managed, 'next_change': next_change(pol, cur, managed) if perms['laps'] else None,
                'policy': pol if perms['laps'] else None,
                'can_view': perms['laps'], 'can_rotate': perms['laps.rotate'], 'can_reveal': perms['laps.reveal'],
                'can_delete': hxrbac.is_admin(session),
                'rotate_needs_approval': perms['laps.rotate'] and hxrbac.needs_approval(session, 'laps.rotate'),
                'reveal_needs_approval': perms['laps.reveal'] and hxrbac.needs_approval(session, 'laps.reveal')}

    async def rotate(self, host, operator, reason='manual'):
        """A new password for the device's managed account: stored first, then set on the device."""
        need(isinstance(host, str) and NAME.fullmatch(host), 'Invalid device')
        need(not self.disabled(), self.OFF)
        kind, why = self.kind(host)
        need(kind and not why, why or 'Device not available')
        need(kind in hxlaps.PLATFORMS, 'Local admin passwords are managed on Windows and Linux devices')
        need(self.lib.route(host), 'Device is no longer reachable (offline, trust expired or policy changed)')
        pol = await asyncio.to_thread(hxlaps.policy)
        account = hxlaps.account_for(pol, kind)
        if reason == 'manual' and not await asyncio.to_thread(hxlaps.current, host):
            reason = 'first'
        rid = await asyncio.to_thread(hxlaps.begin, host, kind, account, hxlaps.generate(pol['length']), operator, reason)
        try:
            value = await asyncio.to_thread(hxlaps.value_of, host, rid)
            args = {'tool': 'laps', 'action': 'set', 'account': account, 'password': value, 'create': pol['create_account']}
            del value
            try:
                answer = await self.run(host, args, ACTIONS['set'][2], operator)
            finally:
                args['password'] = None
        except Refused as e:
            # The device may or may not have taken the password: keep it, so whatever is on the device can be shown.
            await asyncio.to_thread(hxlaps.unconfirmed, host, rid, str(e))
            raise Refused('The device did not confirm the change (%s). The new password is kept as "unconfirmed" in case it is in use; '
                          'the previous one stays available too. Try again when the device is online.' % str(e)[:200])
        except BaseException:
            await asyncio.to_thread(hxlaps.unconfirmed, host, rid, 'interrupted')
            raise
        done = answer.get('set')
        if done is True:
            shown = answer.get('account') if isinstance(answer.get('account'), str) else None
            await asyncio.to_thread(hxlaps.confirm, host, rid, shown)
            who = shown or account or 'Administrator'
            parts = ['New password for %s stored and set' % who]
            if answer.get('created'):
                parts.append('the account was created')
            if answer.get('enabled') is False:
                parts.append('note: the account is disabled on the device')
            if answer.get('warning'):
                parts.append('note: ' + str(answer['warning'])[:200])
            return {'ok': True, 'id': rid, 'account': who, 'message': '; '.join(parts)}
        why = str(answer.get('reason') or 'The device did not change the password')[:300]
        if done is None:
            await asyncio.to_thread(hxlaps.unconfirmed, host, rid, why)
            raise Refused(why + '. The new password is kept as "unconfirmed" in case it is in use.')
        await asyncio.to_thread(hxlaps.failed, host, rid, why, answer.get('skip') is True)
        raise Refused(why)

    async def sweep(self, now=None):
        """One round: change the passwords that are due, on devices that are online now."""
        if self.disabled():
            return 0
        pol = await asyncio.to_thread(hxlaps.policy)
        now = now or time.time()
        data, rows = self.lib.fleet(now)
        if not data:
            return 0
        scope = await asyncio.to_thread(scope_of, pol)
        done = 0
        for row in sorted(rows, key=lambda x: x['name']):
            if done >= pol['per_round']:
                break
            host, kind = row['name'], row['kind']
            if kind not in hxlaps.PLATFORMS:
                continue
            reason = await asyncio.to_thread(hxlaps.due, host, pol, now, in_scope(pol, kind, host, scope))
            if not reason:
                continue
            k, why = self.kind(host)
            if k != kind or why:
                continue   # offline now: tried again next round, without counting as a failure
            done += 1
            try:
                r = await self.rotate(host, 'system', reason)
                LOG.info('Local admin password changed host=%s reason=%s', host, reason)
                self.audit(host, 'ok', {'reason': reason, 'account': r['account'], 'automatic': True})
            except (Refused, hxlaps.Error) as e:
                LOG.warning('Local admin password change host=%s failed: %s', host, str(e)[:200])
                self.audit(host, 'failed', {'reason': reason, 'error': str(e)[:200], 'automatic': True})
        return done

    def audit(self, host, result, detail):
        try:
            import hxaudit
            hxaudit.record('remote', 'laps.rotate', 'system', '', host, result, detail)
        except Exception:
            pass

    async def loop(self, app):
        try:
            n = await asyncio.to_thread(hxlaps.recover)
            if n:
                LOG.warning('Local admin passwords: %d change(s) were running when the service stopped; kept as unconfirmed', n)
        except Exception as e:
            LOG.warning('Local admin passwords: start-up check failed: %s', type(e).__name__)
        await asyncio.sleep(150)
        while True:
            try:
                await self.sweep()
            except Exception as e:   # never stop the loop; the next round tries again
                LOG.warning('Local admin password round failed: %s', type(e).__name__)
            await asyncio.sleep(ROUND)


def routes(app, prefix, broker, g, lib):
    laps = LocalAdmin(broker, g, lib)
    p = prefix + 'laps/api/'
    headers = {'Cache-Control': 'no-store'}

    def operator(r):
        return broker.session(r)[1][1]

    def session(r):
        return g['ops_identity'](r.headers)

    def fail(e, status=400):
        return web.json_response({'error': str(e)}, status=status, headers=headers)

    def ok(d):
        return web.json_response(d, headers=headers)

    def host_of(d, fields=('host',)):
        need(isinstance(d, dict) and set(d) <= set(fields), 'Unknown field')
        h = d.get('host')
        need(isinstance(h, str) and NAME.fullmatch(h), 'Invalid device')
        return h

    async def state(r):
        try:
            return ok(await asyncio.to_thread(laps.state, r.query.get('host'), session(r)))
        except (Refused, hxlaps.Error) as e:
            return fail(e)

    async def status(r):
        try:
            host = host_of(await device_tools.json_body(r))
            kind, why = laps.kind(host)
            need(kind in hxlaps.PLATFORMS or not kind, 'Local admin passwords are managed on Windows and Linux devices')
            pol = await asyncio.to_thread(hxlaps.policy)
            return ok(await laps.run(host, {'tool': 'laps', 'action': 'status', 'account': hxlaps.account_for(pol, kind) if kind else ''},
                                     ACTIONS['status'][2], operator(r)))
        except (Refused, hxlaps.Error) as e:
            return fail(e)

    async def rotate(r):
        try:
            host = host_of(await device_tools.json_body(r))
            return ok(await laps.rotate(host, operator(r)))
        except (Refused, hxlaps.Error) as e:
            return fail(e)

    async def reveal(r):
        try:
            d = await device_tools.json_body(r)
            host = host_of(d, ('host', 'id'))
            return ok(await asyncio.to_thread(hxlaps.reveal, host, d.get('id'), operator(r), r.headers.get('X-HX-Client', '')[:45]))
        except (Refused, hxlaps.Error) as e:
            return fail(e)

    async def delete(r):
        try:
            d = await device_tools.json_body(r)
            return ok(await asyncio.to_thread(hxlaps.delete, host_of(d, ('host', 'id')), d.get('id')))
        except (Refused, hxlaps.Error) as e:
            return fail(e)

    async def policy(r):
        try:
            d = await device_tools.json_body(r)
            need(isinstance(d, dict) and set(d) == {'policy'}, 'Unknown field')
            pol = await asyncio.to_thread(hxlaps.save_policy, d['policy'], operator(r))
            LOG.info('Local admin password policy saved enabled=%s days=%s operator=%s', pol['enabled'], pol['days'], operator(r))
            return ok({'ok': True, 'policy': pol})
        except (Refused, hxlaps.Error) as e:
            return fail(e)

    def listing(who):
        import hxrbac
        now = time.time()
        pol = hxlaps.policy()
        data, rows = lib.fleet(now)
        scope = scope_of(pol)
        stored = hxlaps.listing()
        tries = hxlaps.devices()
        allowed = {}

        def may(h, perm='laps'):
            if (h, perm) not in allowed:
                allowed[(h, perm)] = hxrbac.can(who, perm, [h])
            return allowed[(h, perm)]
        kinds = {x['name']: x['kind'] for x in rows}
        hosts = sorted({h for h in kinds} | {x['host'] for x in stored} | set(tries))
        out = []
        for h in hosts:
            if not may(h):
                continue
            kind = kinds.get(h) or (tries.get(h) or {}).get('platform') or next((x['platform'] for x in stored if x['host'] == h), None)
            mine = [x for x in stored if x['host'] == h]
            cur = next((x for x in mine if x['state'] == 'current'), None)
            managed = kind in hxlaps.PLATFORMS and in_scope(pol, kind, h, scope)
            out.append({'host': h, 'kind': kind, 'enrolled': h in kinds, 'managed': managed, 'current': cur,
                        'unconfirmed': sum(1 for x in mine if x['state'] == 'unconfirmed'),
                        'previous': sum(1 for x in mine if x['state'] == 'previous'), 'last_try': tries.get(h),
                        'next_change': next_change(pol, cur, managed),
                        'account': hxlaps.account_for(pol, kind) if kind in hxlaps.PLATFORMS else None,
                        'can_rotate': may(h, 'laps.rotate'), 'can_reveal': may(h, 'laps.reveal')})
        admin = hxrbac.is_admin(who)
        return {'devices': out, 'policy': pol, 'saved': hxlaps.policy_saved(), 'groups': [{'id': k, 'name': v} for k, v in group_names().items()],
                'can_policy': admin, 'can_delete': admin, 'off': laps.disabled(),
                'rotate_needs_approval': hxrbac.needs_approval(who, 'laps.rotate'), 'reveal_needs_approval': hxrbac.needs_approval(who, 'laps.reveal')}

    async def list_(r):
        try:
            await device_tools.json_body(r)
            return ok(await asyncio.to_thread(listing, session(r)))
        except (Refused, hxlaps.Error) as e:
            return fail(e)

    async def start(app):
        app['hx_laps'] = asyncio.get_running_loop().create_task(laps.loop(app))

    async def stop(app):
        t = app.get('hx_laps')
        if t:
            t.cancel()

    app.router.add_get(p + 'state', state)
    app.router.add_post(p + 'status', status)
    app.router.add_post(p + 'rotate', rotate)
    app.router.add_post(p + 'reveal', reveal)
    app.router.add_post(p + 'delete', delete)
    app.router.add_post(p + 'policy', policy)
    app.router.add_post(p + 'list', list_)
    if g.get('HX_LAPS_LOOP', True):
        app.on_startup.append(start)
        app.on_cleanup.append(stop)
    return laps
