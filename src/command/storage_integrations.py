"""HyperX RMM integrations, Phase 5: Synology DSM and the package mirror, on the Integrations page.

Served through integrations.web (hxcommand, after its private-network, workstation and sign-in checks) for the routes
api/synology/* and api/mirror/*. The clients and settings live in src/common (hxsynology, hxmirror) because the Ops
collector reads the same settings.
"""
import threading, time
import hxhttp, hxmirror, hxsynology

VERSION = '1.0.0'
# A test with a two-factor code makes DSM trust HyperX RMM as a device; keep that token for the save that follows,
# so the administrator does not need a second code. Only in memory, for ten minutes.
PENDING = {}; PLOCK = threading.Lock(); PENDING_TTL = 600


def _pending_put(url, user, did):
    with PLOCK:
        now = time.time()
        for k in [k for k, (_, t) in PENDING.items() if now - t > PENDING_TTL]: PENDING.pop(k, None)
        if did: PENDING[(url, user)] = (did, now)


def _pending_get(url, user):
    with PLOCK:
        did, t = PENDING.get((url, user), (None, 0))
        return did if time.time() - t <= PENDING_TTL else None


def state():
    return dict(synology=hxsynology.public(), mirror=hxmirror.public(), storage_version=VERSION)


def handle(r, d, who, log):
    """r: the route after api/ (synology/test, ...). Returns the JSON answer; raises hxhttp.Problem for the wizard."""
    if r == 'synology/test':
        name = hxsynology.clean_name(d.get('name') or '')
        old = hxsynology.settings()['systems'].get(name, {})
        url = hxhttp.clean_url(d.get('url'), hxsynology.EXAMPLE); user = str(d.get('username') or '').strip()
        current = dict(old) if old.get('url') == url and old.get('username') == user else {}
        did = _pending_get(url, user)
        if did and not d.get('otp'): current.update(url=url, username=user, device_id=did)
        out = hxsynology.check(d, current)
        if d.get('otp'): _pending_put(out['url'], out['username'], out['device_id'])
        return dict(url=out['url'], pin=out['pin'], two_factor=bool(out['device_id']), info=out['info'])
    if r == 'synology/save':
        name = hxsynology.clean_name(d.get('name') or '')
        url = hxhttp.clean_url(d.get('url'), hxsynology.EXAMPLE); user = str(d.get('username') or '').strip()
        out = hxsynology.save(name, d, who, _pending_get(url, user))
        log(who, f'Synology added: {name} ({out["url"]})'); return out
    if r == 'synology/check':
        name = hxsynology.clean_name(d.get('name') or '')
        v = hxsynology.settings()['systems'].get(name); hxhttp.need(v, 'Not a Synology system')
        info = hxsynology.read_one(name, v)
        s = hxsynology.settings()
        if name in s['systems']: s['systems'][name]['info'] = info; hxsynology._write(s)
        return dict(info=info)
    if r == 'synology/alerts':
        name = hxsynology.clean_name(d.get('name') or '')
        hxsynology.set_alerts(name, d.get('on') is True); log(who, f'Synology {name}: capacity alerts {"on" if d.get("on") is True else "off"}')
        return dict(ok=True)
    if r == 'synology/remove':
        name = hxsynology.clean_name(d.get('name') or '')
        hxsynology.remove(name); log(who, f'Synology removed: {name}'); return dict(ok=True)
    if r == 'mirror/test':
        out = hxmirror.check(d); return dict(url=out['url'], pin=out['pin'], info=out['info'])
    if r == 'mirror/save':
        out = hxmirror.save(d, who); log(who, f'Package mirror added: {out["name"]} ({out["url"]})'); return out
    if r == 'mirror/remove':
        hxmirror.remove(); log(who, 'Package mirror removed'); return dict(ok=True)
    raise ValueError('Unknown route')


def web(h, r, d, who, log):
    try: h.reply(200, handle(r, d, who, log))
    except hxhttp.Problem as e: h.reply(400, dict(error=str(e), **e.detail))
