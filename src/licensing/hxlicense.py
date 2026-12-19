#!/usr/bin/env python3
"""HX RMM license module: the signed license this server runs under, the device limit and the opt-in improvement program.

The license server (license.hxrmm.app) signs a short lease with Ed25519; this module checks it offline with the public
keys in KEYS, so a server keeps working when the license server cannot be reached. The contract is the license API,
version 1 (docs/LICENSING.md):

  * Every install has an instance id (32 hex characters) made on first use and kept in /etc/hxrmm/license (0600).
  * A new install starts its own 30-day trial (POST /v1/trial, 100 devices); when this server or its address already had
    one, it registers (POST /v1/register) for a free license (50 devices). An administrator can enter a paid key
    (POST /v1/activate) or load an offline license file.
  * Once a day hxrmm-license.timer checks in (POST /v1/lease) with the license key, the instance id, the HX RMM version
    and the number of active devices, and keeps the fresh lease (valid 3 days). Nothing else leaves the server unless an
    administrator joins the improvement program, which adds anonymous server health to the check-in.

What the license changes on this server (evaluate()):

  * Devices are agents that checked in during the last 30 days (agents waiting for their first heartbeat count too).
  * Over the device limit, a banner shows and new agents may still enroll for 14 days; then enrollment stops.
  * When the license lapses (it ends, it is revoked, or check-ins fail until the lease runs out), new agents enroll
    only below the free tier's 50 devices, and the release server stops offering updates. After 45 days the free tier
    applies. Existing devices are never cut off: monitoring, alerts, patching and remote access keep working.

Enrollment is checked by the Sentinel receiver (ops/sentinel/protocol.py), which runs without network access: this
module writes the decision to GATE, a small file the receiver reads.

  hxrmm-license status                 the license, devices and banners (JSON)
  hxrmm-license tick                   what hxrmm-license.timer runs: check in when due, write the enrollment gate
  hxrmm-license checkin                check in now
  hxrmm-license activate KEY           use a license key on this server
  hxrmm-license trial [EMAIL]          start the 30-day trial (the key is e-mailed when an address is given)
  hxrmm-license deactivate             release the license key so another server can use it
  hxrmm-license import FILE            load an offline license file (servers without internet)
  hxrmm-license program on|off         join or leave the improvement program
  hxrmm-license instance               print this server's instance id
"""
import base64, json, math, os, pathlib, re, secrets, shutil, subprocess, sys, tempfile, threading, time, urllib.error, \
    urllib.parse, urllib.request
from datetime import datetime, timezone

CONF = pathlib.Path(os.environ.get('HXRMM_LICENSE_DIR', '/etc/hxrmm/license'))
FLEET = pathlib.Path('/var/lib/hxrmm/ops/agent-fleet.json')
REGISTRY = pathlib.Path('/var/lib/hxsentinel/.ssh/authorized_keys')
GATE = pathlib.Path('/var/lib/hxsentinel/license.json')
VERSION_FILE = pathlib.Path('/opt/hxrmm/VERSION')
SERVER = 'https://license.hxrmm.app/v1/'
CONTEXT = b'hxrmm-license-lease\n'
# Public keys that sign HX RMM licenses (key id -> raw Ed25519 public key, base64). The private keys stay on the license
# server. A lease signed by any other key is refused. hxl-1: license.hxrmm.app's first key (license server 1.0.0).
KEYS = {
    'hxl-1': 'ns+Rbo11HG1fI++NrM8Hxvip3ZtobhA9CDBslXdnl7A=',
}

DAY = 86400
FREE_LIMIT = 50            # the free tier, and the limit when a license has lapsed past its grace
GRACE_DAYS = 45            # after a license lapses, before the free tier applies
OVER_GRACE_DAYS = 14       # over the device limit, before enrollment stops
ACTIVE_DAYS = 30           # a device counts when its agent checked in during this many days
CHECKIN_EVERY = DAY        # a successful check-in is repeated after a day ...
RENEW_BEFORE = 36 * 3600   # ... or sooner when the lease ends within this time
RETRY = 3600               # a failed check-in is retried after an hour
CLOCK_SLACK = 3600         # the clock may go back this much before the module notices
TIMEOUT = 20
UA = 'HX-RMM/%s'

PLANS = ('free', 'trial', 'paid')
STATUSES = ('active', 'past_due', 'canceled', 'expired', 'revoked')
INSTANCE_RE = re.compile(r'[0-9a-f]{32}\Z')
KEY_RE = re.compile(r'HX(?:-[0-9A-HJKMNP-TV-Z]{5}){5}\Z')
LICENSE_ID_RE = re.compile(r'lic_[0-9a-f]{16}\Z')
TOKEN_RE = re.compile(r'hxl1\.([A-Za-z0-9_-]{16,12000})\.([A-Za-z0-9_-]{86})\Z')
EMAIL_RE = re.compile(r'[^@\s"<>()\\,;:]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+\Z')
CATEGORIES = ('idea', 'problem', 'other')
LOCK = threading.Lock()


class Invalid(ValueError):
    """A request or file this module refuses; the message is meant for people."""


def need(ok, msg):
    if not ok:
        raise Invalid(msg)


# ---- files ----------------------------------------------------------------------------------------------------------

def _read(name, default=None):
    try:
        d = json.loads((CONF / name).read_text())
        return d if isinstance(d, dict) else default
    except (OSError, ValueError):
        return default


def _write(name, obj):
    CONF.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=CONF, prefix='.' + name + '.')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(obj, f, indent=2, sort_keys=True); f.write('\n'); f.flush(); os.fchmod(f.fileno(), 0o600); os.fsync(f.fileno())
        os.replace(tmp, CONF / name)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def instance(create=True):
    """{'instance_id', 'created'}: made once, on first use."""
    d = _read('instance.json')
    if d and isinstance(d.get('instance_id'), str) and INSTANCE_RE.fullmatch(d['instance_id']):
        return d
    if not create:
        return None
    d = {'instance_id': secrets.token_hex(16), 'created': int(time.time())}
    _write('instance.json', d)
    return d


def settings():
    d = _read('settings.json', {}) or {}
    return {'improvement_program': d.get('improvement_program') is True, 'server': server_url(d.get('server'))}


def server_url(value=None):
    """The license server's base URL: settings.json's "server" when it is a valid https URL (a test server), else SERVER."""
    if isinstance(value, str) and value:
        u = urllib.parse.urlsplit(value)
        if u.scheme == 'https' and u.hostname and not u.username and not u.password and not u.query and not u.fragment:
            return value.rstrip('/') + '/'
    return SERVER


def version():
    try:
        v = VERSION_FILE.read_text().strip()
        return v[:40] if re.fullmatch(r'[0-9A-Za-z.+-]{1,40}', v) else 'unknown'
    except OSError:
        return 'unknown'


# ---- signed leases --------------------------------------------------------------------------------------------------

def _b64url(s):
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))


def when(v):
    """ISO 8601 UTC ('2026-12-19T03:58:06Z') -> epoch seconds; None stays None."""
    if v is None:
        return None
    need(isinstance(v, str) and len(v) <= 40, 'A time in the license is not valid')
    try:
        d = datetime.fromisoformat(v.replace('Z', '+00:00'))
    except ValueError:
        raise Invalid('A time in the license is not valid') from None
    need(d.tzinfo is not None, 'A time in the license has no time zone')
    return d.timestamp()


def iso(t):
    return None if t is None else datetime.fromtimestamp(int(t), timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def verify(token, keys=None):
    """The payload of a lease or offline license token, checked: signature by a known key and every field's type.
    Times are added as epoch seconds (_issued, _lease_expires, _license_expires). Raises Invalid."""
    keys = KEYS if keys is None else keys
    need(isinstance(token, str), 'The license is missing')
    m = TOKEN_RE.fullmatch(token.strip())
    need(m is not None, 'This is not an HX RMM license')
    try:
        payload, sig = _b64url(m[1]), _b64url(m[2])
        p = json.loads(payload.decode('utf-8'))
    except (ValueError, UnicodeDecodeError):
        raise Invalid('This is not an HX RMM license') from None
    need(isinstance(p, dict) and p.get('v') == 1, 'This license was made for another HX RMM version')
    kid = p.get('kid')
    pub = keys.get(kid) if isinstance(kid, str) else None
    need(pub is not None, 'This license was signed by a key this HX RMM release does not know')
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        raise Invalid('python3-cryptography is missing, so the license cannot be checked') from None
    try:
        raw = base64.b64decode(pub, validate=True)
        Ed25519PublicKey.from_public_bytes(raw).verify(sig, CONTEXT + payload)
    except (ValueError, InvalidSignature):
        raise Invalid('The license signature does not match') from None
    need(p.get('kind') in ('lease', 'offline'), 'Unknown license kind')
    need(isinstance(p.get('instance_id'), str) and INSTANCE_RE.fullmatch(p['instance_id']), 'The license has no valid instance id')
    need(isinstance(p.get('license_id'), str) and 0 < len(p['license_id']) <= 64, 'The license has no license id')
    need(p.get('plan') in PLANS, 'Unknown plan')
    need(p.get('status') in STATUSES, 'Unknown license status')
    for k, hi in (('device_limit', 10 ** 7), ('free_device_limit', 10 ** 7), ('grace_days', 3650), ('over_limit_grace_days', 3650)):
        need(type(p.get(k)) is int and 0 <= p[k] <= hi, 'The license has no valid ' + k.replace('_', ' '))
    need(isinstance(p.get('updates'), bool), 'The license does not say whether updates are included')
    cust = p.get('customer', '')
    need(isinstance(cust, str) and len(cust) <= 200, 'The customer name is not valid')
    p['customer'] = ''.join(c for c in cust if c.isprintable())
    p['_issued'], p['_lease_expires'], p['_license_expires'] = when(p.get('issued_at')), when(p.get('lease_expires')), when(p.get('license_expires'))
    need(p['_issued'] is not None and p['_lease_expires'] is not None and p['_lease_expires'] > p['_issued'], 'The license times are not valid')
    return p


# ---- what the license allows ----------------------------------------------------------------------------------------

def _days(seconds):
    return max(0, int(math.ceil(seconds / DAY)))


def _date(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime('%d %b %Y')


def evaluate(lease, instance_id, now, devices, state=None):
    """The license as it applies now. lease: verify()'s payload or None. devices: active devices, or None when they cannot
    be counted. state: what earlier calls returned under 'state' (when the server first went over the limit, the latest
    time seen). Pure: the caller stores the returned 'state'."""
    state = dict(state or {})
    seen = state.get('max_seen') if isinstance(state.get('max_seen'), (int, float)) else 0
    clock = None
    if lease and lease['instance_id'] != instance_id:
        lease = None
    if lease and now < lease['_issued'] - DAY:
        clock = 'behind'; now = lease['_issued']   # the license server's clock is the reference
    if seen and now < seen - CLOCK_SLACK:
        clock = 'back'; now = seen                 # turning the clock back does not extend a trial or a lease
    state['max_seen'] = max(seen, now)
    free = lease['free_device_limit'] if lease else FREE_LIMIT
    grace = lease['grace_days'] if lease else GRACE_DAYS
    over_grace = lease['over_limit_grace_days'] if lease else OVER_GRACE_DAYS
    out = {'now': now, 'clock': clock, 'devices': devices, 'free_device_limit': free, 'lease': None, 'banners': []}
    if lease is None:
        mode, plan, limit, lapse = 'unlicensed', 'free', free, None
    else:
        lapse = lease['_lease_expires']
        if lease['_license_expires'] is not None:
            lapse = min(lapse, lease['_license_expires'])
        if lease['status'] == 'revoked' or (lease['status'] in ('canceled', 'expired') and lease['_license_expires'] is None):
            lapse = min(lapse, lease['_issued'])
        plan, limit = lease['plan'], lease['device_limit']
        mode = 'active' if now < lapse else 'grace' if now < lapse + grace * DAY else 'lapsed'
        out['lease'] = {k: lease.get(k) for k in ('kind', 'kid', 'license_id', 'customer', 'plan', 'status', 'device_limit',
                                                     'free_device_limit', 'license_expires', 'grace_days', 'over_limit_grace_days',
                                                     'issued_at', 'lease_expires', 'updates')}
        if mode == 'lapsed':
            plan, limit = 'free', free
    lapsed_paid = mode in ('grace', 'lapsed') and lease is not None and lease['device_limit'] > free
    # Enrollment: below the limit it is open. Over it, a fresh or still-valid license gives over_grace days; a lapsed
    # license gives none above the free tier.
    enroll_limit = free if mode in ('grace', 'lapsed') else limit
    allow_over = mode in ('active', 'unlicensed') or not lapsed_paid
    over_since = state.get('over_since') if isinstance(state.get('over_since'), (int, float)) else None
    if devices is not None:
        if devices > enroll_limit:
            over_since = over_since if over_since is not None and over_since <= now else now
        else:
            over_since = None
    state['over_since'] = over_since
    over = devices is not None and devices > enroll_limit
    over_ends = over_since + over_grace * DAY if over_since is not None else None
    if devices is None:
        enroll_open, room = True, None   # cannot count: never block on our own failure
    elif devices < enroll_limit:
        enroll_open, room = True, None if allow_over else enroll_limit - devices
    elif allow_over:
        enroll_open, room = (over_ends is None or now < over_ends), None
    else:
        enroll_open, room = False, 0
    out.update(mode=mode, plan=plan, device_limit=limit, enroll_limit=enroll_limit, enroll_open=enroll_open, room=room,
               over=over, over_since=over_since, over_grace_ends=over_ends,
               lapse_at=lapse, grace_ends=(lapse + grace * DAY) if lapse is not None else None, lapsed_paid=lapsed_paid,
               updates=bool(lease and lease['updates'] and mode == 'active'), state=state)
    out['banners'] = banners(out, lease)
    return out


def banners(s, lease):
    """What the console shows above every page: [{'level': info|warning|critical, 'text'}], most serious first."""
    now, b = s['now'], []
    if s['clock']:
        b.append(('warning', 'This server\'s clock is wrong (it ' + ('is behind the license server' if s['clock'] == 'behind' else 'went back')
                  + '). Licensing uses the latest time it has seen; set the clock right (NTP).'))
    if s['mode'] == 'grace' and s['lapsed_paid']:
        b.append(('critical', 'The %s license ended on %s. Existing devices keep working, but no new devices beyond %d can enroll '
                              'and updates stopped. The free tier applies from %s. Renew it under Administration › License.'
                  % (s['lease']['plan'], _date(s['lapse_at']), s['free_device_limit'], _date(s['grace_ends']))))
    elif s['mode'] == 'lapsed' and s['lapsed_paid']:
        b.append(('warning', 'The license ended on %s, so the free tier (%d devices) applies. Renew it under Administration › License.'
                  % (_date(s['lapse_at']), s['free_device_limit'])))
    elif s['mode'] in ('grace', 'lapsed') and lease is not None and lease['kind'] == 'lease':
        b.append(('warning', 'HX RMM has not reached the license server since %s. Check that this server can reach license.hxrmm.app.'
                  % _date(lease['_issued'])))
    if s['over'] and s['devices'] is not None:
        if s['enroll_open'] and s['over_grace_ends']:
            b.append(('warning', '%d devices are using HX RMM and the license allows %d. New devices can enroll until %s; then '
                                 'enrollment stops until the license covers them. Existing devices keep working.'
                      % (s['devices'], s['enroll_limit'], _date(s['over_grace_ends']))))
        else:
            b.append(('critical', '%d devices are using HX RMM and the license allows %d, so new devices cannot enroll. '
                                  'Existing devices keep working. Add devices to the license under Administration › License.'
                      % (s['devices'], s['enroll_limit'])))
    elif s['devices'] is not None and s['enroll_limit'] and s['devices'] >= 0.9 * s['enroll_limit'] and s['mode'] in ('active', 'unlicensed'):
        b.append(('info', '%d of %d devices are in use.' % (s['devices'], s['enroll_limit'])))
    if s['mode'] == 'active' and lease:
        if lease['status'] == 'past_due':
            b.append(('warning', 'The payment for this license is past due. Update it in your HX RMM account to keep the license.'))
        if lease['plan'] == 'trial' and lease['_license_expires']:
            left = _days(lease['_license_expires'] - now)
            b.append(('warning' if left <= 7 else 'info', 'Trial: %d day%s left (ends %s).' % (left, '' if left == 1 else 's', _date(lease['_license_expires']))))
        elif lease['plan'] == 'paid' and lease['_license_expires'] and lease['status'] != 'active':
            b.append(('warning', 'The license ends on %s.' % _date(lease['_license_expires'])))
        if lease['kind'] == 'lease' and lease['_lease_expires'] - now < DAY and (lease['_license_expires'] is None or lease['_lease_expires'] < lease['_license_expires']):
            b.append(('warning', 'HX RMM could not reach the license server for a while. The license stays valid until %s; '
                                 'check that this server can reach license.hxrmm.app.' % _date(lease['_lease_expires'])))
        if lease['kind'] == 'offline':
            left = _days(lease['_lease_expires'] - now)
            if left <= 30:
                b.append(('warning', 'The offline license file runs out in %d day%s. Download a new one from your HX RMM account.' % (left, '' if left == 1 else 's')))
    order = {'critical': 0, 'warning': 1, 'info': 2}
    return [{'level': lv, 'text': t} for lv, t in sorted(b, key=lambda x: order[x[0]])]


# ---- devices --------------------------------------------------------------------------------------------------------

def count_devices(now=None, fleet=None, registry=None):
    """(active devices, devices by OS) from the agent fleet snapshot: enrolled agents seen during the last ACTIVE_DAYS,
    plus enrolled agents waiting for their first heartbeat. Falls back to the enrollment registry; (None, {}) when
    neither can be read."""
    now = time.time() if now is None else now
    try:
        d = json.loads((fleet or FLEET).read_text())
        rows = d.get('agents') if isinstance(d, dict) and d.get('collection_ok') is not False else None
        if isinstance(rows, list):
            n, by = 0, {}
            for a in rows:
                if not isinstance(a, dict) or a.get('enrolled') is not True:
                    continue
                seen = a.get('last_seen')
                if type(seen) in (int, float) and now - seen > ACTIVE_DAYS * DAY:
                    continue
                n += 1
                k = a.get('kind') if a.get('kind') in ('windows', 'linux', 'macos') else 'other'
                by[k] = by.get(k, 0) + 1
            return n, by
    except (OSError, ValueError):
        pass
    try:
        lines = (registry or REGISTRY).read_text().splitlines()
        return sum(1 for x in lines if x.endswith(' sentinel-agent')), {}
    except OSError:
        return None, {}


def registered(registry=None):
    try:
        return sum(1 for x in (registry or REGISTRY).read_text().splitlines() if x.endswith(' sentinel-agent'))
    except OSError:
        return None


def gate(s, now, reg):
    """The enrollment decision for the Sentinel receiver. max_registered caps the registry when only `room` devices may
    still enroll; None means no cap."""
    cap = reg + s['room'] if s['room'] is not None and reg is not None else None
    # The message the receiver gives a refused agent (and the enrollment wizard shows).
    if s['mode'] in ('grace', 'lapsed') and s['lapsed_paid']:
        msg = 'The HX RMM license has ended, so no new devices can enroll beyond the free tier (%d). Renew it under Administration > License.' % s['enroll_limit']
    else:
        msg = 'The HX RMM license allows %d devices and they are all in use, so no new devices can enroll. Add devices under Administration > License.' % s['enroll_limit']
    return {'schema': 1, 'written': int(now), 'enroll_open': s['enroll_open'], 'max_registered': cap, 'message': msg}


def write_gate(g, path=None):
    path = path or GATE
    if not path.parent.is_dir():
        return False
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.license.')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(g, f); f.write('\n'); f.flush(); os.fchmod(f.fileno(), 0o644); os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return True


# ---- the improvement program ----------------------------------------------------------------------------------------

def telemetry(by_os):
    """Anonymous server health for the improvement program: no names, addresses or customer data."""
    t = {'version': version(), 'devices_by_os': by_os}
    try:
        osr = dict(l.split('=', 1) for l in pathlib.Path('/etc/os-release').read_text().splitlines() if '=' in l)
        t['os'] = (osr.get('ID', '').strip('"') + ' ' + osr.get('VERSION_ID', '').strip('"')).strip()[:40]
    except (OSError, ValueError):
        pass
    t['python'] = '%d.%d' % sys.version_info[:2]
    try:
        t['uptime_days'] = round(float(pathlib.Path('/proc/uptime').read_text().split()[0]) / DAY, 1)
    except (OSError, ValueError, IndexError):
        pass
    disks = {}
    for name, p in (('root', '/'), ('data', '/var/lib/hxrmm'), ('backups', '/var/backups/hxrmm')):
        try:
            u = shutil.disk_usage(p); disks[name] = {'total_gb': round(u.total / 1e9, 1), 'used_pct': round(100 * u.used / u.total, 1) if u.total else None}
        except OSError:
            pass
    t['disks'] = disks
    try:
        r = subprocess.run(['systemctl', 'list-units', '--state=failed', '--no-legend', '--plain', 'hx*'], capture_output=True, text=True, timeout=10)
        failed = sorted({l.split()[0] for l in r.stdout.splitlines() if l.strip() and re.fullmatch(r'hx[a-z0-9-]{1,40}\.(service|timer)', l.split()[0])})
        t['failed_units'] = failed[:40]
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        b = json.loads(pathlib.Path('/var/lib/hxrmm/self-backup/status.json').read_text())
        t['backup'] = {'ok': b.get('ok') is True, 'age_hours': round((time.time() - b['finished']) / 3600, 1) if type(b.get('finished')) in (int, float) else None}
    except (OSError, ValueError, AttributeError, TypeError):
        pass
    return t


# ---- the license server ---------------------------------------------------------------------------------------------

class SameHost(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != 'https' or urllib.parse.urlsplit(newurl).hostname != urllib.parse.urlsplit(req.full_url).hostname:
            raise urllib.error.HTTPError(req.full_url, code, 'The license server redirected to another host', headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler(), SameHost())


class Unreachable(Exception):
    pass


def post(path, body, base=None):
    """POST JSON to the license server: (status, answer). Raises Unreachable on network problems. Tests replace it."""
    url = (base or settings()['server']) + path
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method='POST',
                                 headers={'Content-Type': 'application/json', 'Accept': 'application/json', 'User-Agent': UA % version()})
    try:
        with OPENER.open(req, timeout=TIMEOUT) as r:
            return r.status, _answer(r.read(262145))
    except urllib.error.HTTPError as e:
        try:
            return e.code, _answer(e.read(65537))
        except Exception:
            return e.code, {}
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise Unreachable('Could not reach the license server (%s)' % str(getattr(e, 'reason', e))[:160]) from None


def _answer(raw):
    if len(raw) > 262144:
        return {}
    try:
        d = json.loads(raw.decode('utf-8'))
    except (ValueError, UnicodeDecodeError):
        return {}
    return d if isinstance(d, dict) else {}


def refusal(status, d):
    code = d.get('error') if isinstance(d.get('error'), str) else ''
    known = {'unknown_key': 'The license server does not know this license key. Check it and try again.',
             'bound_elsewhere': 'This license key is in use on another HX RMM server. Release it there (Deactivate) or in your HX RMM account, then try again.',
             'trial_used': 'A trial was already used for this e-mail address or this server.',
             'instance_licensed': 'This server already has a trial or paid license on the license server. Enter its key, or release it in your HX RMM account.',
             'revoked': 'This license was revoked. Contact HX RMM support.',
             'rate_limited': 'The license server asked to wait a little. Try again in a few minutes.',
             'invalid_request': 'The license server refused the request as invalid.',
             'unavailable': 'The license server is not available right now. The current license keeps working; try again later.'}
    msg = known.get(code) or (d.get('message') if isinstance(d.get('message'), str) else '') or 'The license server answered with error %d.' % status
    return msg[:300], code or 'http_%d' % status


def _store(answer, iid, source, key=None):
    """Check and keep a lease from the license server. Returns the payload."""
    lease = verify(answer.get('lease'))
    need(lease['instance_id'] == iid, 'The license server sent a license for another server')
    cur = _read('license.json', {}) or {}
    key = answer.get('license_key') if isinstance(answer.get('license_key'), str) and KEY_RE.fullmatch(answer['license_key']) else key or cur.get('license_key')
    _write('license.json', {'license_key': key, 'license_id': lease['license_id'], 'lease': answer['lease'].strip(), 'source': source,
                            'updated': int(time.time())})
    st = _read('state.json', {}) or {}
    st.update(last_ok=int(time.time()), last_error=None, last_code=None)
    st['max_seen'] = max(lease['_issued'], min(time.time(), lease['_issued'] + DAY))   # the server's clock resets ours
    _write('state.json', st)
    return lease


def _failed(msg, code=None):
    st = _read('state.json', {}) or {}
    st.update(last_error=msg, last_code=code)
    _write('state.json', st)


def _mark(k, v):
    st = _read('state.json', {}) or {}
    st[k] = v
    _write('state.json', st)


def _call(path, body, iid, source, key=None):
    st = _read('state.json', {}) or {}
    st['last_attempt'] = int(time.time())
    _write('state.json', st)
    try:
        status, d = post(path, body)
    except Unreachable as e:
        _failed(str(e), 'unreachable'); raise Invalid(str(e)) from None
    if status == 200 and d.get('lease'):
        try:
            return _store(d, iid, source, key)
        except Invalid as e:
            _failed(str(e), 'bad_lease'); raise
    msg, code = refusal(status, d)
    _failed(msg, code)
    raise Invalid(msg)


def current():
    """(license.json, verified lease payload or None, why the stored lease was refused or None)."""
    lic = _read('license.json', {}) or {}
    if not lic.get('lease'):
        return lic, None, None
    try:
        return lic, verify(lic['lease']), None
    except Invalid as e:
        return lic, None, str(e)


def _base(iid):
    n, _ = count_devices()
    return {'instance_id': iid, 'version': version(), 'devices': n or 0}


def checkin(force=False):
    """The daily check-in. Without a license key: the first time, start the trial (a new install's trial starts on its
    own); when that is refused or was tried before, register for the free tier. With a key: renew the lease."""
    with LOCK:
        iid = instance()['instance_id']; lic, lease, _ = current(); cfg = settings()
        n, by = count_devices()
        body = {'instance_id': iid, 'version': version(), 'devices': n or 0}
        if not lic.get('license_key'):
            st = _read('state.json', {}) or {}
            if not st.get('trial_tried') and lic.get('source') != 'deactivated':
                try:
                    got = _call('trial', body, iid, 'trial')
                    _mark('trial_tried', True)
                    return got
                except Invalid:
                    if (_read('state.json', {}) or {}).get('last_code') not in ('trial_used', 'instance_licensed'):
                        raise   # unreachable or refused for another reason: the trial is tried again next time
                    _mark('trial_tried', True)
            return _call('register', body, iid, 'register')
        body.update(license_key=lic['license_key'], telemetry_opt_in=cfg['improvement_program'],
                    telemetry=telemetry(by) if cfg['improvement_program'] else None)
        return _call('lease', body, iid, lic.get('source') or 'lease')


def due(now=None):
    now = time.time() if now is None else now
    lic, lease, _ = current(); st = _read('state.json', {}) or {}
    if lease and lease['kind'] == 'offline':
        return False   # a server without internet: Refresh now on the License page checks in by hand
    if now - (st.get('last_attempt') or 0) < RETRY:
        return False
    return lease is None or now - (st.get('last_ok') or 0) >= CHECKIN_EVERY or lease['_lease_expires'] - now < RENEW_BEFORE


def activate(key):
    key = key.strip().upper() if isinstance(key, str) else ''
    need(KEY_RE.fullmatch(key) is not None, 'A license key looks like HX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX')
    with LOCK:
        iid = instance()['instance_id']
        return _call('activate', dict(_base(iid), license_key=key), iid, 'activate', key)


def trial(email=None):
    """Start the 30-day trial by hand (a new install starts it on its own at its first check-in)."""
    email = email.strip() if isinstance(email, str) else ''
    need(not email or (len(email) <= 254 and EMAIL_RE.fullmatch(email) is not None), 'Enter a valid e-mail address, or leave it empty')
    with LOCK:
        iid = instance()['instance_id']
        return _call('trial', dict(_base(iid), **({'email': email} if email else {})), iid, 'trial')


def deactivate():
    """Release the license key on the license server, then fall back to a free license for this server."""
    with LOCK:
        iid = instance()['instance_id']; lic, lease, _ = current()
        need(lic.get('license_key'), 'This server has no license key to release')
        try:
            status, d = post('deactivate', {'license_key': lic['license_key'], 'instance_id': iid})
        except Unreachable as e:
            raise Invalid(str(e)) from None
        if status != 200 and not (status == 404 and d.get('error') == 'unknown_key'):
            raise Invalid(refusal(status, d)[0])
        _write('license.json', {'license_key': None, 'license_id': None, 'lease': None, 'source': 'deactivated', 'updated': int(time.time())})
    try:
        checkin(True)   # a free license again
    except Invalid:
        pass


def import_offline(text):
    """An offline license file (one line: the token)."""
    need(isinstance(text, str) and len(text) <= 16384, 'The file is too large to be an HX RMM license')
    lease = verify(text.strip())
    iid = instance()['instance_id']
    need(lease['instance_id'] == iid, 'This license file was made for another server (instance %s). This server is %s.' % (lease['instance_id'], iid))
    need(lease['_lease_expires'] > time.time(), 'This license file has run out. Download a new one from your HX RMM account.')
    with LOCK:
        lic = _read('license.json', {}) or {}
        _write('license.json', {'license_key': lic.get('license_key'), 'license_id': lease['license_id'], 'lease': text.strip(),
                                'source': 'offline', 'updated': int(time.time())})
    return lease


def set_program(on):
    need(isinstance(on, bool), 'Choose on or off')
    d = _read('settings.json', {}) or {}
    d['improvement_program'] = on
    _write('settings.json', d)
    return on


def feedback(category, message, email=None):
    need(category in CATEGORIES, 'Choose idea, problem or other')
    need(isinstance(message, str) and 3 <= len(message.strip()) <= 5000, 'Write between 3 and 5,000 characters')
    if email:
        need(isinstance(email, str) and len(email) <= 254 and EMAIL_RE.fullmatch(email.strip()), 'Enter a valid e-mail address, or leave it empty')
    iid = instance()['instance_id']; lic, _, _ = current()
    try:
        status, d = post('feedback', {'license_key': lic.get('license_key'), 'instance_id': iid, 'category': category,
                                      'message': message.strip(), 'contact_email': email.strip() if email else None, 'version': version()})
    except Unreachable as e:
        raise Invalid(str(e)) from None
    need(status == 200, refusal(status, d)[0])
    return True


def feed_headers():
    """For Update Center: what the release server needs to offer this server its releases."""
    lic, lease, _ = current()
    inst = instance(create=False)
    h = {}
    if inst:
        h['X-HX-Instance'] = inst['instance_id']
    if lease:
        h['Authorization'] = 'Bearer ' + lic['lease'].strip()
    return h


# ---- status ---------------------------------------------------------------------------------------------------------

def mask(key):
    return (key[:3] + '•••••-' * 4 + key[-5:]) if isinstance(key, str) and KEY_RE.fullmatch(key) else None


def status(now=None, store=True):
    """Everything the License page and the banners need (no license key, only its last group)."""
    now = time.time() if now is None else now
    inst = instance(create=store) or {}
    lic, lease, refused = current()
    st = _read('state.json', {}) or {}
    devices, by = count_devices(now)
    s = evaluate(lease, inst.get('instance_id'), now, devices, st)
    if store and (st.get('over_since') != s['state'].get('over_since') or s['state']['max_seen'] - (st.get('max_seen') or 0) >= 600):
        st.update(s['state'])
        try:
            _write('state.json', st)
        except OSError:
            pass
    s.pop('state')
    cfg = settings()
    s.update(instance_id=inst.get('instance_id'), license_key=mask(lic.get('license_key')), source=lic.get('source'),
             refused=refused, devices_by_os=by, improvement_program=cfg['improvement_program'],
             server=urllib.parse.urlsplit(cfg['server']).hostname, version=version(),
             checkin={'last_ok': st.get('last_ok'), 'last_attempt': st.get('last_attempt'), 'error': st.get('last_error'), 'code': st.get('last_code')},
             keys=sorted(KEYS))
    if refused and lic.get('lease'):
        s['banners'].insert(0, {'level': 'warning', 'text': 'The stored license could not be checked (%s), so the free tier applies.' % refused})
    return s


def tick(now=None):
    """hxrmm-license.timer: check in when due, then work out the license and write the enrollment gate."""
    if due(now):
        try:
            checkin()
        except Invalid as e:
            print('License check-in:', e, flush=True)
    s = status(now)
    g = gate(s, s['now'], registered())
    write_gate(g)
    print('License: %s %s, %s of %s devices, enrollment %s' % (s['plan'], s['mode'], s['devices'], s['enroll_limit'],
                                                             'open' if g['enroll_open'] else 'closed'), flush=True)
    return s


# ---- Update Center routes (Administration › License) ----------------------------------------------------------------

ACTIONS = ('refresh', 'activate', 'trial', 'deactivate', 'offline', 'program', 'feedback')
ADMIN_ACTIONS = ('activate', 'trial', 'deactivate', 'offline')   # change which license this server runs under


def api(post_request, data, can_admin, can_settings):
    """(http status, answer) for /updates/api/license. Update Center has already checked the session and, for changes,
    the role (hxrbac). After a change the enrollment gate is written at once."""
    if post_request:
        a = data.get('action')
        need(a in ACTIONS, 'Unknown action')
        need(can_admin if a in ADMIN_ACTIONS else can_settings, 'Only an administrator can change the license')
        note = None
        if a == 'refresh':
            checkin(True); note = 'Checked in with the license server.'
        elif a == 'activate':
            activate(data.get('key')); note = 'The license key is now in use on this server.'
        elif a == 'trial':
            trial(data.get('email')); note = 'The 30-day trial has started.' + (' The license key was also sent to that e-mail address.' if data.get('email') else '')
        elif a == 'deactivate':
            deactivate(); note = 'The license key was released; this server is on the free tier now.'
        elif a == 'offline':
            import_offline(data.get('file')); note = 'The offline license file is in use.'
        elif a == 'program':
            set_program(data.get('on')); note = 'Thank you for joining the improvement program.' if data.get('on') else 'This server left the improvement program.'
        elif a == 'feedback':
            feedback(data.get('category'), data.get('message'), data.get('email')); note = 'Thank you: your feedback was sent.'
        s = status()
        write_gate(gate(s, s['now'], registered()))
        return 200, dict(s, can_admin=can_admin, can_edit=can_settings, note=note)
    return 200, dict(status(), can_admin=can_admin, can_edit=can_settings)


def audit_body(data):
    """What the audit log keeps of a License request: never the key, the file or the message text."""
    a = data.get('action') if isinstance(data, dict) else None
    out = {'action': a if a in ACTIONS else 'unknown'}
    if a == 'program':
        out['on'] = data.get('on') is True
    if a == 'feedback':
        out['category'] = data.get('category') if data.get('category') in CATEGORIES else None
    if a == 'activate' and isinstance(data.get('key'), str):
        out['key'] = mask(data['key'].strip().upper()) or 'invalid'
    return out


def main(argv):
    os.umask(0o077)
    cmd = argv[1:] or ['status']
    try:
        if cmd == ['status']:
            print(json.dumps(status(), indent=2, default=str))
        elif cmd == ['tick']:
            tick()
        elif cmd in (['checkin'], ['refresh']):
            checkin(True); print(json.dumps(status(), indent=2, default=str))
        elif len(cmd) == 2 and cmd[0] == 'activate':
            activate(cmd[1]); print('The license key is in use on this server.')
        elif cmd[0] == 'trial' and len(cmd) <= 2:
            trial(cmd[1] if len(cmd) == 2 else None); print('The 30-day trial has started.')
        elif cmd == ['deactivate']:
            deactivate(); print('The license key was released.')
        elif len(cmd) == 2 and cmd[0] == 'import':
            import_offline(pathlib.Path(cmd[1]).read_text()); print('The offline license file is in use.')
        elif len(cmd) == 2 and cmd[0] == 'program' and cmd[1] in ('on', 'off'):
            set_program(cmd[1] == 'on'); print('Improvement program: ' + cmd[1])
        elif cmd == ['instance']:
            print(instance()['instance_id'])
        else:
            print(__doc__.split('\n\n')[-1], file=sys.stderr); return 2
        if cmd[0] not in ('status', 'tick', 'instance'):
            s = status(); write_gate(gate(s, s['now'], registered()))
    except (Invalid, OSError) as e:
        print('HX RMM license:', e, file=sys.stderr); return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
