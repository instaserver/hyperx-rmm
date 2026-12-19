#!/usr/bin/env python3
"""HX RMM notifications: e-mail, Microsoft Teams, ntfy, Gotify, Discord, Slack, Pushover, Matrix, a signed JSON webhook
and browser push.

One settings file for every sender, /etc/hxrmm/notify.json (root-only, 0600). Administration → Notifications
edits it (through Update Center); it can also be written by hand:

{
  "smtp":    {"enabled": true, "host": "smtp.example.com", "port": 587, "security": "starttls",
              "username": "rmm@example.com", "password": "...", "from": "rmm@example.com", "to": ["ops@example.com"]},
  "teams":   {"enabled": true, "url": "https://example.webhook.office.com/..."},
  "ntfy":    {"enabled": true, "url": "https://ntfy.example.com", "topic": "hyperx", "token": "..."},
  "gotify":  {"enabled": true, "url": "https://gotify.example.com", "token": "..."},
  "discord": {"enabled": true, "url": "https://discord.com/api/webhooks/..."},
  "slack":   {"enabled": true, "url": "https://hooks.slack.com/services/..."},
  "pushover": {"enabled": true, "token": "...", "user": "..."},
  "matrix":  {"enabled": true, "url": "https://matrix.example.com", "room": "!AbCdEf:example.com", "token": "..."},
  "webhook": {"enabled": true, "url": "https://hooks.example.com/hyperx", "secret": "..."},
  "webpush": {"enabled": true},
  "digest_time": "08:00", "timezone": "Europe/London"
}

"webpush" (browser push) has no settings of its own: its key is /etc/hxrmm/webpush/vapid.json and each person
turns it on for their own browsers (hxwebpush.py).

Every channel also takes routing settings, all optional (left out, a channel delivers everything at once):

  "min_severity": "warning"                         info, warning or critical: drop anything below it
  "quiet_hours": {"start": "22:00", "end": "07:00"}  hold notices until the quiet hours end, then send one summary
  "critical_in_quiet_hours": true                    critical notices still go out during quiet hours (default)
  "digest": true                                     notices below critical wait for the daily digest

HX NOTIFY 1.3, the on-call rota (optional): critical notices (or warning and up) also go straight to the person on
call, by e-mail through the SMTP settings and by browser push to their RMM account, whatever the quiet hours say:

  "oncall": {"enabled": true, "min_severity": "critical", "start": "2026-01-05", "handover": "09:00", "days": 7,
             "people": [{"name": "Alex", "email": "alex@example.com", "account": "alex"}, {"name": "Sam", ...}],
             "overrides": [{"from": "2026-02-02", "to": "2026-02-04", "name": "Sam"}]}

Shifts start at "handover" on "start" and last "days" days; people take turns in the listed order. An override puts
someone on call for whole days, from and to inclusive.

Times are in "timezone" (an IANA name), or the server's own time zone when it is not set. Held notices are kept in
/var/lib/hxrmm/notify/ (root only) and sent by hxrmm-notify.timer, which runs "hxnotify.py flush" every
minute. If a notice cannot be held, it is sent at once.

send(subject, body, severity='warning') is used by Sentinel, Patch Center and node maintenance. severity is one of
SEVERITIES; an unknown value counts as warning. send() never raises: it returns a short outcome such as
"SMTP sent; Teams failed; ntfy held for quiet hours" for the caller's own log.

The webhook posts JSON and signs it: X-HX-Signature is "sha256=" + hex HMAC-SHA256(secret, timestamp + "." +
body), where timestamp is the X-HX-Timestamp header and body the raw request body (each header is also sent under its
HyperX RMM 1.x name, X-HyperX-*). Receivers should reject a
timestamp more than five minutes old. See docs/NOTIFICATIONS.md.

  hxnotify.py flush              send held notices that are due (run by hxrmm-notify.timer)
  hxnotify.py test CHANNEL       send a test notice on one channel now
  hxnotify.py status             channels and held notices
"""
import datetime, fcntl, hashlib, hmac, json, os, pathlib, re, secrets, ssl, sys, time, urllib.error, urllib.parse, urllib.request

FILE = pathlib.Path('/etc/hxrmm/notify.json')
STATE = pathlib.Path('/var/lib/hxrmm/notify')
SEVERITIES = ('info', 'warning', 'critical')
CHANNELS = ('smtp', 'teams', 'ntfy', 'gotify', 'discord', 'slack', 'pushover', 'matrix', 'webhook', 'webpush')
LABEL = {'smtp': 'SMTP', 'teams': 'Teams', 'ntfy': 'ntfy', 'gotify': 'Gotify', 'discord': 'Discord', 'slack': 'Slack',
         'pushover': 'Pushover', 'matrix': 'Matrix', 'webhook': 'Webhook', 'webpush': 'Browser push'}
DONE = {'smtp': 'sent'}  # outcome word per channel; the rest say "accepted" (the service took it)
# Fields that are secret: never sent back to the browser, kept when the browser leaves them blank.
SECRET = {'smtp': ('password',), 'teams': ('url',), 'ntfy': ('token',), 'gotify': ('token',), 'discord': ('url',),
          'slack': ('url',), 'pushover': ('token', 'user'), 'matrix': ('token',), 'webhook': ('url', 'secret'), 'webpush': ()}
# The fields a secret is bound to: change one and the stored secret is dropped (it must be typed again).
BOUND = {'smtp': ('host', 'username'), 'ntfy': ('url',), 'gotify': ('url',), 'matrix': ('url',)}
ROUTING = ('enabled', 'min_severity', 'quiet_hours', 'critical_in_quiet_hours', 'digest')
FIELDS = {'smtp': ('host', 'port', 'security', 'username', 'password', 'from', 'to'), 'teams': ('url',),
          'ntfy': ('url', 'topic', 'token'), 'gotify': ('url', 'token'), 'discord': ('url',), 'slack': ('url',),
          'pushover': ('token', 'user'), 'matrix': ('url', 'room', 'token'), 'webhook': ('url', 'secret'), 'webpush': ()}
PUSHOVER = 'https://api.pushover.net/1/messages.json'
PUSHOVER_KEY = re.compile(r'^[A-Za-z0-9]{30}$')
MATRIX_ROOM = re.compile(r'^![A-Za-z0-9._=/+-]{1,200}:[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$')
HELD_LIMIT = 500          # per channel; the oldest go first
HELD_DAYS = 7             # a notice not delivered within a week is dropped
RETRY = 300               # seconds before a failed summary is tried again
TIMEOUT = 10
USER_AGENT = 'HX-RMM-Notify/1.0'


class Invalid(ValueError):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw): return None


OPENER = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))


# ---------------------------------------------------------------------------------------------- settings

def load(path=None):
    try:
        d = json.loads((path or FILE).read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def channel(cfg, name):
    c = cfg.get(name)
    return c if isinstance(c, dict) else {}


def enabled(cfg):
    return [n for n in CHANNELS if channel(cfg, n).get('enabled') is True]


def configured(cfg=None):
    return bool(enabled(load() if cfg is None else cfg))


def rank(severity):
    return SEVERITIES.index(severity) if severity in SEVERITIES else 1


def _need(ok, msg):
    if not ok: raise Invalid(msg)


HHMM = re.compile(r'^([01]\d|2[0-3]):([0-5]\d)$')
EMAIL = re.compile(r'^[^@\s<>,;"]{1,64}@[A-Za-z0-9.-]{1,253}$')
HOSTNAME = re.compile(r'^[A-Za-z0-9.-]{1,253}$')
TOPIC = re.compile(r'^[A-Za-z0-9_-]{1,64}$')


def _url(value, what):
    _need(isinstance(value, str) and len(value) <= 2048, what + ': enter an address')
    u = urllib.parse.urlsplit(value.strip())
    _need(u.scheme == 'https' and u.hostname, what + ': the address must start with https://')
    _need(not u.username and not u.password, what + ': put credentials in their own field, not in the address')
    return value.strip()


def _minutes(hhmm):
    m = HHMM.match(hhmm or '')
    return int(m.group(1)) * 60 + int(m.group(2)) if m else None


def _routing(src, out, label):
    sev = src.get('min_severity', 'info')
    _need(sev in SEVERITIES, label + ': minimum severity must be info, warning or critical')
    out['min_severity'] = sev
    q = src.get('quiet_hours')
    if q:
        _need(isinstance(q, dict) and _minutes(q.get('start')) is not None and _minutes(q.get('end')) is not None,
              label + ': quiet hours need a start and an end such as 22:00 and 07:00')
        _need(q['start'] != q['end'], label + ': quiet hours start and end must differ')
        out['quiet_hours'] = {'start': q['start'], 'end': q['end']}
    else:
        out.pop('quiet_hours', None)
    out['critical_in_quiet_hours'] = src.get('critical_in_quiet_hours', True) is not False
    out['digest'] = src.get('digest') is True


def validate_channel(name, c, complete):
    """Clean one channel's settings. complete: every field the channel needs to send must be there (enabled or tested)."""
    _need(name in CHANNELS, 'Unknown channel')
    _need(isinstance(c, dict), 'Expected settings')
    label = LABEL[name]; out = dict(c); out['enabled'] = c.get('enabled') is True
    have = lambda k: isinstance(c.get(k), str) and c[k].strip() != ''
    if name == 'smtp':
        if complete or have('host'):
            _need(have('host') and HOSTNAME.match(c['host'].strip()), 'E-mail: enter the mail server name')
            out['host'] = c['host'].strip()
        port = c.get('port', 587)
        if isinstance(port, str) and port.strip().isdigit(): port = int(port.strip())
        _need(isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535, 'E-mail: the port must be 1–65535')
        out['port'] = port
        _need(c.get('security', 'starttls') in ('starttls', 'ssl'), 'E-mail: security must be STARTTLS or SSL/TLS')
        out['security'] = c.get('security', 'starttls')
        if have('username'): out['username'] = c['username'].strip()[:256]
        else: out.pop('username', None)
        if complete and out.get('username'): _need(have('password'), 'E-mail: enter the password for the user name')
        if complete or have('from'):
            _need(have('from') and EMAIL.match(c['from'].strip()), 'E-mail: enter the sender address')
            out['from'] = c['from'].strip()
        to = c.get('to', [])
        if isinstance(to, str): to = [t for t in re.split(r'[\s,;]+', to) if t]
        _need(isinstance(to, list) and len(to) <= 20 and all(isinstance(t, str) and EMAIL.match(t) for t in to),
              'E-mail: enter up to 20 recipient addresses')
        _need(to or not complete, 'E-mail: enter at least one recipient')
        out['to'] = to
    elif name == 'ntfy':
        out['url'] = _url(c.get('url') or 'https://ntfy.sh', 'ntfy server')
        if complete or have('topic'):
            _need(have('topic') and TOPIC.match(c['topic'].strip()), 'ntfy: the topic may use letters, digits, - and _ (up to 64)')
            out['topic'] = c['topic'].strip()
    elif name == 'gotify':
        if complete or have('url'): out['url'] = _url(c.get('url'), 'Gotify server')
        if complete: _need(have('token'), 'Gotify: enter the application token')
    elif name == 'pushover':   # HX NOTIFY 1.3: Pushover (api.pushover.net); both keys are secret
        if complete:
            _need(have('token') and PUSHOVER_KEY.match(c['token'].strip()), 'Pushover: enter the application API token (30 letters and digits)')
            _need(have('user') and PUSHOVER_KEY.match(c['user'].strip()), 'Pushover: enter the user or group key (30 letters and digits)')
    elif name == 'matrix':     # HX NOTIFY 1.3: a Matrix room, through the homeserver's client API
        if complete or have('url'): out['url'] = _url(c.get('url'), 'Matrix homeserver')
        if complete or have('room'):
            _need(have('room') and MATRIX_ROOM.match(c['room'].strip()), 'Matrix: enter the room ID, such as !AbCdEf:example.com (Room settings › Advanced)')
            out['room'] = c['room'].strip()
        if complete: _need(have('token'), 'Matrix: enter the access token of the account that posts')
    elif name == 'webpush':
        pass  # nothing to set here: devices subscribe themselves
    elif name == 'webhook':
        if complete or have('url'): out['url'] = _url(c.get('url'), 'Webhook')
        if complete or have('secret'):
            _need(have('secret') and 16 <= len(c['secret']) <= 256, 'Webhook: the signing secret must be 16–256 characters')
    else:  # teams, discord, slack: the address is the credential
        if complete or have('url'): out['url'] = _url(c.get('url'), label + ' webhook')
    for k in SECRET[name]:
        if k in out and not have(k): out.pop(k)
    _routing(c, out, label if name != 'smtp' else 'E-mail')
    return out


def validate(cfg):
    """Clean a whole settings file. Unknown top-level keys are kept."""
    _need(isinstance(cfg, dict), 'Expected settings')
    out = dict(cfg)
    for name in CHANNELS:
        if name in cfg:
            c = cfg[name]
            out[name] = validate_channel(name, c, isinstance(c, dict) and c.get('enabled') is True)
    t = cfg.get('digest_time', '08:00')
    _need(_minutes(t) is not None, 'The digest time must look like 08:00')
    out['digest_time'] = t
    tz = cfg.get('timezone') or ''
    _need(isinstance(tz, str) and (tz == '' or _zone(tz) is not None), 'Unknown time zone')
    out['timezone'] = tz
    if 'oncall' in cfg: out['oncall'] = validate_oncall(cfg['oncall'])
    return out


def merge(current, incoming):
    """Settings from the browser over the saved ones: a secret left blank keeps its saved value."""
    _need(isinstance(incoming, dict), 'Expected settings')
    out = dict(current)
    for name in CHANNELS:
        if name not in incoming: continue
        new = incoming[name]; _need(isinstance(new, dict), 'Expected settings')
        old = channel(current, name); c = dict(old)
        c.update({k: v for k, v in new.items() if k in ROUTING + FIELDS[name] and k not in SECRET[name]})
        # HX SECURITY REVIEW 1.2.0: a stored password or token is kept only while it still goes to the same place.
        # Moving a channel to another server needs the secret again, so a changed address can never receive it.
        moved = any(str(c.get(f) or '').strip().lower() != str(old.get(f) or '').strip().lower() for f in BOUND.get(name, ()))
        for k in SECRET[name]:
            v = new.get(k)
            if isinstance(v, str) and v.strip(): c[k] = v.strip()
            elif new.get(k + '_clear') is True or (moved and k not in BOUND.get(name, ())): c.pop(k, None)
        if 'quiet_hours' in new and not new['quiet_hours']: c.pop('quiet_hours', None)
        out[name] = c
    for k in ('digest_time', 'timezone', 'oncall'):
        if k in incoming: out[k] = incoming[k]
    return validate(out)


def _hint(url):
    try:
        u = urllib.parse.urlsplit(url); return f'{u.scheme}://{u.hostname}/…'
    except (ValueError, TypeError):
        return ''


def public(cfg):
    """The settings without secrets, for the browser: a secret shows only whether it is set (and a URL's host)."""
    out = {'channels': {}, 'digest_time': cfg.get('digest_time', '08:00'), 'timezone': cfg.get('timezone', '')}
    for name in CHANNELS:
        c = channel(cfg, name); p = {k: v for k, v in c.items() if k not in SECRET[name]}
        p['enabled'] = c.get('enabled') is True
        for k in SECRET[name]:
            p[k + '_set'] = bool(c.get(k))
            if k == 'url' and c.get(k): p['url_hint'] = _hint(c[k])
        out['channels'][name] = p
    out['oncall'] = dict(cfg.get('oncall') or {'enabled': False})
    if out['oncall'].get('enabled'):
        now = time.time(); who, why = on_call(cfg, now)
        out['oncall']['shifts'] = shifts(cfg, now)
        out['oncall']['now'] = {'name': who['name'], 'override': why == 'override'} if who else None
    return out


# ---------------------------------------------------------------------------------------------- time

def _zone(name):
    try:
        import zoneinfo
        return zoneinfo.ZoneInfo(name)
    except Exception:
        return None


def local(now, cfg):
    tz = _zone(cfg.get('timezone')) if cfg.get('timezone') else None
    return datetime.datetime.fromtimestamp(now, tz) if tz else datetime.datetime.fromtimestamp(now)


def quiet(c, when):
    """Is datetime when inside the channel's quiet hours?"""
    q = c.get('quiet_hours') or {}
    s, e = _minutes(q.get('start')), _minutes(q.get('end'))
    if s is None or e is None or s == e: return False
    m = when.hour * 60 + when.minute
    return s <= m < e if s < e else (m >= s or m < e)


def decide(c, severity, when):
    """What a channel does with a notice now: send, skip (below its minimum), quiet (hold) or digest (hold)."""
    if rank(severity) < rank(c.get('min_severity', 'info')): return 'skip'
    in_quiet = quiet(c, when)
    if severity == 'critical':
        return 'quiet' if in_quiet and c.get('critical_in_quiet_hours', True) is False else 'send'
    if c.get('digest') is True: return 'digest'
    return 'quiet' if in_quiet else 'send'


# ---------------------------------------------------------------------------------------------- senders

def _clip(text, n):
    return text if len(text) <= n else text[:n - 1] + '…'


def _post(url, payload, opener, headers=None, data=None, method='POST'):
    _url(url, 'Address')
    h = {'Content-Type': 'application/json', 'User-Agent': USER_AGENT}; h.update(headers or {})
    req = urllib.request.Request(url, data=data if data is not None else json.dumps(payload).encode(), headers=h, method=method)
    with (opener or OPENER).open(req, timeout=TIMEOUT) as response:
        _need(200 <= response.status < 300, f'HTTP {response.status}')


def _smtp(c, m, opener):
    import smtplib
    from email.message import EmailMessage
    msg = EmailMessage(); msg['Subject'] = m['subject']; msg['From'] = c['from']; msg['To'] = ', '.join(c['to'])
    msg['X-HX-Severity'] = m['severity']; msg['X-HyperX-Severity'] = m['severity']   # and its 1.x name
    if m['severity'] == 'critical': msg['Importance'] = 'high'; msg['X-Priority'] = '1'
    msg.set_content(m['body'])
    ctx = ssl.create_default_context(); mode = c.get('security', 'starttls'); _need(mode in ('ssl', 'starttls'), 'TLS required')
    with (smtplib.SMTP_SSL(c['host'], int(c.get('port', 465)), timeout=TIMEOUT, context=ctx) if mode == 'ssl'
          else smtplib.SMTP(c['host'], int(c.get('port', 587)), timeout=TIMEOUT)) as s:
        if mode == 'starttls': s.ehlo(); s.starttls(context=ctx); s.ehlo()
        if c.get('username'): s.login(c['username'], c['password'])
        _need(not s.send_message(msg), 'A recipient was rejected')


def _teams(c, m, opener):
    color = {'critical': 'Attention', 'warning': 'Warning'}.get(m['severity'], 'Default')
    _post(c['url'], {'type': 'message', 'attachments': [{'contentType': 'application/vnd.microsoft.card.adaptive', 'contentUrl': None, 'content': {
        '$schema': 'http://adaptivecards.io/schemas/adaptive-card.json', 'type': 'AdaptiveCard', 'version': '1.2',
        'body': [{'type': 'TextBlock', 'weight': 'Bolder', 'text': m['subject'], 'wrap': True, 'color': color},
                 {'type': 'TextBlock', 'text': _clip(m['body'], 20000), 'wrap': True}]}}]}, opener)


def _ntfy(c, m, opener):
    headers = {'Authorization': 'Bearer ' + c['token']} if c.get('token') else {}
    _post(c.get('url') or 'https://ntfy.sh', {
        'topic': c['topic'], 'title': _clip(m['subject'], 250), 'message': _clip(m['body'], 3800),
        'priority': {'info': 3, 'warning': 4, 'critical': 5}[m['severity']],
        'tags': [{'info': 'information_source', 'warning': 'warning', 'critical': 'rotating_light'}[m['severity']]]}, opener, headers)


def _gotify(c, m, opener):
    _post(c['url'].rstrip('/') + '/message', {'title': _clip(m['subject'], 250), 'message': _clip(m['body'], 20000),
          'priority': {'info': 2, 'warning': 5, 'critical': 8}[m['severity']]}, opener, {'X-Gotify-Key': c['token']})


def _discord(c, m, opener):
    _post(c['url'], {'username': 'HX RMM', 'allowed_mentions': {'parse': []}, 'embeds': [{
        'title': _clip(m['subject'], 256), 'description': _clip(m['body'], 4000), 'footer': {'text': m['severity'].upper()},
        'color': {'info': 0x3B82F6, 'warning': 0xF59E0B, 'critical': 0xEF4444}[m['severity']]}]}, opener)


def _slack_escape(t):
    return t.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def _slack(c, m, opener):
    icon = {'info': ':information_source:', 'warning': ':warning:', 'critical': ':rotating_light:'}[m['severity']]
    _post(c['url'], {'text': f"{icon} *{_slack_escape(m['subject'])}*\n{_slack_escape(_clip(m['body'], 3500))}"}, opener)


def _pushover(c, m, opener):
    form = urllib.parse.urlencode({'token': c['token'], 'user': c['user'], 'title': _clip(m['subject'], 250),
                                   'message': _clip(m['body'], 1024), 'priority': {'info': -1, 'warning': 0, 'critical': 1}[m['severity']]})
    _post(PUSHOVER, None, opener, {'Content-Type': 'application/x-www-form-urlencoded'}, data=form.encode())


def _html(t):
    return t.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def _matrix(c, m, opener):
    icon = {'info': 'ℹ️', 'warning': '⚠️', 'critical': '🚨'}[m['severity']]
    body = _clip(m['body'], 20000)
    url = '%s/_matrix/client/v3/rooms/%s/send/m.room.message/hx%s' % (c['url'].rstrip('/'), urllib.parse.quote(c['room'], safe=''),
                                                                       secrets.token_hex(12))
    _post(url, {'msgtype': 'm.text', 'body': '%s %s\n%s' % (icon, m['subject'], body), 'format': 'org.matrix.custom.html',
                'formatted_body': '%s <b>%s</b><br>%s' % (icon, _html(m['subject']), _html(body).replace('\n', '<br>'))},
          opener, {'Authorization': 'Bearer ' + c['token']}, method='PUT')


def sign(secret, timestamp, body):
    """The webhook signature: hex HMAC-SHA256 of "<timestamp>.<raw body>" with the shared secret."""
    return 'sha256=' + hmac.new(secret.encode(), str(timestamp).encode() + b'.' + body, hashlib.sha256).hexdigest()


def _webhook(c, m, opener):
    ts = str(int(m['time']))
    body = json.dumps({'source': 'hyperx-rmm', 'id': m['id'], 'event': m['event'], 'time': int(m['time']),
                       'severity': m['severity'], 'subject': m['subject'], 'body': m['body'], 'count': m.get('count', 1)},
                      separators=(',', ':')).encode()
    signed = {'X-HX-Event': m['event'], 'X-HX-Timestamp': ts, 'X-HX-Signature': sign(c['secret'], ts, body)}
    signed.update({'X-HyperX-' + k[5:]: v for k, v in list(signed.items())})   # the HyperX RMM 1.x names too
    _post(c['url'], None, opener, signed, data=body)


def _webpush(c, m, opener):
    import hxwebpush
    try:
        sent, failed, why = hxwebpush.send('test' if m['event'] == 'test' else 'alert', m['subject'], m['body'], m['severity'],
                                           '/#events', 'hx-' + m['event'], opener=opener)
    except hxwebpush.Invalid as e:
        raise Invalid(str(e)) from None
    _need(sent, why or 'No device took the notice')


SENDERS = {'smtp': _smtp, 'teams': _teams, 'ntfy': _ntfy, 'gotify': _gotify, 'discord': _discord, 'slack': _slack,
           'pushover': _pushover, 'matrix': _matrix, 'webhook': _webhook, 'webpush': _webpush}


def reason(e):
    """A short, safe description of a delivery failure. Never includes an address (a webhook address is a secret)."""
    import smtplib, socket
    if isinstance(e, urllib.error.HTTPError): return f'The service answered HTTP {e.code}'
    if isinstance(e, urllib.error.URLError):
        r = e.reason
        if isinstance(r, ssl.SSLCertVerificationError): return 'Certificate not trusted'
        if isinstance(r, socket.gaierror): return 'Server name not found'
        if isinstance(r, (TimeoutError, socket.timeout)): return 'Timed out'
        if isinstance(r, ConnectionRefusedError): return 'Connection refused'
        return 'Could not connect'
    if isinstance(e, smtplib.SMTPAuthenticationError): return 'The mail server refused the user name or password'
    if isinstance(e, smtplib.SMTPRecipientsRefused): return 'The mail server refused the recipients'
    if isinstance(e, smtplib.SMTPNotSupportedError): return 'The mail server does not offer STARTTLS'
    if isinstance(e, smtplib.SMTPException): return 'The mail server refused the message'
    if isinstance(e, (TimeoutError, socket.timeout)): return 'Timed out'
    if isinstance(e, ssl.SSLError): return 'TLS failed'
    if isinstance(e, ConnectionRefusedError): return 'Connection refused'
    if isinstance(e, OSError): return 'Could not connect'
    if isinstance(e, Invalid): return str(e)
    if isinstance(e, KeyError): return 'Missing setting: ' + str(e.args[0] if e.args else '')
    return 'Failed (' + type(e).__name__ + ')'


def deliver(name, c, m, opener=None):
    """Send one message on one channel now. Returns (ok, reason)."""
    try:
        SENDERS[name](c, m, opener); return True, ''
    except Exception as e:
        return False, reason(e)


def _message(subject, body, severity, event='notification', now=None, count=1):
    return {'subject': str(subject), 'body': str(body), 'severity': severity if severity in SEVERITIES else 'warning',
            'event': event, 'time': time.time() if now is None else now, 'id': secrets.token_hex(8), 'count': count}


# ---------------------------------------------------------------------------------------------- on-call rota (HX NOTIFY 1.3)

DATE = re.compile(r'^\d{4}-\d{2}-\d{2}$')
ACCOUNT = re.compile(r'^[A-Za-z0-9._@-]{1,64}$')
ONCALL_PEOPLE = 50
ONCALL_OVERRIDES = 100


def _date(v, what):
    _need(isinstance(v, str) and DATE.match(v), what + ' must be a date such as 2026-01-05')
    try:
        return datetime.date.fromisoformat(v)
    except ValueError:
        raise Invalid(what + ' is not a real date') from None


def validate_oncall(o):
    """Clean the on-call rota. An enabled rota needs a start, a handover time and at least one person."""
    _need(isinstance(o, dict), 'On call: expected settings')
    out = {'enabled': o.get('enabled') is True}
    sev = o.get('min_severity', 'critical')
    _need(sev in ('warning', 'critical'), 'On call: page for critical notices, or for warning and up')
    out['min_severity'] = sev
    out['handover'] = o.get('handover') or '09:00'
    _need(_minutes(out['handover']) is not None, 'On call: the handover time must look like 09:00')
    try:
        out['days'] = int(o.get('days', 7))
    except (TypeError, ValueError):
        raise Invalid('On call: a shift length must be a number of days') from None
    _need(1 <= out['days'] <= 28, 'On call: a shift lasts 1 to 28 days')
    if o.get('start') or out['enabled']:
        out['start'] = _date(o.get('start'), 'On call: the first shift'); out['start'] = out['start'].isoformat()
    people = o.get('people') or []
    _need(isinstance(people, list) and len(people) <= ONCALL_PEOPLE, f'On call: at most {ONCALL_PEOPLE} people')
    out['people'] = []; names = set()
    for p in people:
        _need(isinstance(p, dict), 'On call: expected a person')
        name = str(p.get('name') or '').strip()
        _need(0 < len(name) <= 64 and not any(ch in name for ch in '<>\r\n'), 'On call: every person needs a name of up to 64 characters')
        _need(name.lower() not in names, f'On call: {name} is listed twice')
        names.add(name.lower())
        q = {'name': name}
        email = str(p.get('email') or '').strip()
        if email: _need(EMAIL.match(email), f'On call: the e-mail address of {name} is not valid'); q['email'] = email
        acc = str(p.get('account') or '').strip()
        if acc: _need(ACCOUNT.match(acc), f'On call: the account of {name} is not valid'); q['account'] = acc
        _need(email or acc, f'On call: {name} needs an e-mail address or an RMM account for browser push')
        out['people'].append(q)
    if out['enabled']: _need(out['people'], 'On call: add at least one person')
    ov = o.get('overrides') or []
    _need(isinstance(ov, list) and len(ov) <= ONCALL_OVERRIDES, f'On call: at most {ONCALL_OVERRIDES} overrides')
    out['overrides'] = []
    for v in ov:
        _need(isinstance(v, dict), 'On call: expected an override')
        a, b = _date(v.get('from'), 'On call: an override start'), _date(v.get('to'), 'On call: an override end')
        _need(a <= b, 'On call: an override ends before it starts')
        _need(str(v.get('name') or '').strip().lower() in names, 'On call: an override names someone who is not on the rota')
        out['overrides'].append({'from': a.isoformat(), 'to': b.isoformat(), 'name': str(v['name']).strip()})
    out['overrides'].sort(key=lambda v: v['from'])
    return out


def _person(o, name):
    return next((p for p in o.get('people') or [] if p['name'].lower() == name.lower()), None)


def _shift_start(o, when):
    """The local datetime at which the regular shift holding datetime when began, and its index."""
    h, m = divmod(_minutes(o.get('handover') or '09:00'), 60)
    first = datetime.datetime.combine(datetime.date.fromisoformat(o['start']), datetime.time(h, m), when.tzinfo)
    span = datetime.timedelta(days=int(o.get('days', 7)))
    n = (when - first) // span
    return first + n * span, n


def on_call(cfg, now):
    """Who is on call at time now: (person, reason) where reason is 'rota' or 'override'; (None, '') when nobody."""
    o = cfg.get('oncall') or {}
    if not o.get('enabled') or not o.get('people') or not o.get('start'): return None, ''
    when = local(now, cfg); day = when.date().isoformat()
    for v in o.get('overrides') or []:
        if v['from'] <= day <= v['to']:
            p = _person(o, v['name'])
            if p: return p, 'override'
    _, n = _shift_start(o, when)
    if n < 0: return None, ''
    return o['people'][n % len(o['people'])], 'rota'


def shifts(cfg, now, count=6):
    """The current and next regular shifts, for the settings page: [{'name', 'from', 'to'}] in local time."""
    o = cfg.get('oncall') or {}
    if not o.get('people') or not o.get('start'): return []
    when = local(now, cfg); start, n = _shift_start(o, when); span = datetime.timedelta(days=int(o.get('days', 7)))
    if n < 0: start, n = _shift_start(o, start - n * span)
    out = []
    for i in range(count):
        a = start + i * span
        out.append({'name': o['people'][(n + i) % len(o['people'])]['name'],
                    'from': a.strftime('%Y-%m-%d %H:%M'), 'to': (a + span).strftime('%Y-%m-%d %H:%M')})
    return out


def page(cfg, m, opener=None, mailed=()):
    """Send a notice to whoever is on call. Quiet hours and digests do not apply. Returns an outcome or ''."""
    o = cfg.get('oncall') or {}
    if not o.get('enabled') or rank(m['severity']) < rank(o.get('min_severity', 'critical')): return ''
    p, why = on_call(cfg, m['time'])
    if not p: return ''
    done = []
    if p.get('email'):
        if p['email'].lower() in mailed: done.append('e-mail already sent')
        else:
            smtp = channel(cfg, 'smtp')
            try:
                c = validate_channel('smtp', dict(smtp, to=[p['email']], enabled=True), True)
                ok, _ = deliver('smtp', c, m, opener)
            except Invalid:
                ok = False
            done.append('e-mail sent' if ok else 'e-mail failed')
    if p.get('account'):
        try:
            import hxwebpush
            sent, _, _ = hxwebpush.send('alert', m['subject'], m['body'], m['severity'], '/#events', 'hx-oncall-' + m['id'],
                                        who=p['account'], opener=opener)
            done.append('push accepted' if sent else 'push failed')
        except Exception:
            done.append('push failed')
    return f'On call ({p["name"]}{", override" if why == "override" else ""}): ' + ', '.join(done)


# ---------------------------------------------------------------------------------------------- held notices

class Held:
    """Notices held for quiet hours or the digest: STATE/held.json, under STATE/lock."""

    def __init__(self, state=None):
        self.dir = pathlib.Path(state or STATE); self.file = self.dir / 'held.json'

    def __enter__(self):
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.fd = os.open(self.dir / 'lock', os.O_RDWR | os.O_CREAT, 0o600); fcntl.flock(self.fd, fcntl.LOCK_EX)
        try:
            d = json.loads(self.file.read_text()); self.data = d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            self.data = {}
        self.data.setdefault('channels', {}); self.data.setdefault('digest_sent', {}); self.data.setdefault('retry', {})
        return self

    def save(self):
        t = self.file.with_name('.held.' + secrets.token_hex(4))
        with open(os.open(t, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as f:
            json.dump(self.data, f); f.flush(); os.fsync(f.fileno())
        t.replace(self.file)

    def __exit__(self, *a):
        os.close(self.fd); return False

    def add(self, name, kind, m):
        items = self.data['channels'].setdefault(name, [])
        items.append({'kind': kind, 'time': m['time'], 'severity': m['severity'], 'subject': m['subject'],
                      'body': _clip(m['body'], 2000)})
        del items[:-HELD_LIMIT]


def summary(items, kind, cfg, now):
    """One message for a list of held notices."""
    n = len(items); top = max((i['severity'] for i in items), key=rank)
    if kind == 'digest':
        subject = f'HX RMM daily digest: {n} notice' + ('s' if n != 1 else '')
    else:
        subject = f'HX RMM: {n} notice' + ('s' if n != 1 else '') + ' held during quiet hours'
    lines = []
    for sev in reversed(SEVERITIES):
        for i in (i for i in items if i['severity'] == sev):
            stamp = local(i['time'], cfg).strftime('%a %H:%M')
            lines.append(f"[{sev.upper()}] {stamp}  {i['subject']}")
            first = '\n'.join(('    ' + x) for x in i['body'].splitlines()[:6])
            if first.strip(): lines.append(first)
    m = _message(subject, '\n'.join(lines), top, event=kind, now=now, count=n)
    return m


def _digest_due(cfg, when, sent):
    t = _minutes(cfg.get('digest_time', '08:00')) or 0
    return when.hour * 60 + when.minute >= t and sent != when.date().isoformat()


def flush(cfg=None, now=None, opener=None, state=None):
    """Send what is due: notices held for quiet hours once they end, and the daily digest. Returns a list of outcomes."""
    cfg = load() if cfg is None else cfg; now = time.time() if now is None else now
    when = local(now, cfg); out = []
    with Held(state) as h:
        for name in list(h.data['channels']):
            c = channel(cfg, name); items = h.data['channels'][name]
            items[:] = [i for i in items if now - i.get('time', 0) < HELD_DAYS * 86400]
            if c.get('enabled') is not True or name not in CHANNELS:
                if items: out.append(f'{LABEL.get(name, name)}: dropped {len(items)} held (channel off)')
                del h.data['channels'][name]; continue
            if h.data['retry'].get(name, 0) > now: continue
            in_quiet = quiet(c, when)
            due = []
            q = [i for i in items if i['kind'] == 'quiet']
            if q and not in_quiet: due.append(('quiet', q))
            if c.get('digest') is True and not in_quiet and _digest_due(cfg, when, h.data['digest_sent'].get(name)):
                d = [i for i in items if i['kind'] == 'digest']
                if d: due.append(('digest', d))
                else: h.data['digest_sent'][name] = when.date().isoformat()
            for kind, batch in due:
                ok, why = deliver(name, c, summary(batch, kind, cfg, now), opener)
                if ok:
                    items[:] = [i for i in items if i not in batch]
                    if kind == 'digest': h.data['digest_sent'][name] = when.date().isoformat()
                    out.append(f'{LABEL[name]}: sent {kind} of {len(batch)}')
                else:
                    h.data['retry'][name] = now + RETRY; out.append(f'{LABEL[name]}: {kind} failed ({why})'); break
            if not items: del h.data['channels'][name]
        h.save()
    return out


def held_counts(state=None):
    try:
        d = json.loads((pathlib.Path(state or STATE) / 'held.json').read_text())
        return {k: len(v) for k, v in d.get('channels', {}).items() if v}
    except (OSError, ValueError, AttributeError):
        return {}


# ---------------------------------------------------------------------------------------------- send

def send(subject, body, cfg=None, opener=None, severity='warning', now=None, state=None, only=None):
    """Send a notice on every enabled channel, following each channel's routing. Never raises.
    only: limit it to these channels (the alert routing of a policy, hxpolicies); None means every channel."""
    try:
        cfg = load() if cfg is None else cfg; names = [n for n in enabled(cfg) if only is None or n in only]
        paging = only is None and (cfg.get('oncall') or {}).get('enabled') is True
        if not names and not paging: return 'No notification channels configured' if only is None else 'None of the policy\'s channels is on'
        m = _message(subject, body, severity, now=now); when = local(m['time'], cfg); outcomes = []; hold = []; mailed = set()
        for name in names:
            c = channel(cfg, name); what = decide(c, m['severity'], when)
            if what == 'skip': outcomes.append(f'{LABEL[name]} skipped ({m["severity"]} is below its minimum)')
            elif what in ('quiet', 'digest'): hold.append((name, what))
            else:
                ok, _ = deliver(name, c, m, opener)
                outcomes.append(f'{LABEL[name]} {DONE.get(name, "accepted")}' if ok else f'{LABEL[name]} failed')
                if ok and name == 'smtp': mailed = {str(a).lower() for a in c.get('to') or ()}
        if hold:
            try:
                with Held(state) as h:
                    for name, what in hold: h.add(name, what, m)
                    h.save()
                for name, what in hold:
                    outcomes.append(f'{LABEL[name]} held for quiet hours' if what == 'quiet' else f'{LABEL[name]} added to the digest')
            except OSError:  # cannot hold it: better early than never
                for name, _ in hold:
                    ok, _ = deliver(name, channel(cfg, name), m, opener)
                    outcomes.append(f'{LABEL[name]} {DONE.get(name, "accepted")} (could not hold)' if ok else f'{LABEL[name]} failed')
        if paging:
            paged = page(cfg, m, opener, mailed)
            if paged: outcomes.append(paged)
        return '; '.join(outcomes) or 'No channel took this notice'
    except Exception as e:
        return 'Notification error: ' + type(e).__name__


def test(name, cfg=None, opener=None, actor=''):
    """Send a test notice on one channel now, whatever its routing and even while it is off. Returns (ok, reason)."""
    cfg = load() if cfg is None else cfg
    try:
        c = validate_channel(name, channel(cfg, name), True)
    except Invalid as e:
        return False, str(e)
    by = f' by {actor}' if actor else ''
    m = _message('HX RMM test notice', f'This is a test from HX RMM{by}. The {LABEL[name]} channel works.',
                 'info', event='test')
    return deliver(name, c, m, opener)


def test_routing(cfg=None, opener=None, actor='', now=None, state=None):
    """HX NOTIFY 1.1: one test notice at each severity through the normal routing (minimum severity, quiet hours,
    digest), so an administrator sees where info, warning and critical notices really go. Returns {severity: outcome}."""
    by = f' by {actor}' if actor else ''
    return {sev: send(f'HX RMM routing test ({sev})', f'This is a {sev} test notice from HX RMM{by}. It followed the '
                      f'same routing as a real {sev} notice.', cfg=cfg, opener=opener, severity=sev, now=now, state=state)
            for sev in ('info', 'warning', 'critical')}


MAIL_LIMIT = 20 * 1024 * 1024   # attachments of one report e-mail, before encoding


def send_mail(subject, body, attachments=(), to=None, cfg=None):
    """E-mail with attachments [(file name, MIME type, bytes)] through the E-mail channel, now, whatever its routing.
    to: recipients (default: the channel's own). Used by scheduled reports. Returns (ok, reason); never raises."""
    import smtplib
    from email.message import EmailMessage
    try:
        cfg = load() if cfg is None else cfg
        c = channel(cfg, 'smtp')
        if c.get('enabled') is not True:
            return False, 'Turn on the E-mail channel under Administration › Notifications to send reports'
        c = validate_channel('smtp', c, True)
        rcpt = list(to) if to else c['to']
        _need(rcpt and len(rcpt) <= 20 and all(isinstance(t, str) and EMAIL.match(t) for t in rcpt), 'Invalid recipients')
        _need(sum(len(a[2]) for a in attachments) <= MAIL_LIMIT, 'The report is larger than 20 MB; choose fewer reports or one device group')
        msg = EmailMessage(); msg['Subject'] = _clip(str(subject), 250); msg['From'] = c['from']; msg['To'] = ', '.join(rcpt)
        msg['X-HX-Severity'] = 'info'; msg['X-HyperX-Severity'] = 'info'
        msg.set_content(str(body))
        for name, mime, data in attachments:
            main, _, sub = mime.partition('/')
            msg.add_attachment(data, maintype=main, subtype=sub or 'octet-stream', filename=name)
        ctx = ssl.create_default_context(); mode = c.get('security', 'starttls')
        with (smtplib.SMTP_SSL(c['host'], int(c.get('port', 465)), timeout=60, context=ctx) if mode == 'ssl'
              else smtplib.SMTP(c['host'], int(c.get('port', 587)), timeout=60)) as s:
            if mode == 'starttls': s.ehlo(); s.starttls(context=ctx); s.ehlo()
            if c.get('username'): s.login(c['username'], c['password'])
            _need(not s.send_message(msg, to_addrs=rcpt), 'A recipient was rejected')
        return True, ''
    except Exception as e:
        return False, reason(e)


def save(cfg, path=None):
    p = pathlib.Path(path or FILE); p.parent.mkdir(parents=True, exist_ok=True)
    t = p.with_name('.' + p.name + '.' + secrets.token_hex(4))
    with open(os.open(t, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as f:
        json.dump(cfg, f, indent=2); f.write('\n'); f.flush(); os.fsync(f.fileno())
    t.replace(p)


def main(argv):
    if argv == ['flush']:
        for line in flush(): print(line, flush=True)
    elif len(argv) == 2 and argv[0] == 'test':
        _need(argv[1] in CHANNELS, 'Channels: ' + ', '.join(CHANNELS))
        ok, why = test(argv[1], actor='the console'); print('Sent' if ok else 'Failed: ' + why); return 0 if ok else 1
    elif argv == ['status']:
        cfg = load(); print(json.dumps({'enabled': enabled(cfg), 'held': held_counts(), 'digest_time': cfg.get('digest_time', '08:00'),
                                        'timezone': cfg.get('timezone') or 'server'}, indent=2))
    else:
        print('Use: flush | test CHANNEL | status', file=sys.stderr); return 2
    return 0


if __name__ == '__main__':
    os.umask(0o077)
    try:
        sys.exit(main(sys.argv[1:]))
    except Invalid as e:
        print(e, file=sys.stderr); sys.exit(2)
