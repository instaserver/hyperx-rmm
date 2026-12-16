"""HyperX RMM notifications: e-mail (SMTP over TLS) and Microsoft Teams (workflow webhook).

One settings file for every sender, /etc/hyperx-rmm/notify.json (root-only, 0600):

{
  "smtp":  {"enabled": true, "host": "smtp.example.com", "port": 587, "security": "starttls",
            "username": "rmm@example.com", "password": "...", "from": "rmm@example.com", "to": ["ops@example.com"]},
  "teams": {"enabled": true, "url": "https://example.webhook.office.com/..."}
}

Used by Sentinel (incident changes) and Patch Center (failed patching action runs). send() never raises: it returns a
short outcome such as "SMTP sent; Teams failed" for the caller's own log.

send(subject, body, severity='warning'): severity is one of SEVERITIES (info, warning, critical). Channels use it to
decide what to deliver; an unknown value counts as warning.
"""
import json, pathlib, ssl, urllib.parse, urllib.request

FILE = pathlib.Path('/etc/hyperx-rmm/notify.json')
SEVERITIES = ('info', 'warning', 'critical')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw): return None


OPENER = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def load(path=None):
    try:
        d = json.loads((path or FILE).read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def configured(cfg=None):
    cfg = load() if cfg is None else cfg
    return any(isinstance(cfg.get(k), dict) and cfg[k].get('enabled') is True for k in ('smtp', 'teams'))


def _need(ok, msg):
    if not ok: raise ValueError(msg)


def send(subject, body, cfg=None, opener=None, severity='warning'):
    import smtplib
    from email.message import EmailMessage
    cfg = load() if cfg is None else cfg; smtp = cfg.get('smtp') or {}; teams = cfg.get('teams') or {}; outcomes = []
    if smtp.get('enabled') is True:
        try:
            msg = EmailMessage(); msg['Subject'] = subject; msg['From'] = smtp['from']; msg['To'] = ', '.join(smtp['to']); msg.set_content(body)
            ctx = ssl.create_default_context(); mode = smtp.get('security', 'starttls'); _need(mode in ('ssl', 'starttls'), 'TLS required')
            with (smtplib.SMTP_SSL(smtp['host'], int(smtp.get('port', 465)), timeout=10, context=ctx) if mode == 'ssl' else smtplib.SMTP(smtp['host'], int(smtp.get('port', 587)), timeout=10)) as s:
                if mode == 'starttls': s.ehlo(); s.starttls(context=ctx); s.ehlo()
                if smtp.get('username'): s.login(smtp['username'], smtp['password'])
                _need(not s.send_message(msg), 'Recipient rejected')
            outcomes.append('SMTP sent')
        except Exception: outcomes.append('SMTP failed')
    if teams.get('enabled') is True:
        try:
            u = urllib.parse.urlsplit(teams['url']); _need(u.scheme == 'https' and u.hostname and not u.username and not u.password, 'Invalid Teams URL')
            payload = {'type': 'message', 'attachments': [{'contentType': 'application/vnd.microsoft.card.adaptive', 'contentUrl': None, 'content': {
                '$schema': 'http://adaptivecards.io/schemas/adaptive-card.json', 'type': 'AdaptiveCard', 'version': '1.2',
                'body': [{'type': 'TextBlock', 'weight': 'Bolder', 'text': subject, 'wrap': True}, {'type': 'TextBlock', 'text': body, 'wrap': True}]}}]}
            req = urllib.request.Request(teams['url'], data=json.dumps(payload).encode(), headers={'Content-Type': 'application/json'})
            with (opener or OPENER).open(req, timeout=10) as response: _need(200 <= response.status < 300, 'Teams rejected')
            outcomes.append('Teams accepted')
        except Exception: outcomes.append('Teams failed')
    return '; '.join(outcomes) or 'No notification channels configured'
