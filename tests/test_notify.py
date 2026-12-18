"""hxnotify: channels, severity routing, quiet hours, the daily digest and the settings the browser edits."""
import datetime, hashlib, hmac, json, os, pathlib, tempfile, types, unittest, urllib.error
import helpers  # noqa: F401  (puts src/common on the path)
import hxnotify as N


class Opener:
    """Records every request instead of sending it."""

    def __init__(self, status=200, fail=None):
        self.seen = []; self.status = status; self.fail = fail

    def open(self, req, timeout):
        if self.fail: raise self.fail
        self.seen.append(types.SimpleNamespace(url=req.full_url, headers={k.lower(): v for k, v in req.header_items()},
                                               data=req.data, json=json.loads(req.data)))
        status = self.status

        class R:
            def __enter__(self): return self
            def __exit__(self, *a): return False
        r = R(); r.status = status; return r


def at(hour, minute=0):
    """A timestamp at hour:minute today, server time."""
    d = datetime.datetime.now().replace(hour=hour, minute=minute, second=0, microsecond=0)
    return d.timestamp()


CHANNELS = {
    'teams': {'enabled': True, 'url': 'https://example.com/teams'},
    'ntfy': {'enabled': True, 'url': 'https://ntfy.example.com', 'topic': 'hx', 'token': 'tk_secret'},
    'gotify': {'enabled': True, 'url': 'https://gotify.example.com/', 'token': 'gt_secret'},
    'discord': {'enabled': True, 'url': 'https://discord.example.com/api/webhooks/1/abc'},
    'slack': {'enabled': True, 'url': 'https://hooks.example.com/services/T/B/x'},
    'webhook': {'enabled': True, 'url': 'https://hooks.example.com/hyperx', 'secret': 's' * 32},
}


class Senders(unittest.TestCase):
    def setUp(self):
        self.state = tempfile.mkdtemp()

    def test_every_http_channel(self):
        o = Opener()
        out = N.send('Disk full on FS01', 'C: is at 99%', cfg=CHANNELS, opener=o, severity='critical', state=self.state)
        self.assertEqual(out, 'Teams accepted; ntfy accepted; Gotify accepted; Discord accepted; Slack accepted; Webhook accepted')
        by = {r.url: r for r in o.seen}
        self.assertEqual(by['https://example.com/teams'].json['attachments'][0]['content']['body'][0]['text'], 'Disk full on FS01')
        n = by['https://ntfy.example.com']
        self.assertEqual((n.json['topic'], n.json['priority'], n.headers['authorization']), ('hx', 5, 'Bearer tk_secret'))
        g = by['https://gotify.example.com/message']
        self.assertEqual((g.json['priority'], g.headers['x-gotify-key']), (8, 'gt_secret'))
        d = by['https://discord.example.com/api/webhooks/1/abc'].json
        self.assertEqual(d['allowed_mentions'], {'parse': []}); self.assertEqual(d['embeds'][0]['title'], 'Disk full on FS01')
        self.assertIn('*Disk full on FS01*', by['https://hooks.example.com/services/T/B/x'].json['text'])
        for r in o.seen: self.assertTrue(r.headers['user-agent'].startswith('HyperX-RMM'))

    def test_webhook_signature(self):
        o = Opener()
        N.send('Subject', 'Body', cfg={'webhook': CHANNELS['webhook']}, opener=o, severity='info', state=self.state)
        r = o.seen[0]; ts = r.headers['x-hyperx-timestamp']
        want = 'sha256=' + hmac.new(b's' * 32, ts.encode() + b'.' + r.data, hashlib.sha256).hexdigest()
        self.assertEqual(r.headers['x-hyperx-signature'], want)
        self.assertEqual((r.json['severity'], r.json['event'], r.json['source']), ('info', 'notification', 'hyperx-rmm'))

    def test_slack_escapes_markup(self):
        o = Opener()
        N.send('<!channel> & co', 'x', cfg={'slack': CHANNELS['slack']}, opener=o, state=self.state)
        self.assertIn('&lt;!channel&gt; &amp; co', o.seen[0].json['text'])

    def test_failures_never_raise_or_leak_the_address(self):
        o = Opener(fail=urllib.error.URLError(ConnectionRefusedError()))
        self.assertEqual(N.send('s', 'b', cfg={'discord': CHANNELS['discord']}, opener=o, state=self.state), 'Discord failed')
        ok, why = N.test('discord', cfg={'discord': CHANNELS['discord']}, opener=o)
        self.assertFalse(ok); self.assertEqual(why, 'Connection refused'); self.assertNotIn('discord', why.lower())
        e = urllib.error.HTTPError('https://discord.example.com/api/webhooks/1/abc', 401, 'no', {}, None)
        self.assertEqual(N.test('discord', cfg={'discord': CHANNELS['discord']}, opener=Opener(fail=e))[1], 'The service answered HTTP 401')
        self.assertEqual(N.send('s', 'b', cfg={'teams': {'enabled': True}}, opener=Opener(), state=self.state), 'Teams failed')
        self.assertEqual(N.send('s', 'b', cfg={'teams': {'enabled': True, 'url': 'http://example.com/x'}}, opener=Opener(), state=self.state), 'Teams failed')
        self.assertTrue(N.send('s', 'b', cfg={'smtp': 'garbage', 'teams': 5}, state=self.state).startswith('No notification'))

    def test_old_settings_file_still_works(self):
        old = {'smtp': {'enabled': False, 'host': 'smtp.example.com'}, 'teams': {'enabled': True, 'url': 'https://example.com/hook'}}
        o = Opener(status=202)
        self.assertEqual(N.send('s', 'b', cfg=old, opener=o), 'Teams accepted')  # no severity, no routing keys
        self.assertTrue(N.configured(old)); self.assertFalse(N.configured({}))
        self.assertEqual(N.send('s', 'b', cfg={}), 'No notification channels configured')

    def test_test_ignores_routing_and_enabled(self):
        c = dict(CHANNELS['ntfy'], enabled=False, min_severity='critical', quiet_hours={'start': '00:00', 'end': '23:59'})
        o = Opener(); ok, _ = N.test('ntfy', cfg={'ntfy': c}, opener=o, actor='admin')
        self.assertTrue(ok); self.assertEqual(o.seen[0].json['title'], 'HyperX RMM test notice'); self.assertIn('admin', o.seen[0].json['message'])
        self.assertEqual(N.test('gotify', cfg={'gotify': {'url': 'https://gotify.example.com'}})[0], False)


    def test_routing_test_follows_each_channels_routing(self):
        cfg = {'teams': dict(CHANNELS['teams'], min_severity='warning'), 'ntfy': dict(CHANNELS['ntfy'], min_severity='critical')}
        o = Opener(); out = N.test_routing(cfg=cfg, opener=o, actor='admin', now=at(12), state=self.state)
        self.assertEqual(set(out), {'info', 'warning', 'critical'})
        self.assertIn('Teams skipped', out['info']); self.assertIn('ntfy skipped', out['info'])
        self.assertIn('Teams accepted', out['warning']); self.assertIn('ntfy skipped', out['warning'])
        self.assertEqual(out['critical'], 'Teams accepted; ntfy accepted')
        self.assertEqual(len(o.seen), 3)
        self.assertIn('admin', o.seen[-1].json['message'])

    def test_routing_test_wired(self):
        uc = (helpers.ROOT / 'src/update-center/update_center.py').read_text()
        self.assertIn("if path.endswith('/test') and d.get('routing') is True:", uc)
        self.assertIn("{routing:true}", (helpers.ROOT / 'src/ops/web/notify.js').read_text())


class PushoverAndMatrix(unittest.TestCase):
    """HX NOTIFY 1.3: Pushover and Matrix channels."""
    class Raw(Opener):
        def open(self, req, timeout):
            self.seen.append(types.SimpleNamespace(url=req.full_url, method=req.get_method(), data=req.data,
                                                   headers={k.lower(): v for k, v in req.header_items()}))
            class R:
                def __enter__(self): return self
                def __exit__(self, *a): return False
            r = R(); r.status = 200; return r

    CFG = {'pushover': {'enabled': True, 'token': 'a' * 30, 'user': 'u' * 30},
           'matrix': {'enabled': True, 'url': 'https://matrix.example.com/', 'room': '!AbCdEf:example.com', 'token': 'syt_secret'}}

    def test_send(self):
        import urllib.parse
        o = self.Raw()
        out = N.send('Disk <full> on FS01', 'C: is at 99%', cfg=self.CFG, opener=o, severity='critical', state=tempfile.mkdtemp())
        self.assertEqual(out, 'Pushover accepted; Matrix accepted')
        p, m = o.seen
        self.assertEqual((p.url, p.method), (N.PUSHOVER, 'POST'))
        form = urllib.parse.parse_qs(p.data.decode())
        self.assertEqual((form['token'], form['user'], form['priority']), (['a' * 30], ['u' * 30], ['1']))
        self.assertEqual(p.headers['content-type'], 'application/x-www-form-urlencoded')
        self.assertEqual(m.method, 'PUT')
        self.assertTrue(m.url.startswith('https://matrix.example.com/_matrix/client/v3/rooms/%21AbCdEf%3Aexample.com/send/m.room.message/hx'))
        self.assertEqual(m.headers['authorization'], 'Bearer syt_secret')
        msg = json.loads(m.data)
        self.assertIn('&lt;full&gt;', msg['formatted_body'])
        self.assertIn('Disk <full> on FS01', msg['body'])

    def test_validation_and_secrets(self):
        for bad in ({'pushover': {'enabled': True, 'token': 'short', 'user': 'u' * 30}},
                    {'matrix': {'enabled': True, 'url': 'https://matrix.example.com', 'room': '#alias:example.com', 'token': 't'}},
                    {'matrix': {'enabled': True, 'url': 'http://matrix.example.com', 'room': '!a:example.com', 'token': 't'}},
                    {'matrix': {'enabled': True, 'url': 'https://matrix.example.com', 'room': '!a:example.com'}}):
            with self.assertRaises(N.Invalid, msg=bad):
                N.validate(bad)
        pub = N.public(N.validate(self.CFG))['channels']
        self.assertNotIn('token', pub['pushover']); self.assertNotIn('user', pub['pushover']); self.assertTrue(pub['pushover']['user_set'])
        self.assertNotIn('token', pub['matrix']); self.assertEqual(pub['matrix']['room'], '!AbCdEf:example.com')
        moved = N.merge(N.validate(self.CFG), {'matrix': {'enabled': False, 'url': 'https://other.example.com', 'room': '!AbCdEf:example.com'}})
        self.assertNotIn('token', moved['matrix'])          # a new homeserver needs the token again
        kept = N.merge(N.validate(self.CFG), {'matrix': {'enabled': True, 'url': 'https://matrix.example.com/', 'room': '!Other:example.com'}})
        self.assertEqual(kept['matrix']['token'], 'syt_secret')


class Routing(unittest.TestCase):
    def setUp(self):
        self.state = tempfile.mkdtemp()

    def test_quiet_hours_wrap_midnight(self):
        c = {'quiet_hours': {'start': '22:00', 'end': '07:00'}}
        f = lambda h, m=0: N.quiet(c, datetime.datetime(2026, 1, 1, h, m))
        self.assertTrue(f(23)); self.assertTrue(f(0)); self.assertTrue(f(6, 59)); self.assertFalse(f(7)); self.assertFalse(f(12)); self.assertTrue(f(22))
        day = {'quiet_hours': {'start': '09:00', 'end': '17:00'}}
        self.assertTrue(N.quiet(day, datetime.datetime(2026, 1, 1, 12))); self.assertFalse(N.quiet(day, datetime.datetime(2026, 1, 1, 18)))
        self.assertFalse(N.quiet({}, datetime.datetime(2026, 1, 1, 3)))

    def test_decide(self):
        night = datetime.datetime(2026, 1, 1, 2); noon = datetime.datetime(2026, 1, 1, 12)
        c = {'min_severity': 'warning', 'quiet_hours': {'start': '22:00', 'end': '07:00'}}
        self.assertEqual(N.decide(c, 'info', noon), 'skip')
        self.assertEqual(N.decide(c, 'warning', noon), 'send')
        self.assertEqual(N.decide(c, 'warning', night), 'quiet')
        self.assertEqual(N.decide(c, 'critical', night), 'send')
        self.assertEqual(N.decide(dict(c, critical_in_quiet_hours=False), 'critical', night), 'quiet')
        self.assertEqual(N.decide(dict(c, digest=True), 'warning', noon), 'digest')
        self.assertEqual(N.decide(dict(c, digest=True), 'critical', noon), 'send')
        self.assertEqual(N.decide({}, 'bogus', noon), 'send')

    def test_quiet_notices_held_then_summarised(self):
        cfg = {'ntfy': dict(CHANNELS['ntfy'], quiet_hours={'start': '22:00', 'end': '07:00'}), 'slack': CHANNELS['slack']}
        o = Opener()
        out = N.send('Backup late on FS01', 'details', cfg=cfg, opener=o, now=at(23), state=self.state)
        self.assertEqual(out, 'Slack accepted; ntfy held for quiet hours'); self.assertEqual(len(o.seen), 1)
        N.send('Backup late on FS02', 'details', cfg=cfg, opener=o, now=at(23, 30), state=self.state)
        self.assertEqual(N.held_counts(self.state), {'ntfy': 2})
        self.assertEqual(N.flush(cfg, now=at(23, 45), opener=o, state=self.state), [])  # still quiet
        o.seen.clear()
        self.assertEqual(N.flush(cfg, now=at(7, 1), opener=o, state=self.state), ['ntfy: sent quiet of 2'])
        self.assertEqual(o.seen[0].json['title'], 'HyperX RMM: 2 notices held during quiet hours')
        self.assertIn('FS02', o.seen[0].json['message']); self.assertEqual(N.held_counts(self.state), {})

    def test_daily_digest(self):
        cfg = {'digest_time': '08:00', 'gotify': dict(CHANNELS['gotify'], digest=True)}
        o = Opener()
        self.assertEqual(N.send('Update available on APP01', 'x', cfg=cfg, opener=o, severity='info', now=at(3), state=self.state),
                         'Gotify added to the digest')
        self.assertEqual(N.send('Down: APP02', 'x', cfg=cfg, opener=o, severity='critical', now=at(4), state=self.state), 'Gotify accepted')
        self.assertEqual(len(o.seen), 1)
        self.assertEqual(N.flush(cfg, now=at(7, 59), opener=o, state=self.state), [])
        self.assertEqual(N.flush(cfg, now=at(8, 0), opener=o, state=self.state), ['Gotify: sent digest of 1'])
        self.assertEqual(o.seen[-1].json['title'], 'HyperX RMM daily digest: 1 notice')
        N.send('Another', 'x', cfg=cfg, opener=o, severity='warning', now=at(9), state=self.state)
        self.assertEqual(N.flush(cfg, now=at(10), opener=o, state=self.state), [])  # one digest a day
        self.assertEqual(N.held_counts(self.state), {'gotify': 1})

    def test_failed_summary_is_kept_and_retried_later(self):
        cfg = {'ntfy': dict(CHANNELS['ntfy'], quiet_hours={'start': '22:00', 'end': '07:00'})}
        N.send('s', 'b', cfg=cfg, opener=Opener(), now=at(23), state=self.state)
        bad = Opener(fail=urllib.error.URLError(TimeoutError()))
        self.assertEqual(N.flush(cfg, now=at(8), opener=bad, state=self.state), ['ntfy: quiet failed (Timed out)'])
        self.assertEqual(N.flush(cfg, now=at(8, 1), opener=Opener(), state=self.state), [])  # waiting to retry
        self.assertEqual(N.flush(cfg, now=at(8, 6), opener=Opener(), state=self.state), ['ntfy: sent quiet of 1'])

    def test_turned_off_channel_drops_held(self):
        cfg = {'ntfy': dict(CHANNELS['ntfy'], quiet_hours={'start': '22:00', 'end': '07:00'})}
        N.send('s', 'b', cfg=cfg, opener=Opener(), now=at(23), state=self.state)
        off = {'ntfy': dict(cfg['ntfy'], enabled=False)}
        self.assertEqual(N.flush(off, now=at(8), opener=Opener(), state=self.state), ['ntfy: dropped 1 held (channel off)'])

    def test_cannot_hold_sends_at_once(self):
        blocker = pathlib.Path(self.state) / 'file'; blocker.write_text('')
        cfg = {'ntfy': dict(CHANNELS['ntfy'], quiet_hours={'start': '22:00', 'end': '07:00'})}
        o = Opener()
        self.assertEqual(N.send('s', 'b', cfg=cfg, opener=o, now=at(23), state=blocker / 'sub'), 'ntfy accepted (could not hold)')
        self.assertEqual(len(o.seen), 1)

    def test_held_file_is_private(self):
        cfg = {'ntfy': dict(CHANNELS['ntfy'], digest=True)}
        N.send('s', 'b', cfg=cfg, opener=Opener(), state=self.state)
        self.assertEqual(os.stat(pathlib.Path(self.state) / 'held.json').st_mode & 0o777, 0o600)


class OnCall(unittest.TestCase):
    """HX NOTIFY 1.3: the on-call rota."""
    ROTA = {'enabled': True, 'start': '2026-01-05', 'handover': '09:00', 'days': 7,
            'people': [{'name': 'Alex', 'email': 'alex@example.com'}, {'name': 'Sam', 'account': 'sam'},
                       {'name': 'Kim', 'email': 'kim@example.com', 'account': 'kim'}],
            'overrides': [{'from': '2026-02-02', 'to': '2026-02-03', 'name': 'Kim'}]}

    def cfg(self, **kw):
        return {'oncall': N.validate_oncall(dict(self.ROTA, **kw))}

    def ts(self, *a):
        return datetime.datetime(*a).timestamp()

    def test_turns_and_handover(self):
        c = self.cfg()
        who = lambda *a: N.on_call(c, self.ts(*a))
        self.assertEqual(who(2026, 1, 5, 8, 59), (None, ''))            # before the first shift
        self.assertEqual(who(2026, 1, 5, 9)[0]['name'], 'Alex')
        self.assertEqual(who(2026, 1, 12, 8, 59)[0]['name'], 'Alex')
        self.assertEqual(who(2026, 1, 12, 9)[0]['name'], 'Sam')
        self.assertEqual(who(2026, 1, 19, 10)[0]['name'], 'Kim')
        self.assertEqual(who(2026, 1, 26, 10)[0]['name'], 'Alex')      # back to the start
        self.assertEqual(who(2026, 2, 3, 23), (c['oncall']['people'][2], 'override'))
        self.assertEqual(who(2026, 2, 4, 10)[0]['name'], 'Sam')       # the override ended
        self.assertEqual(N.on_call(dict(c, oncall=dict(c['oncall'], enabled=False)), self.ts(2026, 1, 6)), (None, ''))

    def test_shifts(self):
        s = N.shifts(self.cfg(days=1), self.ts(2026, 1, 6, 8), count=3)
        self.assertEqual(s, [{'name': 'Alex', 'from': '2026-01-05 09:00', 'to': '2026-01-06 09:00'},
                             {'name': 'Sam', 'from': '2026-01-06 09:00', 'to': '2026-01-07 09:00'},
                             {'name': 'Kim', 'from': '2026-01-07 09:00', 'to': '2026-01-08 09:00'}])
        self.assertEqual(N.shifts(self.cfg(), self.ts(2025, 12, 1), count=1)[0]['from'], '2026-01-05 09:00')

    def test_validation(self):
        bad = [dict(people=[]), dict(start='2026-02-30'), dict(days=0), dict(handover='9am'), dict(min_severity='info'),
               dict(people=[{'name': 'Alex'}]), dict(people=[{'name': 'Alex', 'email': 'nope'}]),
               dict(people=[{'name': 'A', 'email': 'a@example.com'}, {'name': 'a', 'email': 'b@example.com'}]),
               dict(overrides=[{'from': '2026-02-03', 'to': '2026-02-02', 'name': 'Kim'}]),
               dict(overrides=[{'from': '2026-02-02', 'to': '2026-02-02', 'name': 'Pat'}])]
        for b in bad:
            with self.assertRaises(N.Invalid, msg=b): N.validate_oncall(dict(self.ROTA, **b))
        self.assertEqual(N.validate_oncall({'enabled': False})['people'], [])
        saved = N.merge({}, {'oncall': self.ROTA, 'timezone': ''})
        self.assertEqual(N.public(saved)['oncall']['people'][1], {'name': 'Sam', 'account': 'sam'})

    def test_pages_by_email_whatever_the_quiet_hours(self):
        sent = []
        cfg = dict(self.cfg(), smtp={'enabled': False, 'host': 'smtp.example.com', 'from': 'rmm@example.com', 'to': ['ops@example.com']},
                   ntfy=dict(CHANNELS['ntfy'], quiet_hours={'start': '00:00', 'end': '23:59'}))
        real = N.SENDERS['smtp']
        N.SENDERS['smtp'] = lambda c, m, o: sent.append((c['to'], m['severity']))
        try:
            out = N.send('FS01 down', 'details', cfg=cfg, opener=Opener(), severity='critical', now=self.ts(2026, 1, 6, 3),
                         state=tempfile.mkdtemp())
            self.assertIn('On call (Alex): e-mail sent', out); self.assertEqual(sent, [(['alex@example.com'], 'critical')])
            out = N.send('FS01 slow', 'details', cfg=cfg, opener=Opener(), severity='warning', now=self.ts(2026, 1, 6, 3),
                         state=tempfile.mkdtemp())
            self.assertNotIn('On call', out); self.assertEqual(len(sent), 1)
            # no channel at all: the person on call is still paged
            only = self.cfg(); only['smtp'] = cfg['smtp']
            self.assertEqual(N.send('FS01 down', 'x', cfg=only, severity='critical', now=self.ts(2026, 1, 6, 3)), 'On call (Alex): e-mail sent')
            # a policy that limits the channels does not page
            self.assertEqual(N.send('x', 'y', cfg=only, severity='critical', now=self.ts(2026, 1, 6, 3), only=['teams']),
                             'None of the policy\'s channels is on')
        finally:
            N.SENDERS['smtp'] = real

    def test_push_to_the_account(self):
        import hxwebpush
        calls = []
        real = hxwebpush.send
        hxwebpush.send = lambda *a, **kw: calls.append(kw['who']) or (1, 0, '')
        try:
            out = N.send('FS01 down', 'x', cfg=self.cfg(), severity='critical', now=self.ts(2026, 1, 13, 3))
        finally:
            hxwebpush.send = real
        self.assertEqual((out, calls), ('On call (Sam): push accepted', ['sam']))


class Settings(unittest.TestCase):
    def test_public_hides_secrets(self):
        cfg = dict(CHANNELS, smtp={'enabled': True, 'host': 'smtp.example.com', 'password': 'pw', 'from': 'a@example.com', 'to': ['b@example.com']})
        p = json.dumps(N.public(cfg))
        for secret in ('tk_secret', 'gt_secret', '/api/webhooks/1/abc', 'services/T/B', 'sssss', '"pw"', 'example.com/teams', '/hyperx"'):
            self.assertNotIn(secret, p)
        v = N.public(cfg)['channels']
        self.assertTrue(v['discord']['url_set']); self.assertEqual(v['discord']['url_hint'], 'https://discord.example.com/…')
        self.assertEqual(v['ntfy']['url'], 'https://ntfy.example.com')

    def test_merge_keeps_blank_secrets_and_ignores_junk(self):
        new = N.merge(CHANNELS, {'discord': {'enabled': True, 'url': '', 'min_severity': 'critical', 'rogue': 1},
                                 'ntfy': {'enabled': True, 'topic': 'hx', 'token_clear': True}, 'digest_time': '07:30'})
        self.assertEqual(new['discord']['url'], CHANNELS['discord']['url']); self.assertNotIn('rogue', new['discord'])
        self.assertEqual(new['discord']['min_severity'], 'critical'); self.assertNotIn('token', new['ntfy'])
        self.assertEqual(new['digest_time'], '07:30'); self.assertEqual(new['webhook'], N.validate_channel('webhook', CHANNELS['webhook'], True))

    def test_validation(self):
        bad = [({'teams': {'enabled': True, 'url': 'http://example.com/x'}}, 'https://'),
               ({'teams': {'enabled': True, 'url': 'https://user:pw@example.com/x'}}, 'credentials'),
               ({'webhook': {'enabled': True, 'url': 'https://example.com', 'secret': 'short'}}, '16'),
               ({'ntfy': {'enabled': True, 'topic': 'bad topic'}}, 'topic'),
               ({'smtp': {'enabled': True, 'host': 'smtp.example.com', 'from': 'a@example.com', 'to': []}}, 'recipient'),
               ({'slack': {'enabled': True, 'url': 'https://example.com', 'min_severity': 'loud'}}, 'severity'),
               ({'slack': {'enabled': True, 'url': 'https://example.com', 'quiet_hours': {'start': '25:00', 'end': '07:00'}}}, 'quiet'),
               ({'digest_time': 'noon'}, 'digest'), ({'timezone': 'Mars/Olympus'}, 'time zone')]
        for cfg, words in bad:
            with self.assertRaises(N.Invalid, msg=cfg) as e: N.validate(cfg)
            self.assertIn(words, str(e.exception))
        ok = N.validate({'smtp': {'enabled': True, 'host': 'smtp.example.com', 'port': '465', 'security': 'ssl',
                                  'from': 'a@example.com', 'to': 'b@example.com, c@example.com'},
                         'gotify': {'enabled': False}, 'timezone': 'UTC'})
        self.assertEqual((ok['smtp']['port'], ok['smtp']['to']), (465, ['b@example.com', 'c@example.com']))
        self.assertFalse(ok['gotify']['enabled'])

    def test_timezone(self):
        t = datetime.datetime(2026, 6, 1, 12, tzinfo=datetime.timezone.utc).timestamp()
        self.assertEqual(N.local(t, {'timezone': 'Asia/Tokyo'}).hour, 21)

    def test_save_is_private(self):
        p = pathlib.Path(tempfile.mkdtemp()) / 'notify.json'
        N.save({'teams': {'enabled': False}}, p)
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o600); self.assertEqual(N.load(p), {'teams': {'enabled': False}})


class UpdateCenterRoute(unittest.TestCase):
    """Administration → Notifications goes through Update Center: no secrets out, blank secrets kept, guarded."""

    def setUp(self):
        import sys
        sys.path.insert(0, str(helpers.ROOT / 'src' / 'update-center'))
        import update_center as U
        self.U = U; d = pathlib.Path(tempfile.mkdtemp())
        self.patch = [(N, 'FILE', d / 'notify.json'), (N, 'STATE', d / 'state')]
        self.old = [(m, k, getattr(m, k)) for m, k, _ in self.patch]
        for m, k, v in self.patch: setattr(m, k, v)
        N.save({'discord': CHANNELS['discord']})
        U.Handler.TESTED.clear()

    def tearDown(self):
        for m, k, v in self.old: setattr(m, k, v)

    def call(self, post, path, body=None, guard=True):
        h = types.SimpleNamespace(headers={'X-HX-Update': '1' if guard else '', 'Origin': 'https://' + self.U.HOST}, out=[])
        h.data = lambda: body; h.reply = lambda status, data: h.out.append((status, data))
        self.U.Handler.notifications(h, post, path, {'user': 'admin'})
        return h.out[0]

    def test_get_save_and_test(self):
        status, d = self.call(False, '/updates/api/notifications')
        self.assertEqual(status, 200); self.assertNotIn('api/webhooks/1/abc', json.dumps(d)); self.assertTrue(d['channels']['discord']['url_set'])
        status, d = self.call(True, '/updates/api/notifications', {'discord': {'enabled': True, 'url': '', 'min_severity': 'critical'}})
        self.assertEqual(N.load()['discord']['url'], CHANNELS['discord']['url']); self.assertEqual(N.load()['discord']['min_severity'], 'critical')
        with self.assertRaises(self.U.Error): self.call(True, '/updates/api/notifications', {'discord': {'enabled': True, 'url': 'http://example.com'}})
        with self.assertRaises(self.U.Error): self.call(False, '/updates/api/notifications', guard=False)
        orig = N.OPENER; N.OPENER = Opener()
        try:
            status, d = self.call(True, '/updates/api/notifications/test', {'channel': 'discord'})
            self.assertEqual((status, d['ok']), (200, True))
            with self.assertRaises(self.U.Error): self.call(True, '/updates/api/notifications/test', {'channel': 'discord'})  # too soon
            with self.assertRaises(self.U.Error): self.call(True, '/updates/api/notifications/test', {'channel': 'pager'})
        finally:
            N.OPENER = orig


if __name__ == '__main__':
    unittest.main()
