"""HX PSA 1.0: built-in tickets, time entries, SLA timers, per-client billing summary, roles and the console wiring."""
import datetime, json, pathlib, tempfile, unittest
from unittest import mock
import helpers
from helpers import ROOT

import hxclients, hxgroups, hxpsa, hxrbac  # noqa: E402

FLEET = {'schema': 1, 'agents': [{'name': n, 'kind': 'windows', 'os': ''} for n in ('FS01', 'FS02', 'DC01')]}
UTC = datetime.timezone.utc
MON = datetime.datetime(2026, 12, 14, 9, 0, tzinfo=UTC).timestamp()   # a Monday, 09:00 UTC
H = 3600


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.patches = [mock.patch.object(hxgroups, 'DB', self.dir / 'groups.sqlite3'),
                        mock.patch.object(hxgroups, 'FLEET', self.dir / 'fleet.json'),
                        mock.patch.object(hxrbac, 'ROLES_FILE', self.dir / 'roles.json'),
                        mock.patch.object(hxpsa, 'DB', self.dir / 'psa' / 'psa.sqlite3')]
        for p in self.patches:
            p.start()
        hxgroups.FLEET.write_text(json.dumps(FLEET))
        self.acme = hxclients.apply('client_save', {'name': 'Acme'}, 'ann')['id']
        self.beta = hxclients.apply('client_save', {'name': 'Beta'}, 'ann')['id']
        self.hq = hxclients.apply('site_save', {'client': self.acme, 'name': 'Main office'}, 'ann')['id']
        hxclients.apply('assign', {'hosts': ['FS01', 'FS02'], 'client': self.acme}, 'ann')
        hxclients.apply('assign', {'hosts': ['DC01'], 'client': self.beta}, 'ann')

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def open(self, now=MON, **kw):
        d = {'client': self.acme, 'subject': 'Printer offline', 'priority': 'high'}
        d.update(kw)
        return hxpsa.apply('ticket_open', d, 'ann @ 192.0.2.10', now=now)['id']

    def ticket(self, tid, now):
        return next(t for t in hxpsa.snapshot(now=now, status='all')['tickets'] if t['id'] == tid)


class MergeAndReplies(Base):
    """HX PSA 1.1: merge a duplicate ticket into another, and canned replies."""
    def test_merge(self):
        a = self.open(subject='Printer offline', description='Since 9:00', device='FS01')
        b = self.open(subject='Printer still offline', device='FS02')
        hxpsa.apply('entry_add', {'ticket': b, 'minutes': 15, 'text': 'Restarted the spooler'}, 'ann @ 192.0.2.10', now=MON + 60)
        r = hxpsa.apply('ticket_merge', {'id': b, 'into': a}, 'ann @ 192.0.2.10', now=MON + 120)
        self.assertEqual((r['id'], r['moved']), (a, 1))
        src, dst = self.ticket(b, MON + 130), hxpsa.snapshot(ticket=a, now=MON + 130, status='all')['ticket']
        self.assertEqual((src['status'], src['merged_into'], src['minutes']), ('closed', a, 0))
        self.assertEqual(dst['minutes'], 15)
        self.assertIn('#%d Printer still offline merged in' % b, ' '.join(x['what'] for x in dst['history']))
        with self.assertRaisesRegex(hxpsa.Error, 'already merged'):
            hxpsa.apply('ticket_merge', {'id': b, 'into': a}, 'ann', now=MON + 200)
        with self.assertRaisesRegex(hxpsa.Error, 'itself merged'):
            hxpsa.apply('ticket_merge', {'id': a, 'into': b}, 'ann', now=MON + 200)
        other = self.open(client=self.beta, subject='DC01 slow', device='DC01')
        with self.assertRaisesRegex(hxpsa.Error, 'same client'):
            hxpsa.apply('ticket_merge', {'id': other, 'into': a}, 'ann', now=MON + 200)
        with self.assertRaises(hxpsa.Error):
            hxpsa.apply('ticket_merge', {'id': a, 'into': a}, 'ann', now=MON + 200)
        with self.assertRaises(hxpsa.Error):   # a person limited to Beta cannot merge Acme's tickets
            hxpsa.apply('ticket_merge', {'id': other, 'into': a}, 'bob', scope=hxpsa.Scope({self.beta}), now=MON + 200)

    def test_canned_replies(self):
        rid = hxpsa.apply('reply_save', {'title': 'Restart first', 'text': 'Please restart the computer and try again.'}, 'ann')['id']
        self.assertEqual(hxpsa.snapshot()['replies'], [{'id': rid, 'title': 'Restart first', 'text': 'Please restart the computer and try again.'}])
        with self.assertRaisesRegex(hxpsa.Error, 'exists'):
            hxpsa.apply('reply_save', {'title': 'restart FIRST', 'text': 'x'}, 'ann')
        hxpsa.apply('reply_save', {'id': rid, 'title': 'Restart first', 'text': 'Changed'}, 'ann')
        self.assertEqual(hxpsa.snapshot()['replies'][0]['text'], 'Changed')
        hxpsa.apply('reply_delete', {'id': rid}, 'ann')
        self.assertEqual(hxpsa.snapshot()['replies'], [])
        self.assertIn('reply_save', hxpsa.SETTINGS_ACTIONS)


class Tickets(Base):
    def test_open_takes_the_device_client_and_plan_targets(self):
        tid = self.open(client=None, device='fs02', site=None)
        t = self.ticket(tid, MON)
        self.assertEqual((t['client'], t['device'], t['status'], t['plan']), (self.acme, 'FS02', 'new', hxpsa.STANDARD))
        self.assertEqual((t['response_min'], t['resolve_min']), tuple(hxpsa.DEFAULT_TARGETS['high']))
        self.assertEqual(t['client_name'], 'Acme')

    def test_validation(self):
        bad = [({'client': None}, 'Pick a client'),
               ({'client': 999}, 'Unknown client'),
               ({'device': 'DC01'}, 'another client'),
               ({'device': 'bad name'}, 'Invalid device'),
               ({'subject': ''}, 'Subject is required'),
               ({'priority': 'asap'}, 'Unknown priority'),
               ({'site': 4242}, 'not one of the client'),
               ({'external': '=cmd|x'}, 'External ticket')]
        for extra, msg in bad:
            with self.assertRaisesRegex(hxpsa.Error, msg):
                self.open(**extra)
        tid = self.open()
        for action, d, msg in [('entry_add', {'ticket': tid}, 'Write a note'),
                               ('entry_add', {'ticket': tid, 'minutes': 2000}, 'Minutes'),
                               ('entry_add', {'ticket': tid, 'minutes': 5, 'date': '2026-02-30'}, 'YYYY-MM-DD'),
                               ('ticket_update', {'id': tid, 'status': 'gone'}, 'Unknown status'),
                               ('ticket_update', {'id': 'x'}, 'Unknown ticket'),
                               ('nope', {}, 'Unknown action')]:
            with self.assertRaisesRegex(hxpsa.Error, msg):
                hxpsa.apply(action, d, 'ann')

    def test_first_entry_is_the_response_and_opens_the_ticket(self):
        tid = self.open()
        hxpsa.apply('entry_add', {'ticket': tid, 'minutes': 10, 'text': 'Called the user'}, 'ann', now=MON + 30 * 60)
        t = self.ticket(tid, MON + H)
        self.assertEqual(t['status'], 'open')
        self.assertEqual(t['first_response'], MON + 30 * 60)
        self.assertEqual(t['sla']['response']['state'], 'met')
        self.assertEqual(t['minutes'], 10)

    def test_response_breach_and_at_risk(self):
        tid = self.open()                                          # high: 60 min response, 480 min resolution
        self.assertEqual(self.ticket(tid, MON + 50 * 60)['sla']['response']['state'], 'at_risk')
        t = self.ticket(tid, MON + 2 * H)
        self.assertEqual(t['sla']['response']['state'], 'breached')
        self.assertEqual(t['sla']['resolve']['state'], 'running')
        self.assertEqual(t['sla']['resolve']['due'], MON + 8 * H)
        self.assertEqual(hxpsa.snapshot(now=MON + 2 * H)['counts'], {'open': 1, 'breached': 1, 'at_risk': 0})

    def test_waiting_on_the_customer_stops_the_resolution_clock(self):
        tid = self.open()
        hxpsa.apply('ticket_update', {'id': tid, 'status': 'waiting'}, 'ann', now=MON + H)
        t = self.ticket(tid, MON + 20 * H)
        self.assertEqual(t['sla']['resolve']['state'], 'paused')
        self.assertEqual(t['sla']['resolve']['used'], 60)
        hxpsa.apply('ticket_update', {'id': tid, 'status': 'open'}, 'ann', now=MON + 21 * H)
        t = self.ticket(tid, MON + 22 * H)
        self.assertEqual(t['sla']['resolve']['used'], 120)       # 1 h before waiting, 1 h after
        self.assertEqual(t['sla']['resolve']['due'], MON + 22 * H + 6 * H)
        hxpsa.apply('ticket_update', {'id': tid, 'status': 'resolved'}, 'ann', now=MON + 23 * H)
        t = self.ticket(tid, MON + 100 * H)
        self.assertEqual((t['sla']['resolve']['state'], t['sla']['resolve']['used']), ('met', 180))
        hxpsa.apply('ticket_update', {'id': tid, 'status': 'open'}, 'ann', now=MON + 101 * H)   # reopened: the clock runs again
        self.assertIsNone(self.ticket(tid, MON + 101 * H)['resolved'])

    def test_priority_change_takes_the_new_targets(self):
        tid = self.open()
        hxpsa.apply('ticket_update', {'id': tid, 'priority': 'low', 'assignee': 'bob', 'external': 'OPS-12'}, 'ann', now=MON + 60)
        t = self.ticket(tid, MON + 120)
        self.assertEqual((t['response_min'], t['resolve_min'], t['assignee'], t['external']), (480, 4320, 'bob', 'OPS-12'))
        hist = hxpsa.snapshot(ticket=tid)['ticket']['history']
        self.assertIn('Priority high → low', hist[-1]['what'])

    def test_closed_tickets_only_on_request(self):
        tid = self.open()
        hxpsa.apply('ticket_update', {'id': tid, 'status': 'closed'}, 'ann')
        self.assertEqual(hxpsa.snapshot()['tickets'], [])
        self.assertEqual(len(hxpsa.snapshot(status='all')['tickets']), 1)


class BusinessHours(Base):
    def plan(self, **kw):
        d = {'name': 'Office', 'business': True, 'tz': 'UTC', 'days': '12345', 'start': '08:00', 'end': '17:00',
             'targets': {k: [60, 480] for k in hxpsa.PRIORITIES}}
        d.update(kw)
        pid = hxpsa.apply('plan_save', d, 'ann')['id']
        with hxpsa.db() as c:
            return pid, hxpsa.plan(c, pid)

    def test_working_time_skips_nights_and_weekends(self):
        _, p = self.plan()
        fri = datetime.datetime(2026, 12, 18, 16, 30, tzinfo=UTC).timestamp()
        due = hxpsa.add_working(p, fri, H)
        self.assertEqual(datetime.datetime.fromtimestamp(due, UTC), datetime.datetime(2026, 12, 21, 8, 30, tzinfo=UTC))
        self.assertEqual(hxpsa.working(p, fri, due), H)
        self.assertEqual(hxpsa.working(p, fri, fri + 60 * H), 30 * 60)   # Friday 16:30 to Monday 04:30: the last half hour of Friday
        self.assertEqual(hxpsa.working(p, fri + H, fri + 60 * H), 0)

    def test_time_zone(self):
        _, p = self.plan(name='Berlin', tz='Europe/Berlin')
        a = datetime.datetime(2026, 12, 14, 6, 0, tzinfo=UTC).timestamp()   # 07:00 in Berlin
        self.assertEqual(hxpsa.working(p, a, a + 2 * H), H)

    def test_client_plan_applies_to_new_tickets(self):
        pid, _ = self.plan()
        hxpsa.apply('terms_save', {'client': self.acme, 'plan': pid, 'rate': 100}, 'ann')
        sat = datetime.datetime(2026, 12, 19, 10, 0, tzinfo=UTC).timestamp()
        tid = self.open(now=sat)
        t = self.ticket(tid, sat + 24 * H)                     # Sunday: no business time has passed
        self.assertEqual((t['plan'], t['sla']['response']['used'], t['sla']['response']['state']), (pid, 0, 'running'))
        self.assertEqual(t['sla']['response']['due'], datetime.datetime(2026, 12, 21, 9, 0, tzinfo=UTC).timestamp())
        with self.assertRaisesRegex(hxpsa.Error, 'not closed still use'):
            hxpsa.apply('plan_delete', {'id': pid}, 'ann')

    def test_plan_validation(self):
        for kw, msg in [({'tz': 'Mars/Base'}, 'Unknown time zone'), ({'days': ''}, 'business day'),
                        ({'start': '18:00'}, 'end after'), ({'start': '8am'}, 'HH:MM'), ({'name': 'standard'}, 'exists'),
                        ({'targets': {k: [600, 60] for k in hxpsa.PRIORITIES}}, 'cannot be longer')]:
            with self.assertRaisesRegex(hxpsa.Error, msg):
                self.plan(**kw)
        with self.assertRaisesRegex(hxpsa.Error, 'cannot be deleted'):
            hxpsa.apply('plan_delete', {'id': hxpsa.STANDARD}, 'ann')


class Billing(Base):
    def log(self, tid, minutes, day, billable=True, who='ann'):
        hxpsa.apply('entry_add', {'ticket': tid, 'minutes': minutes, 'date': day, 'billable': billable, 'text': 'Work'}, who)

    def test_rates_rounding_and_contract_hours(self):
        hxpsa.apply('settings_save', {'currency': 'EUR', 'default_rate': 80, 'rounding': 15}, 'ann')
        hxpsa.apply('terms_save', {'client': self.acme, 'rate': 120, 'contract_hours': 1}, 'ann')
        a, b = self.open(), self.open(client=self.beta, device='DC01')
        self.log(a, 50, '2026-12-01')              # rounds to 60
        self.log(a, 20, '2026-12-02')              # rounds to 30
        self.log(a, 45, '2026-12-03', billable=False)
        self.log(a, 30, '2026-11-30')              # another month
        self.log(b, 10, '2026-12-05', who='bob')   # rounds to 15, Beta has no terms: default rate
        rep = hxpsa.billing('2026-12')
        by = {c['name']: c for c in rep['clients']}
        acme, beta = by['Acme'], by['Beta']
        self.assertEqual((acme['billable_minutes'], acme['non_billable_minutes'], acme['included_minutes'], acme['charged_minutes']), (90, 45, 60, 30))
        self.assertEqual(acme['amount'], 6000)     # 30 min at 120.00
        self.assertEqual((beta['charged_minutes'], beta['amount']), (15, 2000))
        self.assertEqual(rep['total']['amount'], 8000)
        self.assertEqual(rep['currency'], 'EUR')
        self.assertEqual(hxpsa.billing('2026-12', clients={self.beta})['clients'][0]['name'], 'Beta')
        csv = hxpsa.billing_csv(rep).decode()
        self.assertIn('Acme,1.50,0.75,1.00,0.50,120.00,60.00', csv)
        self.assertIn('does not issue invoices', csv)

    def test_contract_shown_without_time(self):
        hxpsa.apply('terms_save', {'client': self.beta, 'contract_hours': 10}, 'ann')
        c = hxpsa.billing('2026-12')['clients'][0]
        self.assertEqual((c['name'], c['contract_minutes'], c['amount']), ('Beta', 600, 0))

    def test_csv_cells_cannot_be_formulas(self):
        tid = self.open(subject='=HYPERLINK("http://example.com")')
        self.log(tid, 15, '2026-12-01')
        self.assertIn("'=HYPERLINK", hxpsa.billing_csv(hxpsa.billing('2026-12')).decode())

    def test_month_validation(self):
        for m in ('2026-13', '2026-1', 'x'):
            with self.assertRaisesRegex(hxpsa.Error, 'YYYY-MM'):
                hxpsa.billing(m)
        for d, msg in [({'currency': 'euro'}, 'three-letter'), ({'rounding': 7}, 'Rounding'), ({'default_rate': -1}, 'rate')]:
            with self.assertRaisesRegex(hxpsa.Error, msg):
                hxpsa.apply('settings_save', d, 'ann')


class Roles(Base):
    def role(self, perms, clients=None, groups=None):
        hxrbac.ROLES_FILE.write_text(json.dumps({'roles': {'c00000001': {'name': 'Acme desk', 'description': '', 'permissions': perms,
                                                                        'groups': groups, 'clients': clients, 'approval': []}}, 'admin_approval': []}))
        return {'user': 'tech', 'role': 'custom', 'role_id': 'c00000001'}

    def test_classify(self):
        self.assertEqual(hxrbac.classify('ops', '/api/psa', {'action': 'entry_add'}), ('tickets', hxrbac.STOP))
        for a in hxpsa.SETTINGS_ACTIONS:
            self.assertEqual(hxrbac.classify('ops', '/api/psa', {'action': a}), ('settings', []))
        self.assertEqual(hxrbac.PERMISSIONS['tickets'][1], 'device')

    def test_gate(self):
        s = self.role(['tickets'], clients=[self.acme])
        self.assertIsNone(hxrbac.gate(s, 'ops', '/api/psa', {'action': 'ticket_open'}))
        self.assertEqual(hxrbac.gate(s, 'ops', '/api/psa', {'action': 'terms_save'}).status, 403)
        viewer = {'user': 'v', 'role': 'viewer'}
        self.assertEqual(hxrbac.gate(viewer, 'ops', '/api/psa', {'action': 'ticket_open'}).status, 403)
        self.assertIsNone(hxrbac.gate({'user': 'a', 'role': 'admin'}, 'ops', '/api/psa', {'action': 'plan_save'}))

    def test_client_limited_scope(self):
        s = self.role(['tickets'], clients=[self.acme])
        scope = hxpsa.scope_of(s)
        self.assertEqual(scope.clients, {self.acme})
        self.assertFalse(scope.admin)
        mine = hxpsa.apply('ticket_open', {'client': self.acme, 'subject': 'Ours', 'device': 'FS01'}, 'tech', scope)['id']
        with self.assertRaisesRegex(hxpsa.Error, 'does not cover this client'):
            hxpsa.apply('ticket_open', {'client': self.beta, 'subject': 'Theirs'}, 'tech', scope)
        theirs = self.open(client=self.beta)
        with self.assertRaisesRegex(hxpsa.Error, 'does not cover this client'):
            hxpsa.apply('entry_add', {'ticket': theirs, 'minutes': 5}, 'tech', scope)
        self.assertEqual([t['id'] for t in hxpsa.snapshot(clients={self.acme})['tickets']], [mine])
        self.assertEqual([c['name'] for c in hxpsa.snapshot(clients={self.acme})['clients']], ['Acme'])

    def test_group_scoped_role_names_only_its_devices(self):
        g = hxgroups.apply('group_save', {'name': 'File servers', 'kind': 'static', 'members': ['FS01']}, 'ann')['id']
        scope = hxpsa.scope_of(self.role(['tickets'], groups=[g]))
        hxpsa.apply('ticket_open', {'client': self.acme, 'subject': 'Disk', 'device': 'FS01'}, 'tech', scope)
        with self.assertRaisesRegex(hxpsa.Error, 'does not cover the device FS02'):
            hxpsa.apply('ticket_open', {'client': self.acme, 'subject': 'Disk', 'device': 'FS02'}, 'tech', scope)

    def test_only_the_author_or_an_administrator_deletes_an_entry(self):
        tid = self.open()
        eid = hxpsa.apply('entry_add', {'ticket': tid, 'minutes': 15}, 'ann @ 192.0.2.10')['id']
        with self.assertRaisesRegex(hxpsa.Error, 'Only the person'):
            hxpsa.apply('entry_delete', {'id': eid}, 'bob @ 192.0.2.11', hxpsa.Scope(admin=False))
        hxpsa.apply('entry_delete', {'id': eid}, 'ann @ 192.0.2.12', hxpsa.Scope(admin=False))
        self.assertEqual(self.ticket(tid, MON)['minutes'], 0)


class Wiring(unittest.TestCase):
    def test_console_routes(self):
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        self.assertIn("if self.path=='/api/psa': self.psa_post(actor)", ops)
        self.assertIn("'/api/psa'", ops[ops.index('CLIENT_ROUTES='):ops.index('HOST_ROUTES=')])   # limited roles: their own tickets
        self.assertNotIn('/api/psa/billing', ops[ops.index('CLIENT_ROUTES='):ops.index('HOST_ROUTES=')])   # but not the billing summary
        post = ops[ops.index('    def psa_post(self,actor):'):ops.index('    def docs_post(self,actor):')]
        for needle in ("X-HX-PSA", "hxpsa.scope_of(actor)", "HXS.OPS_URL"):
            self.assertIn(needle, post)
        html = (ROOT / 'src/ops/web/index.html').read_text()
        for needle in ('data-tab="tickets"', 'id="tk-root"', 'id="tk-live"', '/psa.js', '/psa.css', 'id="hx-psa-badge"'):
            self.assertIn(needle, html)
        self.assertNotIn('innerHTML', (ROOT / 'src/ops/web/psa.js').read_text())

    def test_dashboard_ids_are_unique(self):
        # Policies and Tickets once both used px-root: Tickets drew into the hidden Policies page and stayed on Loading.
        import collections, re
        html = (ROOT / 'src/ops/web/index.html').read_text()
        ids = collections.Counter(re.findall(r'\bid="([^"]+)"', html))
        self.assertEqual([k for k, n in ids.items() if n > 1], [])
        js = (ROOT / 'src/ops/web/psa.js').read_text()
        self.assertNotIn("'px-", js)
        self.assertIn("$('tk-root')", js)

    def test_getting_started_offers_every_ticketing_system(self):
        import ticketing
        js = (ROOT / 'src/ops/web/psa.js').read_text()
        start = js[js.index('const ITSM = ['):js.index('const START_KEY')]
        for p in ticketing.PROVIDERS + ('builtin',):
            self.assertIn("k: '%s'" % p, start)
        brand = (ROOT / 'src/ops/web/hx-brand.js').read_text()
        for p in ticketing.PROVIDERS:
            self.assertIn('B.%s=' % p, brand)
        self.assertIn('/updates/command/integrations/?only=tickets&setup=', js)
        ent = (ROOT / 'src/command/integrations-enterprise.js').read_text()
        self.assertIn("get('setup')", ent)
        self.assertIn('TW.show(2)', ent)

    def test_dashboard_may_write_the_store(self):
        unit = (ROOT / 'packaging/systemd/hyperx-rmm-ops.service').read_text()
        self.assertIn('hxops-psa', unit)
        self.assertIn('ReadWritePaths=/var/lib/hyperx-rmm/psa', unit)
        import provision
        self.assertIn('hxops-psa', provision.GROUPS)
        self.assertEqual(provision.DIRS[provision.VAR / 'psa'], ('root', 'hxops-psa', 0o2770))


if __name__ == '__main__':
    unittest.main()
