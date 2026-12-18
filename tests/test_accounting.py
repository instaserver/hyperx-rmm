"""HX ACCOUNTING 1.0: billable time to QuickBooks Online, QuickBooks Desktop and Xero as import files."""
import csv, io, json, pathlib, tempfile, unittest
from unittest import mock
import helpers
from helpers import ROOT

import hxaccounting, hxclients, hxgroups, hxpsa, hxrbac  # noqa: E402

FLEET = {'schema': 1, 'agents': [{'name': n, 'kind': 'windows', 'os': ''} for n in ('FS01', 'DC01', 'WS01')]}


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
        self.gamma = hxclients.apply('client_save', {'name': 'Gamma'}, 'ann')['id']
        hxclients.apply('assign', {'hosts': ['FS01'], 'client': self.acme}, 'ann')
        hxclients.apply('assign', {'hosts': ['DC01'], 'client': self.beta}, 'ann')
        hxpsa.apply('settings_save', {'currency': 'EUR', 'default_rate': 80, 'rounding': 15}, 'ann')
        hxpsa.apply('terms_save', {'client': self.acme, 'rate': 120}, 'ann')
        hxpsa.apply('terms_save', {'client': self.beta, 'contract_hours': 1}, 'ann')
        self.a1 = self.ticket(self.acme, 'Printer offline', device='FS01', external='JIRA-7')
        self.a2 = self.ticket(self.acme, 'New laptop')
        self.b1 = self.ticket(self.beta, 'Server patching', device='DC01')
        self.log(self.a1, 50, '2026-11-03')                  # 60
        self.log(self.a1, 10, '2026-11-09', who='bob')       # 15
        self.log(self.a2, 30, '2026-11-20')                  # 30
        self.log(self.a2, 40, '2026-11-21', billable=False)  # not billable
        self.log(self.b1, 100, '2026-11-05')                 # 105: 45 past the 60 in the contract, at 80.00

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def ticket(self, client, subject, **kw):
        return hxpsa.apply('ticket_open', dict(client=client, subject=subject, priority='normal', **kw), 'ann @ 192.0.2.10')['id']

    def log(self, tid, minutes, day, billable=True, who='ann'):
        hxpsa.apply('entry_add', {'ticket': tid, 'minutes': minutes, 'date': day, 'billable': billable, 'text': 'Work'}, who + ' @ 192.0.2.10')

    def rows(self, content):
        return list(csv.DictReader(io.StringIO(content)))


class Preview(Base):
    def test_invoice_lines_per_ticket_and_contract(self):
        pv = hxaccounting.preview('qbo', '2026-11')
        by = {c['name']: c for c in pv['clients']}
        acme, beta, gamma = by['Acme'], by['Beta'], by.get('Gamma')
        self.assertIsNone(gamma)   # no time, no contract: not in the summary
        self.assertEqual([(l['quantity'], l['rate'], l['amount']) for l in acme['lines']], [(1.25, 12000, 15000), (0.5, 12000, 6000)])
        self.assertIn('Ticket #%d (JIRA-7): Printer offline, FS01' % self.a1, acme['lines'][0]['description'])
        self.assertEqual(acme['total'], acme['amount'])
        self.assertEqual(len(beta['lines']), 1)
        self.assertEqual((beta['lines'][0]['quantity'], beta['total']), (0.75, 6000))
        self.assertIn('beyond the 1 h in the contract (1.75 h worked)', beta['lines'][0]['description'])
        self.assertEqual((pv['invoice_date'], pv['due_date'], pv['currency']), ('2026-11-30', '2026-12-30', 'EUR'))
        self.assertEqual({c['state'] for c in pv['clients']}, {'new'})

    def test_one_line_per_month(self):
        hxaccounting.apply('settings_save', {'settings': {'detail': 'month', 'item': 'Managed services'}}, 'ann')
        acme = next(c for c in hxaccounting.preview('xero', '2026-11')['clients'] if c['name'] == 'Acme')
        self.assertEqual(len(acme['lines']), 1)
        self.assertEqual(acme['lines'][0]['description'], 'Managed services, November 2026 (2 tickets)')
        self.assertEqual(acme['total'], 21000)

    def test_nothing_to_bill_inside_the_contract(self):
        hxpsa.apply('terms_save', {'client': self.beta, 'contract_hours': 10}, 'ann')
        beta = next(c for c in hxaccounting.preview('qbo', '2026-11')['clients'] if c['name'] == 'Beta')
        self.assertEqual((beta['state'], beta['lines']), ('nothing', []))


class Files(Base):
    def test_quickbooks_online_csv(self):
        hxaccounting.apply('customer_save', {'client': self.acme, 'customer': 'Acme Corporation'}, 'ann')
        r = hxaccounting.export('qbo', '2026-11', None, 'ann @ 192.0.2.10')
        self.assertEqual(r['file'], 'hyperx-quickbooks-online-2026-11.csv')
        rows = self.rows(r['content'])
        self.assertEqual(list(rows[0]), hxaccounting.QBO_COLUMNS)
        self.assertEqual([x['InvoiceNo'] for x in rows], ['HX-1001', 'HX-1001', 'HX-1002'])
        first = rows[0]
        self.assertEqual((first['Customer'], first['InvoiceDate'], first['DueDate'], first['ItemQuantity'], first['ItemRate'], first['ItemAmount'], first['Service Date']),
                         ('Acme Corporation', '11/30/2026', '12/30/2026', '1.25', '120.00', '150.00', '11/09/2026'))
        self.assertEqual(rows[2]['Customer'], 'Beta')
        self.assertEqual(hxaccounting.preview('qbo', '2026-11')['settings']['next_number'], 1003)

    def test_xero_csv_uses_its_template_columns(self):
        hxaccounting.apply('settings_save', {'settings': {'date_format': 'dmy', 'xero_account': '260', 'xero_tax': '20% (VAT on Income)', 'invoice_prefix': 'INV-', 'next_number': 7}}, 'ann')
        hxaccounting.apply('customer_save', {'client': self.beta, 'customer': 'Beta Ltd', 'email': 'accounts@example.com'}, 'ann')
        r = hxaccounting.export('xero', '2026-11', [self.beta], 'ann')
        rows = self.rows(r['content'])
        self.assertEqual(list(rows[0]), hxaccounting.XERO_COLUMNS)
        x = rows[0]
        self.assertEqual((x['*ContactName'], x['EmailAddress'], x['*InvoiceNumber'], x['*InvoiceDate'], x['*DueDate'], x['*Quantity'], x['*UnitAmount'],
                          x['*AccountCode'], x['*TaxType'], x['Currency']),
                         ('Beta Ltd', 'accounts@example.com', 'INV-7', '30/11/2026', '30/12/2026', '0.75', '80.00', '260', '20% (VAT on Income)', 'EUR'))

    def test_quickbooks_desktop_time_activities(self):
        hxaccounting.apply('settings_save', {'settings': {'employees': {'ann': 'Smith, Ann'}, 'item': 'Support:Remote'}}, 'ann')
        hxaccounting.apply('customer_save', {'client': self.acme, 'customer': 'Acme:Head office'}, 'ann')
        r = hxaccounting.export('qbd', '2026-11', [self.acme], 'ann')
        lines = r['content'].split('\r\n')
        self.assertEqual(lines[0].split('\t'), ['!TIMEACT'] + hxaccounting.IIF_COLUMNS)
        recs = [l.split('\t') for l in lines[1:] if l]
        self.assertEqual(len(recs), 3)   # billable entries only
        self.assertEqual(recs[0][:7], ['TIMEACT', '11/03/2026', 'Acme:Head office', 'Smith, Ann', 'Support:Remote', '', '1:00'])
        self.assertEqual((recs[1][3], recs[1][6], recs[1][-1]), ('bob', '0:15', '1'))
        self.assertEqual(hxaccounting.history()[0]['invoice'], '')
        hxaccounting.apply('settings_save', {'settings': {'qbd_nonbillable': True}}, 'ann')
        r = hxaccounting.export('qbd', '2026-11', [self.acme], 'ann', again=True)
        recs = [l.split('\t') for l in r['content'].split('\r\n')[1:] if l]
        self.assertEqual([(x[6], x[-1]) for x in recs if x[-1] == '0'], [('0:40', '0')])

    def test_formulas_and_tabs_are_neutralised(self):
        t = self.ticket(self.acme, '=HYPERLINK("http://example.com")\tx')
        self.log(t, 15, '2026-11-10')
        hxaccounting.apply('customer_save', {'client': self.acme, 'customer': '=cmd'}, 'ann')
        self.assertIn("\n'=cmd,", hxaccounting.export('xero', '2026-11', [self.acme], 'ann')['content'])
        iif = hxaccounting.export('qbd', '2026-11', [self.acme], 'ann')['content']
        rec = next(l for l in iif.split('\r\n') if 'HYPERLINK' in l).split('\t')
        self.assertEqual(len(rec), len(hxaccounting.IIF_COLUMNS) + 1)
        self.assertNotIn('"', rec[8])


class Exports(Base):
    def test_once_per_month_unless_asked_and_changes_are_flagged(self):
        hxaccounting.export('qbo', '2026-11', None, 'ann @ 192.0.2.10')
        pv = hxaccounting.preview('qbo', '2026-11')
        self.assertEqual({c['state'] for c in pv['clients']}, {'exported'})
        self.assertEqual(pv['clients'][0]['exported']['actor'], 'ann')
        self.assertEqual(hxaccounting.preview('xero', '2026-11')['clients'][0]['state'], 'new')   # per target
        with self.assertRaisesRegex(hxaccounting.Error, 'Nothing to export'):
            hxaccounting.export('qbo', '2026-11', None, 'ann')
        with self.assertRaisesRegex(hxaccounting.Error, 'exported for 2026-11 already'):
            hxaccounting.export('qbo', '2026-11', [self.acme], 'ann')
        self.log(self.a2, 15, '2026-11-28')
        states = {c['name']: c['state'] for c in hxaccounting.preview('qbo', '2026-11')['clients']}
        self.assertEqual(states, {'Acme': 'changed', 'Beta': 'exported'})
        r = hxaccounting.export('qbo', '2026-11', None, 'ann')
        self.assertEqual({x['InvoiceNo'] for x in self.rows(r['content'])}, {'HX-1003'})
        r = hxaccounting.export('qbo', '2026-11', [self.beta], 'ann', again=True)
        self.assertEqual(r['exported'], [{'client': self.beta, 'invoice': 'HX-1004'}])
        self.assertEqual(len(hxaccounting.history()), 4)

    def test_left_out_clients(self):
        hxaccounting.apply('customer_save', {'client': self.beta, 'skip': True}, 'ann')
        r = hxaccounting.export('qbo', '2026-11', None, 'ann')
        self.assertEqual({x['Customer'] for x in self.rows(r['content'])}, {'Acme'})

    def test_validation(self):
        for d, msg in [({'invoice_prefix': 'A' * 13}, 'prefix'), ({'next_number': 0}, 'Next invoice'), ({'due_days': 400}, 'Payment terms'),
                       ({'detail': 'entry'}, 'detail'), ({'date_format': 'dd.mm'}, 'date format'), ({'xero_account': ''}, 'account code'),
                       ({'item': 'a"b'}, 'double quotes'), ({'employees': ['x']}, 'Employees')]:
            with self.assertRaisesRegex(hxaccounting.Error, msg):
                hxaccounting.apply('settings_save', {'settings': d}, 'ann')
        for d, msg in [({'client': 999}, 'Unknown client'), ({'client': self.acme, 'email': 'nope'}, 'E-mail')]:
            with self.assertRaisesRegex(hxaccounting.Error, msg):
                hxaccounting.apply('customer_save', d, 'ann')
        for args, msg in [(('sage', '2026-11', None), 'Unknown export target'), (('qbo', '2026-13', None), 'YYYY-MM'), (('qbo', '2026-11', ['1']), 'client list')]:
            with self.assertRaisesRegex(hxaccounting.Error, msg):
                hxaccounting.export(*args, 'ann')
        with self.assertRaisesRegex(hxaccounting.Error, 'Unknown action'):
            hxaccounting.apply('delete', {}, 'ann')

    def test_quickbooks_online_limits(self):
        with mock.patch.object(hxaccounting, 'QBO_MAX_INVOICES', 1):
            with self.assertRaisesRegex(hxaccounting.Error, 'up to 1 invoices'):
                hxaccounting.export('qbo', '2026-11', None, 'ann')
        self.assertEqual(hxaccounting.history(), [])

    def test_snapshot(self):
        s = hxaccounting.snapshot('xero', '2026-11')
        self.assertTrue({'Acme', 'Beta', 'Gamma'} <= {c['name'] for c in s['customers']})
        self.assertEqual({t['id'] for t in s['targets']}, {'qbo', 'xero', 'qbd'})
        self.assertEqual(s['preview']['target_name'], 'Xero')


class Roles(unittest.TestCase):
    def test_classify(self):
        for a in hxaccounting.SETTINGS_ACTIONS:
            self.assertEqual(hxrbac.classify('ops', '/api/accounting', {'action': a}), ('settings', []))
        self.assertEqual(hxrbac.classify('ops', '/api/accounting', {'action': 'export'}), ('tickets', hxrbac.STOP))


class Wiring(unittest.TestCase):
    def test_console(self):
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        self.assertIn("if self.path=='/api/accounting': self.accounting_post(actor)", ops)
        self.assertNotIn('/api/accounting', ops[ops.index('CLIENT_ROUTES='):ops.index('HOST_ROUTES=')])   # never for roles limited to clients
        post = ops[ops.index('    def accounting_post(self,actor):'):ops.index('    def itdocs_post(self,actor):')]
        for needle in ('X-HX-Accounting', 'psa_billing_allowed(actor)', 'HXS.OPS_URL'):
            self.assertIn(needle, post)
        get = ops[ops.index("elif u.path=='/api/accounting':"):ops.index("elif u.path=='/api/psa/billing':")]
        self.assertIn('psa_billing_allowed(who)', get)
        html = (ROOT / 'src/ops/web/index.html').read_text()
        for needle in ('href="#accounting" data-tab="accounting"', '<section id="accounting" class="page"', 'id="ac-root"', '/accounting.js', '/accounting.css'):
            self.assertIn(needle, html)
        section = html[html.index('<section id="accounting"'):]
        section = section[:section.index('</section>')]
        self.assertEqual(section.count('class="pagehead"'), 1)
        js = (ROOT / 'src/ops/web/accounting.js').read_text()
        self.assertNotIn('innerHTML', js)
        self.assertIn("'X-HX-Accounting': '1'", js)


if __name__ == '__main__':
    unittest.main()
