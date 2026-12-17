"""HX CUSTOM FIELDS 1.1: client fields, rules on them, scripts that read and write fields, and the Custom fields report."""
import csv, io, json, pathlib, sqlite3, subprocess, sys, tempfile, unittest
from unittest import mock
import helpers  # noqa: F401  (import paths)
from helpers import ROOT

sys.path.insert(0, str(ROOT / 'src' / 'ops' / 'api'))
import hxclients, hxfields, hxgroups, hxreports  # noqa: E402

FLEET = {'schema': 1, 'agents': [{'name': n, 'kind': k, 'os': ''} for n, k in
                                 (('FS01', 'windows'), ('FS02', 'windows'), ('DC01', 'windows'), ('WEB01', 'linux'))]}
ME = 'admin @ 192.0.2.10'


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.patches = [mock.patch.object(hxgroups, 'DB', self.dir / 'groups.sqlite3'),
                        mock.patch.object(hxgroups, 'FLEET', self.dir / 'agent-fleet.json')]
        for p in self.patches:
            p.start()
        self.addCleanup(lambda: [p.stop() for p in self.patches])
        hxgroups.FLEET.write_text(json.dumps(FLEET))
        self.acme = hxclients.apply('client_save', {'name': 'Acme'}, ME)['id']
        self.beta = hxclients.apply('client_save', {'name': 'Beta'}, ME)['id']
        hxclients.apply('assign', {'hosts': ['FS01', 'FS02'], 'client': self.acme}, ME)
        hxclients.apply('assign', {'hosts': ['DC01'], 'client': self.beta}, ME)
        hxgroups.apply('field_save', {'key': 'owner', 'label': 'Owner', 'type': 'text', 'scripts_write': True}, ME)
        hxgroups.apply('field_save', {'key': 'rack', 'label': 'Rack unit', 'type': 'number'}, ME)
        hxgroups.apply('field_save', {'key': 'tier', 'label': 'Contract tier', 'type': 'choice', 'choices': ['Gold', 'Silver'], 'scope': 'client'}, ME)
        hxgroups.apply('field_save', {'key': 'backup_ok', 'label': 'Backup checked', 'type': 'yesno', 'scope': 'client', 'scripts_write': True}, ME)


class ClientFields(Base):
    def test_definitions_are_split_by_scope(self):
        s = hxgroups.snapshot()
        self.assertEqual([f['key'] for f in s['fields']], ['owner', 'rack'])
        self.assertEqual([f['key'] for f in s['client_fields']], ['tier', 'backup_ok'])
        self.assertTrue(s['fields'][0]['scripts_write'])
        self.assertFalse(s['fields'][1]['scripts_write'])
        # Neither the scope nor the type can change later.
        with self.assertRaises(hxgroups.Error):
            hxgroups.apply('field_save', {'key': 'tier', 'label': 'Tier', 'type': 'choice', 'choices': ['Gold'], 'scope': 'device'}, ME)
        with self.assertRaises(hxgroups.Error):
            hxgroups.apply('field_save', {'key': 'x', 'label': 'X', 'type': 'text', 'scope': 'site'}, ME)

    def test_values_per_client(self):
        hxclients.apply('fields_set', {'id': self.acme, 'values': {'tier': 'Gold'}}, ME)
        snap = hxclients.snapshot()
        acme = next(c for c in snap['clients'] if c['id'] == self.acme)
        self.assertEqual(acme['fields'], {'tier': 'Gold'})
        self.assertEqual([f['key'] for f in snap['fields']], ['tier', 'backup_ok'])
        self.assertEqual(hxgroups.values_for('fs02')['client'], {'tier': 'Gold'})
        self.assertEqual(hxgroups.values_for('WEB01')['client'], {})          # Default client: nothing set
        with self.assertRaises(hxgroups.Error):                               # not one of the choices
            hxclients.apply('fields_set', {'id': self.acme, 'values': {'tier': 'Bronze'}}, ME)
        with self.assertRaises(hxgroups.Error):                               # a device field is not a client field
            hxclients.apply('fields_set', {'id': self.acme, 'values': {'owner': 'Ann'}}, ME)
        with self.assertRaises(hxgroups.Error):                               # and the other way round
            hxgroups.apply('values_set', {'host': 'FS01', 'values': {'tier': 'Gold'}}, ME)
        # Dropping a choice clears the values that used it; deleting the client drops its values.
        hxgroups.apply('field_save', {'key': 'tier', 'label': 'Contract tier', 'type': 'choice', 'choices': ['Silver'], 'scope': 'client'}, ME)
        self.assertEqual(hxgroups.client_values(), {})
        hxclients.apply('fields_set', {'id': self.beta, 'values': {'tier': 'Silver'}}, ME)
        hxclients.apply('client_delete', {'id': self.beta, 'confirm': 'Beta'}, ME)
        self.assertEqual(hxgroups.client_values(), {})

    def test_rules_on_client_fields(self):
        hxclients.apply('fields_set', {'id': self.acme, 'values': {'tier': 'Gold'}}, ME)
        gid = hxgroups.apply('group_save', {'name': 'Gold clients', 'kind': 'dynamic',
                                            'rules': {'match': 'all', 'conditions': [{'field': 'client_field:tier', 'op': 'is', 'value': 'gold'}]}}, ME)['id']
        self.assertEqual(hxgroups.resolve(gid), ['FS01', 'FS02'])
        hxclients.apply('assign', {'hosts': ['DC01'], 'client': self.acme}, ME)   # moving a device moves its membership
        self.assertEqual(hxgroups.resolve(gid), ['DC01', 'FS01', 'FS02'])
        empty = hxgroups.apply('group_save', {'name': 'No tier', 'kind': 'dynamic',
                                              'rules': {'match': 'all', 'conditions': [{'field': 'client_field:tier', 'op': 'empty'}]}}, ME)['id']
        self.assertEqual(hxgroups.resolve(empty), ['WEB01'])
        # A client field is not a device field in a rule, and a field a rule uses cannot be deleted.
        with self.assertRaises(hxgroups.Error):
            hxgroups.preview({'match': 'all', 'conditions': [{'field': 'field:tier', 'op': 'empty'}]})
        with self.assertRaises(hxgroups.Error):
            hxgroups.preview({'match': 'all', 'conditions': [{'field': 'client_field:owner', 'op': 'empty'}]})
        with self.assertRaises(hxgroups.Error):
            hxgroups.apply('field_delete', {'key': 'tier'}, ME)

    def test_old_database_is_upgraded(self):
        old = self.dir / 'old.sqlite3'
        c = sqlite3.connect(old)
        c.executescript("CREATE TABLE fields(key TEXT PRIMARY KEY, label TEXT NOT NULL, type TEXT NOT NULL, choices TEXT, "
                        "position INTEGER NOT NULL DEFAULT 0, created REAL, actor TEXT);"
                        "INSERT INTO fields VALUES('site', 'Site', 'text', NULL, 1, 0, 'x');")
        c.close()
        old.chmod(0o444)
        with mock.patch.object(hxgroups, 'DB', old):
            if not __import__('os').access(old, __import__('os').W_OK):   # a service that only reads it still works
                self.assertEqual(hxgroups.snapshot()['fields'][0]['scope'], 'device')
            old.chmod(0o644)
            hxgroups.apply('field_save', {'key': 'tier', 'label': 'Tier', 'type': 'text', 'scope': 'client'}, ME)
            s = hxgroups.snapshot()
            self.assertEqual(([f['key'] for f in s['fields']], [f['key'] for f in s['client_fields']]), (['site'], ['tier']))


class Scripts(Base):
    def test_reads_only_mentioned_fields(self):
        hxgroups.apply('values_set', {'host': 'FS01', 'values': {'owner': "O'Brien", 'rack': '12'}}, ME)
        hxclients.apply('fields_set', {'id': self.acme, 'values': {'tier': 'Gold'}}, ME)
        body = 'echo "$HX_FIELD_owner $HX_CLIENT_FIELD_tier $HX_FIELD_missing $HX_CLIENT_NAME"'
        self.assertEqual(hxfields.variables('FS01', body),
                         {'HX_FIELD_owner': "O'Brien", 'HX_CLIENT_FIELD_tier': 'Gold', 'HX_FIELD_missing': '', 'HX_CLIENT_NAME': 'Acme'})
        self.assertEqual(hxfields.variables('FS01', 'echo hello'), {})
        self.assertEqual(hxfields.variables('WEB01', 'echo $HX_CLIENT_NAME'), {'HX_CLIENT_NAME': 'Default'})

    def test_values_are_data_in_bash(self):
        values = {'HX_FIELD_owner': "a'; touch /tmp/x; echo '$(id)"}
        out = subprocess.run(['bash', '-c', hxfields.prepare('bash', 'printf %s "$HX_FIELD_owner"', values)], capture_output=True, text=True)
        self.assertEqual(out.stdout, values['HX_FIELD_owner'])

    def test_powershell_keeps_param_first(self):
        body = 'param([string]$Name = "x")\r\nWrite-Output $env:HX_FIELD_owner'
        out = hxfields.prepare('powershell', body, {'HX_FIELD_owner': 'Ann'})
        self.assertTrue(out.startswith("$env:HX_FIELD_owner = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('QW5u'))"))
        self.assertIn('& {\r\nparam(', out)

    def test_writes(self):
        out = b'working\r\nHX_FIELD owner = Ann Example\nHX_FIELD rack=3\nHX_FIELD backup_ok=yes\nHX_FIELD nope=1\nHX_RESULT x=1\n'
        w = hxfields.writes_of(out)
        self.assertEqual(w, {'owner': 'Ann Example', 'rack': '3', 'backup_ok': 'yes', 'nope': '1'})
        r = hxfields.save('FS01', w, 'Script Owner check on FS01 (ann)')
        self.assertEqual(r['owner'], 'saved')
        self.assertEqual(r['backup_ok'], 'saved')
        self.assertIn('cannot be written by scripts', r['rack'])    # not marked "Scripts may write"
        self.assertTrue(r['nope'].startswith('refused'))
        v = hxgroups.values_for('FS01')
        self.assertEqual(v['device'], {'owner': 'Ann Example'})
        self.assertEqual(v['client'], {'backup_ok': 'yes'})            # the device's client
        self.assertIn('Script Owner check', hxgroups.snapshot()['changes'][0]['actor'])
        self.assertIn('cleared', hxfields.save('FS01', {'owner': ''}, 'x').values())
        self.assertIn('must be yes or no', hxfields.save('FS01', {'backup_ok': 'maybe'}, 'x')['backup_ok'])

    def test_script_library_wires_fields_in(self):
        src = (ROOT / 'src' / 'remote' / 'script_library.py').read_text()
        self.assertIn('hxfields.prepare(shell, body, fields)', src)
        self.assertIn("if result['state'] == 'success':", src)
        unit = (ROOT / 'packaging' / 'systemd' / 'hxremote-native.service').read_text()
        self.assertIn('/var/lib/hyperx-rmm/groups', unit)


class ReportAndApi(Base):
    def test_report(self):
        hxgroups.apply('values_set', {'host': 'FS01', 'values': {'owner': '=cmd', 'rack': '4'}}, ME)
        hxclients.apply('fields_set', {'id': self.acme, 'values': {'tier': 'Gold'}}, ME)
        with mock.patch.object(hxreports, 'OPS', self.dir), mock.patch.object(hxreports, 'DB', self.dir / 'reports.sqlite3'):
            r = hxreports.build(['fields'], group='client:%d' % self.acme)
            s = r['sections'][0]
            self.assertEqual([x[0] for x in s['tables'][0]['rows']], ['FS01', 'FS02'])
            self.assertEqual(s['tables'][1]['rows'], [['Acme', 'Gold', '']])
            header, rows = s['csv']
            self.assertEqual(header, ['device', 'platform', 'client', 'site', 'field.owner', 'field.rack', 'client_field.tier', 'client_field.backup_ok'])
            self.assertEqual(rows[0], ['FS01', 'windows', 'Acme', '', '=cmd', '4', 'Gold', ''])
            text = next(b for n, _, b in hxreports.files(r, ['csv']) if n.endswith('.csv')).decode('utf-8-sig')
            self.assertIn("'=cmd", text)    # formulas escaped
            self.assertTrue(hxreports.pdf(hxreports.build(['fields'])).startswith(b'%PDF'))

    def test_api_device_rows_carry_the_client(self):
        import hxapi_server
        hxclients.apply('fields_set', {'id': self.acme, 'values': {'tier': 'Gold'}}, ME)
        per, _ = hxapi_server.groups_view([{'name': n} for n in ('FS01', 'WEB01')])
        row = hxapi_server.device_row({'name': 'FS01'}, per, {})
        self.assertEqual(row['client'], {'id': self.acme, 'name': 'Acme', 'fields': {'tier': 'Gold'}})
        self.assertEqual(hxapi_server.device_row({'name': 'WEB01'}, per, {})['client']['name'], 'Default')


if __name__ == '__main__':
    unittest.main()
