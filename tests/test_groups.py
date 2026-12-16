"""Device groups, tags and custom fields (src/common/hxgroups.py) and their dashboard wiring."""
import contextlib, io, json, pathlib, re, tempfile, unittest
from helpers import ROOT
import hxgroups

FLEET = {'schema': 1, 'agents': [
    {'name': 'DC01', 'kind': 'windows', 'os': 'Windows Server 2022', 'os_detail': 'Windows Server 2022 Standard (build 20348)'},
    {'name': 'DC02', 'kind': 'windows', 'os': 'Windows Server 2019', 'os_detail': 'Windows Server 2019 Standard'},
    {'name': 'FS01', 'kind': 'windows', 'os': 'Windows Server 2022', 'os_detail': ''},
    {'name': 'WS-101', 'kind': 'windows', 'os': 'Windows 11', 'os_detail': 'Windows 11 Pro 23H2'},
    {'name': 'WEB01', 'kind': 'linux', 'os': 'Debian 13', 'os_detail': 'Debian GNU/Linux 13 (trixie)'},
    {'name': 'PVE01', 'kind': 'linux', 'os': 'Proxmox VE 9.1', 'os_detail': 'Proxmox VE 9.1.2 on Debian GNU/Linux 13'},
    {'name': 'bad name', 'kind': 'linux'},
]}
ME = 'admin @ 192.0.2.10'


class Store(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        hxgroups.DB = self.dir / 'groups.sqlite3'
        hxgroups.FLEET = self.dir / 'agent-fleet.json'
        hxgroups.FLEET.write_text(json.dumps(FLEET))

    def dyn(self, name, *conds, match='all'):
        return hxgroups.apply('group_save', {'name': name, 'kind': 'dynamic',
                                             'rules': {'match': match, 'conditions': [dict(zip(('field', 'op', 'value'), c)) for c in conds]}}, ME)['id']

    def test_empty_store_reads_without_a_file(self):
        s = hxgroups.snapshot()
        self.assertEqual(s['groups'], [])
        self.assertEqual(len(s['known']), 6)       # the invalid name is skipped
        self.assertFalse(hxgroups.DB.exists())

    def test_static_group(self):
        gid = hxgroups.apply('group_save', {'name': 'File servers', 'kind': 'static', 'members': ['FS01', 'DC01', 'OLD01']}, ME)['id']
        self.assertEqual(hxgroups.resolve(gid), ['DC01', 'FS01'])          # OLD01 left the fleet
        self.assertEqual(hxgroups.resolve('file  servers'), ['DC01', 'FS01'])  # name, case and spaces ignored
        g = hxgroups.snapshot()['groups'][0]
        self.assertEqual(g['missing'], ['OLD01'])
        hxgroups.apply('group_remove', {'id': gid, 'hosts': ['DC01']}, ME)
        hxgroups.apply('group_add', {'id': gid, 'hosts': ['WEB01']}, ME)
        self.assertEqual(hxgroups.resolve(gid), ['FS01', 'WEB01'])
        self.assertEqual([g['name'] for g in hxgroups.groups_of('WEB01')], ['File servers'])

    def test_dynamic_rules(self):
        servers = self.dyn('Windows servers', ('platform', 'is', 'windows'), ('os', 'contains', 'server'))
        self.assertEqual(hxgroups.resolve(servers), ['DC01', 'DC02', 'FS01'])
        dcs = self.dyn('DCs', ('name', 'matches', 'dc0?'))
        self.assertEqual(hxgroups.resolve(dcs), ['DC01', 'DC02'])
        exact = self.dyn('2022', ('os', 'is', 'windows server 2022'))
        self.assertEqual(hxgroups.resolve(exact), ['DC01', 'FS01'])
        either = self.dyn('Linux or 11', ('platform', 'is', 'linux'), ('os', 'contains', 'Windows 11'), match='any')
        self.assertEqual(hxgroups.resolve(either), ['PVE01', 'WEB01', 'WS-101'])
        detail = self.dyn('Trixie', ('os', 'contains', 'trixie'))
        self.assertEqual(hxgroups.resolve(detail), ['WEB01'])
        notdc = self.dyn('Not DCs', ('name', 'not_matches', 'DC*'), ('platform', 'is_not', 'linux'))
        self.assertEqual(hxgroups.resolve(notdc), ['FS01', 'WS-101'])

    def test_tags_and_tag_rules(self):
        hxgroups.apply('tag_save', {'name': 'Production', 'color': 'red'}, ME)
        hxgroups.apply('tag_add', {'hosts': ['WEB01', 'DC01'], 'tag': 'production'}, ME)   # existing tag, any case
        hxgroups.apply('tag_add', {'hosts': ['FS01'], 'tag': 'Backup: nightly'}, ME)       # created on first use
        prod = self.dyn('Prod', ('tag', 'has', 'Production'))
        notprod = self.dyn('Not prod', ('tag', 'lacks', 'production'), ('platform', 'is', 'linux'))
        self.assertEqual(hxgroups.resolve(prod), ['DC01', 'WEB01'])
        self.assertEqual(hxgroups.resolve(notprod), ['PVE01'])
        s = hxgroups.snapshot()
        self.assertEqual({t['name']: t['count'] for t in s['tags']}, {'Backup: nightly': 1, 'Production': 2})
        self.assertEqual(s['devices']['DC01']['tags'], ['Production'])
        # Renaming a tag keeps devices and rules; deleting one a rule uses is refused.
        hxgroups.apply('tag_save', {'old': 'Production', 'name': 'Prod', 'color': 'amber'}, ME)
        self.assertEqual(hxgroups.resolve(prod), ['DC01', 'WEB01'])
        with self.assertRaises(hxgroups.Error):
            hxgroups.apply('tag_delete', {'name': 'Prod'}, ME)
        hxgroups.apply('group_delete', {'id': prod}, ME)
        hxgroups.apply('group_delete', {'id': notprod}, ME)
        hxgroups.apply('tag_delete', {'name': 'Prod'}, ME)
        self.assertNotIn('DC01', hxgroups.snapshot()['devices'])

    def test_custom_fields(self):
        hxgroups.apply('field_save', {'key': 'site', 'label': 'Site', 'type': 'choice', 'choices': ['Main office', 'Branch']}, ME)
        hxgroups.apply('field_save', {'key': 'rack_unit', 'label': 'Rack unit', 'type': 'number'}, ME)
        hxgroups.apply('field_save', {'key': 'warranty', 'label': 'Warranty ends', 'type': 'date'}, ME)
        hxgroups.apply('values_set', {'host': 'FS01', 'values': {'site': 'Branch', 'rack_unit': '12', 'warranty': '2027-03-31'}}, ME)
        hxgroups.apply('values_set', {'host': 'DC01', 'values': {'site': 'Main office', 'rack_unit': 4}}, ME)
        for bad in ({'site': 'Elsewhere'}, {'rack_unit': 'high'}, {'warranty': '31/03/2027'}, {'nope': 'x'}):
            with self.assertRaises(hxgroups.Error):
                hxgroups.apply('values_set', {'host': 'FS01', 'values': bad}, ME)
        branch = self.dyn('Branch', ('field:site', 'is', 'branch'))
        high = self.dyn('High', ('field:rack_unit', 'gt', '10'))
        blank = self.dyn('No site', ('field:site', 'empty', ''), ('platform', 'is', 'windows'))
        self.assertEqual(hxgroups.resolve(branch), ['FS01'])
        self.assertEqual(hxgroups.resolve(high), ['FS01'])
        self.assertEqual(hxgroups.resolve(blank), ['DC02', 'WS-101'])
        # Clearing a value; a field used by a rule cannot be deleted; type changes are refused.
        hxgroups.apply('values_set', {'host': 'FS01', 'values': {'warranty': ''}}, ME)
        self.assertNotIn('warranty', hxgroups.snapshot()['devices']['FS01']['fields'])
        with self.assertRaises(hxgroups.Error):
            hxgroups.apply('field_delete', {'key': 'site'}, ME)
        with self.assertRaises(hxgroups.Error):
            hxgroups.apply('field_save', {'key': 'site', 'label': 'Site', 'type': 'text'}, ME)
        # Dropping a choice clears values that used it.
        hxgroups.apply('field_save', {'key': 'site', 'label': 'Site', 'type': 'choice', 'choices': ['Main office']}, ME)
        self.assertNotIn('site', hxgroups.snapshot()['devices']['FS01']['fields'])
        hxgroups.apply('field_delete', {'key': 'warranty'}, ME)
        self.assertEqual([f['key'] for f in hxgroups.snapshot()['fields']], ['site', 'rack_unit'])

    def test_validation(self):
        bad = [
            ('group_save', {'name': '', 'kind': 'static'}),
            ('group_save', {'name': 'x', 'kind': 'smart'}),
            ('group_save', {'name': 'x', 'kind': 'static', 'members': ['lower']}),
            ('group_save', {'name': 'x', 'kind': 'dynamic', 'rules': {'match': 'all', 'conditions': []}}),
            ('group_save', {'name': 'x', 'kind': 'dynamic', 'rules': {'conditions': [{'field': 'os', 'op': 'matches', 'value': 'x'}]}}),
            ('group_save', {'name': 'x', 'kind': 'dynamic', 'rules': {'conditions': [{'field': 'platform', 'op': 'is', 'value': 'mac'}]}}),
            ('group_save', {'name': 'x', 'kind': 'dynamic', 'rules': {'conditions': [{'field': 'field:none', 'op': 'is', 'value': 'x'}]}}),
            ('tag_save', {'name': 'bad/tag'}),
            ('tag_save', {'name': 'ok', 'color': 'pink'}),
            ('field_save', {'key': 'Bad Key', 'label': 'x', 'type': 'text'}),
            ('field_save', {'key': 'k', 'label': 'x', 'type': 'choice', 'choices': []}),
            ('group_add', {'id': 99, 'hosts': ['FS01']}),
            ('nonsense', {}),
        ]
        for action, d in bad:
            with self.assertRaises(hxgroups.Error, msg=action + ' ' + json.dumps(d)):
                hxgroups.apply(action, d, ME)
        hxgroups.apply('group_save', {'name': 'Dup', 'kind': 'static'}, ME)
        with self.assertRaises(hxgroups.Error):
            hxgroups.apply('group_save', {'name': 'dup', 'kind': 'static'}, ME)
        dyn = self.dyn('Dyn', ('platform', 'is', 'linux'))
        with self.assertRaises(hxgroups.Error):   # dynamic groups take no hand-picked devices
            hxgroups.apply('group_add', {'id': dyn, 'hosts': ['FS01']}, ME)
        with self.assertRaises(hxgroups.Error):
            hxgroups.resolve('Missing group')

    def test_preview_and_changes(self):
        self.assertEqual(hxgroups.preview({'match': 'all', 'conditions': [{'field': 'name', 'op': 'matches', 'value': 'WEB*'}]}), ['WEB01'])
        hxgroups.apply('tag_save', {'name': 'Lab', 'color': 'green'}, ME)
        ch = hxgroups.snapshot()['changes']
        self.assertEqual(ch[0]['actor'], ME)
        self.assertIn('Lab', ch[0]['summary'])

    def test_device_forget(self):
        gid = hxgroups.apply('group_save', {'name': 'S', 'kind': 'static', 'members': ['FS01']}, ME)['id']
        hxgroups.apply('tag_add', {'hosts': ['FS01'], 'tag': 'x'}, ME)
        hxgroups.apply('device_forget', {'host': 'FS01'}, ME)
        self.assertEqual(hxgroups.resolve(gid), [])
        self.assertNotIn('FS01', hxgroups.snapshot()['devices'])

    def test_cli(self):
        gid = hxgroups.apply('group_save', {'name': 'Web', 'kind': 'static', 'members': ['WEB01']}, ME)['id']
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(hxgroups.main(['members', str(gid)]), 0)
            self.assertEqual(hxgroups.main(['members', 'nope']), 1)
            self.assertEqual(hxgroups.main(['list']), 0)
            self.assertEqual(hxgroups.main(['device', 'web01']), 0)
        self.assertIn('WEB01', out.getvalue())
        self.assertIn('Groups:  Web', out.getvalue())


class Wiring(unittest.TestCase):
    def test_dashboard_serves_and_loads_the_files(self):
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        index = (ROOT / 'src/ops/web/index.html').read_text()
        for f in ('groups.js', 'groups.css'):
            self.assertIn("FILES['/%s']" % f, ops)
            self.assertTrue((ROOT / 'src/ops/web' / f).is_file())
            self.assertRegex(index, r'/%s\?v=' % re.escape(f))
        self.assertIn('data-tab="groups"', index)
        self.assertIn('<section id="groups"', index)
        # A merge must never leave conflict markers in the pages.
        for f in (ROOT / 'src/ops/web').glob('*.*'):
            if f.suffix in ('.html', '.js', '.css'):
                self.assertNotRegex(f.read_text(), r'(?m)^(<<<<<<<|=======$|>>>>>>>)', f.name)

    def test_changes_only_by_administrators(self):
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        post = ops[ops.index('    def do_POST(self):'):ops.index('    def do_GET(self):')]
        # The permission check (HX RMM ROLES: Read-only and roles without Device groups are refused) comes before any
        # route, including /api/groups.
        self.assertLess(post.index('hxrbac.gate(actor'), post.index("'/api/groups'"))
        self.assertIn("X-HX-Groups", ops)

    def test_dashboard_may_write_the_store(self):
        unit = (ROOT / 'packaging/systemd/hyperx-rmm-ops.service').read_text()
        self.assertIn('hxops-groups', unit)
        self.assertIn('ReadWritePaths=/var/lib/hyperx-rmm/groups', unit)
        import provision
        self.assertIn('hxops-groups', provision.GROUPS)
        self.assertEqual(provision.DIRS[provision.VAR / 'groups'], ('root', 'hxops-groups', 0o2770))


if __name__ == '__main__':
    unittest.main()
