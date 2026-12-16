"""Settings -> Warnings & thresholds (hxalerts) and each VM's expected replication interval."""
import json, os, pathlib, stat, sys, tempfile, unittest
from helpers import ROOT

sys.path.insert(0, str(ROOT / 'src' / 'ops'))
import hxalerts as A
import compliance, native

NOW = 1_800_000_000


class Settings(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(); self.path = pathlib.Path(self.dir.name) / 'alerts.json'

    def tearDown(self):
        self.dir.cleanup()

    def test_missing_or_damaged_file_gives_the_old_defaults(self):
        d = A.load(self.path)
        self.assertEqual(A.seconds('replication.stale', d), 2700)
        self.assertEqual(A.seconds('replication.template_stale', d), 172800)
        self.assertEqual((A.value('cert.expiring', d), A.value('cert.expiring_soon', d)), (30, 7))
        self.assertEqual((A.value('backup.aging', d), A.value('backup.overdue', d)), (26, 48))
        self.assertEqual(A.tiered(76, 'resource.cpu_warning', 'resource.cpu_critical', d), 'warning')
        self.assertEqual(A.tiered(79, 'resource.memory_warning', 'resource.memory_critical', d), 'healthy')
        self.assertEqual(A.tiered(None, 'resource.disk_warning', 'resource.disk_critical', d), 'unknown')
        self.path.write_text('{not json')
        self.assertEqual(A.load(self.path), A.defaults())

    def test_apply_saves_world_readable_and_validates(self):
        A.apply({'rules': {'patch.pending': {'severity': 'off'}, 'backup.aging': {'value': 30}}}, self.path)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o644)
        d = A.load(self.path)
        self.assertEqual(A.level('patch.pending', d), 'healthy')
        self.assertEqual(A.value('backup.aging', d), 30)
        for bad in ({'rules': {'nope': {'severity': 'off'}}}, {'rules': {'patch.pending': {'severity': 'info'}}},
                    {'rules': {'backup.aging': {'value': 99}}},              # above backup.overdue (48)
                    {'rules': {'resource.cpu_warning': {'value': 101}}}, {'rules': {'cert.expiring': {'value': 1.5}}},
                    {'vm': {'vmid': '12', 'hours': 24}}, {'vm': {'vmid': '105', 'hours': -1}},
                    {'vm': {'vmid': '105', 'hours': 24, 'note': 'x' * 81}}):
            with self.assertRaises(ValueError, msg=bad):
                A.apply(bad, self.path)
        self.assertEqual(A.value('backup.aging', A.load(self.path)), 30)   # a refused change keeps the file

    def test_reset_keeps_vm_intervals(self):
        A.apply({'rules': {'patch.reboot': {'severity': 'critical'}}, 'vm': {'vmid': '105', 'hours': 744, 'note': 'Monthly'}}, self.path)
        d = A.apply({'reset': True}, self.path)
        self.assertEqual(d['rules']['patch.reboot']['severity'], 'warning')
        self.assertEqual(d['replication_vms'], {'105': {'hours': 744, 'note': 'Monthly'}})
        d = A.apply({'vm': {'vmid': '105', 'hours': None}}, self.path)
        self.assertEqual(d['replication_vms'], {})

    def test_unknown_rules_from_a_newer_release_are_ignored(self):
        self.path.write_text(json.dumps({'schema': 1, 'rules': {'future.rule': {'severity': 'off'}, 'cert.expired': {'severity': 'warning'}}}))
        self.assertEqual(A.severity('cert.expired', A.load(self.path)), 'warning')

    def test_public_has_a_catalog_entry_for_every_rule(self):
        p = A.public(A.defaults())
        self.assertEqual([c['key'] for c in p['catalog']], [r[0] for r in A.RULES])
        self.assertEqual(p['severities'], ['critical', 'warning', 'off'])
        self.assertEqual(set(p['rules']), set(A.BY_KEY))


def job(vmid, age, template=0, **extra):
    guests = [dict(vmid=int(vmid), type='qemu', node='PVE01', name='VM%s' % vmid, template=template)]
    rows = [('PVE01', [dict(dict(id='%s-0' % vmid, target='PVE02', last_sync=NOW - age if age is not None else 0, fail_count=0, schedule='*/15'), **extra)])]
    return guests, rows


class Replication(unittest.TestCase):
    def setUp(self):
        self.nodes = native.NODES; native.NODES = ('PVE01', 'PVE02')

    def tearDown(self):
        native.NODES = self.nodes

    def run_one(self, vmid, age, policy, template=0, **extra):
        guests, rows = job(vmid, age, template, **extra)
        return native.replication(rows, guests, [], {}, NOW, policy)[0]

    def test_default_interval_and_templates(self):
        d = A.defaults()
        self.assertEqual(self.run_one(101, 600, d)['level'], 'healthy')
        r = self.run_one(101, 3600, d)
        self.assertEqual((r['level'], r['expected_seconds'], r['expected_source']), ('warning', 2700, 'default'))
        r = self.run_one(9000, 30 * 3600, d, template=1)
        self.assertEqual((r['level'], r['expected_source']), ('healthy', 'template'))

    def test_vm_replicated_monthly_does_not_warn(self):
        d = A.normalize({'replication_vms': {'105': {'hours': 744, 'note': 'Replicated monthly'}}})
        r = self.run_one(105, 20 * 86400, d)
        self.assertEqual((r['level'], r['expected_seconds'], r['note']), ('healthy', 744 * 3600, 'Replicated monthly'))
        self.assertEqual(self.run_one(105, 32 * 86400, d)['level'], 'warning')

    def test_never_warn_still_alerts_on_failure(self):
        d = A.normalize({'replication_vms': {'9000': {'hours': 0, 'note': 'Template'}}})
        r = self.run_one(9000, 400 * 86400, d)
        self.assertEqual((r['level'], r['expected_seconds'], r['expected_source']), ('healthy', None, 'vm'))
        self.assertEqual(self.run_one(9000, None, d)['level'], 'healthy')
        self.assertEqual(self.run_one(9000, 60, d, fail_count=3)['level'], 'critical')

    def test_severity_settings(self):
        d = A.normalize({'rules': {'replication.stale': {'severity': 'critical', 'value': 120}, 'replication.failed': {'severity': 'warning'}}})
        self.assertEqual(self.run_one(101, 3600, d)['level'], 'healthy')        # within 120 minutes
        self.assertEqual(self.run_one(101, 3 * 3600, d)['level'], 'critical')
        self.assertEqual(self.run_one(101, 60, d, fail_count=1)['level'], 'warning')


class Compliance(unittest.TestCase):
    def test_certificate_thresholds(self):
        d = A.normalize({'rules': {'cert.expiring': {'value': 14}, 'cert.expiring_soon': {'severity': 'warning', 'value': 3}}})
        lv = lambda days: compliance.cert_row('x', NOW + days * 86400 + 60, NOW, 's', d)['level']
        self.assertEqual((lv(20), lv(14), lv(3)), ('healthy', 'warning', 'warning'))
        off = A.normalize({'rules': {'cert.expiring': {'severity': 'off'}, 'cert.expiring_soon': {'severity': 'off'}}})
        self.assertEqual(compliance.cert_row('x', NOW + 86400 + 60, NOW, 's', off)['level'], 'healthy')
        self.assertEqual(compliance.cert_row('x', NOW - 1, NOW, 's', off)['level'], 'critical')

    def test_backup_thresholds(self):
        guests = [dict(vmid=101, type='qemu', node='PVE01', name='FS01')]
        snaps = [dict(volid='pbs:backup/vm/101/1', ctime=NOW - 30 * 3600, size=10, storage='pbs')]
        row = lambda d: compliance.backup_rows(set(), guests, snaps, [], True, NOW, d)[0]['level']
        self.assertEqual(row(A.defaults()), 'warning')
        self.assertEqual(row(A.normalize({'rules': {'backup.aging': {'value': 36}}})), 'healthy')
        self.assertEqual(row(A.normalize({'rules': {'backup.aging': {'severity': 'off'}}})), 'healthy')
        none = compliance.backup_rows(set(), guests, [], [], True, NOW, A.normalize({'rules': {'backup.missing': {'severity': 'critical'}}}))[0]
        self.assertEqual(none['level'], 'critical')


class Wiring(unittest.TestCase):
    def test_pages_and_routes(self):
        index = (ROOT / 'src/ops/web/index.html').read_text()
        self.assertIn('/alerts.js?v=', index)
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        self.assertIn("FILES['/alerts.js']", ops); self.assertIn("u.path=='/api/alerts'", ops)
        uc = (ROOT / 'src/update-center/update_center.py').read_text()
        self.assertIn("'/updates/api/alerts'", uc)
        js = (ROOT / 'src/ops/web/alerts.js').read_text()
        # Read-only users: change controls are marked for the read-only view and the inputs are disabled.
        self.assertIn("'data-hx-change'", js); self.assertIn('/auth/api/me', js)


if __name__ == '__main__':
    unittest.main()
