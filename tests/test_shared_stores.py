"""Shared stores (src/common/hxshared.py): a SQLite database in a group-shared folder stays writable by the group.

SQLite creates a database 0644 minus the umask, so with umask 0007 the file came out 0640. In the automation folder
root's engine creates it first; the dashboard could then not acknowledge an incident or save a workflow ("Incident
store unavailable").
"""
import os, pathlib, re, stat, tempfile, unittest
from unittest import mock
from helpers import ROOT
import hxshared

STORES = ('hxautomation', 'hxpsa', 'hxgroups', 'hxportal', 'hxitdocs', 'hxdocs', 'hxreports', 'hxhelp', 'hxlifecycle')


class GroupWritable(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())

    def mode(self, p):
        return stat.S_IMODE(os.stat(p).st_mode)

    def test_new_database_is_group_writable(self):
        import hxautomation
        db = self.dir / 'automation.sqlite3'
        old = os.umask(0o022)
        try:
            with mock.patch.object(hxautomation, 'DB', db):
                with hxautomation.db(write=True) as c:
                    c.execute("INSERT INTO state VALUES('k','v')")
        finally:
            os.umask(old)
        self.assertEqual(self.mode(db) & 0o060, 0o060)
        self.assertEqual(self.mode(db) & 0o007, 0)

    def test_existing_0640_database_is_repaired(self):
        db = self.dir / 'x.sqlite3'
        db.write_bytes(b'')
        os.chmod(db, 0o640)
        hxshared.group_writable(db)
        self.assertEqual(self.mode(db), 0o660)

    def test_missing_file_or_foreign_owner_is_left_alone(self):
        hxshared.group_writable(self.dir / 'missing.sqlite3')   # no exception
        db = self.dir / 'y.sqlite3'
        db.write_bytes(b'')
        os.chmod(db, 0o640)
        with mock.patch('os.geteuid', return_value=os.geteuid() + 1):
            hxshared.group_writable(db)
        self.assertEqual(self.mode(db), 0o640)

    def test_every_shared_store_uses_it(self):
        for name in STORES:
            src = (ROOT / 'src/common' / (name + '.py')).read_text()
            self.assertRegex(src, r'sqlite3\.connect\(DB, timeout=\d+, isolation_level=None\)\n\s+hxshared\.group_writable\(DB\)', name)


class InstallerRepair(unittest.TestCase):
    def test_upgrade_repairs_databases_in_shared_folders(self):
        import sys
        sys.path.insert(0, str(ROOT / 'installer'))
        import provision
        d = pathlib.Path(tempfile.mkdtemp())
        (d / 'sub').mkdir()
        for name in ('automation.sqlite3', 'sub/lifecycle.sqlite3', 'notes.txt'):
            (d / name).write_bytes(b'')
            os.chmod(d / name, 0o640)
        provision.share_databases(d, os.getegid())
        self.assertEqual(stat.S_IMODE(os.stat(d / 'automation.sqlite3').st_mode), 0o660)
        self.assertEqual(stat.S_IMODE(os.stat(d / 'sub/lifecycle.sqlite3').st_mode), 0o660)
        self.assertEqual(stat.S_IMODE(os.stat(d / 'notes.txt').st_mode), 0o640)   # only databases

    def test_ensure_dirs_repairs_shared_folders(self):
        src = (ROOT / 'installer/provision.py').read_text()
        self.assertIn('if mode == 0o2770:\n            share_databases(path,', src)


class JournalNamesTheReason(unittest.TestCase):
    def test_store_errors_are_logged(self):
        src = (ROOT / 'src/ops/ops4.py').read_text()
        self.assertNotRegex(src, r"except Exception: self\.lifecycle_reply\(\{'error':'[^']*see the hyperx-rmm-ops journal")
        self.assertIn('traceback.format_exc()', src)
        self.assertIn("self.store_failed('Incident store unavailable')", src)


if __name__ == '__main__':
    unittest.main()
