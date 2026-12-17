"""HX SECURITY REVIEW 1.5.0: fixes from the security review of the 1.5.0 feature wave.

  * auto-fix playbooks (scripts and service restarts with no other check) are Administrator only: saving one,
    turning auto-fix on and approving a playbook run
  * file restore never writes through a link another account controls (tests in test_file_backup.py)
"""
import os, pathlib, sqlite3, tempfile, unittest
from unittest import mock
import helpers  # noqa: F401
import hxrbac, hxautomation  # noqa: E402


class AutoFixIsAdministratorOnly(unittest.TestCase):
    def setUp(self):
        d = pathlib.Path(tempfile.mkdtemp())
        p = mock.patch.object(hxautomation, 'DB', d / 'automation.sqlite3'); p.start(); self.addCleanup(p.stop)
        with hxautomation.db(True) as c:
            for i, kind in enumerate(('script', 'playbook')):
                cols = [r[1] for r in c.execute('PRAGMA table_info(approvals)')]
                row = {k: None for k in cols}
                row.update(id='%016x' % (i + 1), kind=kind, state='pending')
                for k in cols:
                    if row[k] is None:
                        row[k] = 0 if k in ('created', 'expires', 'decided') else ''
                c.execute('INSERT INTO approvals(%s) VALUES(%s)' % (','.join(cols), ','.join('?' * len(cols))), [row[k] for k in cols])

    def test_classify(self):
        C = lambda body: hxrbac.classify('ops', '/api/automation', body)
        self.assertEqual(C({'action': 'playbook_save', 'playbook': {}}), ('admin', []))
        self.assertEqual(C({'action': 'autofix_switch', 'enabled': True}), ('admin', []))
        self.assertEqual(C({'action': 'approval_approve', 'id': '%016x' % 2}), ('admin', []))      # a playbook run
        self.assertEqual(C({'action': 'approval_approve', 'id': '%016x' % 1}), ('settings', []))   # a script request
        self.assertEqual(C({'action': 'approval_approve', 'id': 'nope'}), ('admin', []))            # unknown: fail closed
        self.assertEqual(C({'action': 'workflow_save'}), ('settings', []))
        self.assertEqual(hxautomation.approval_kind('%016x' % 2), 'playbook')

    def test_settings_role_is_refused(self):
        roles = {'roles': {'c00000001': {'name': 'Ops', 'permissions': ['settings'], 'groups': None, 'approval': []}}}
        s = {'user': 'ops', 'role': 'custom', 'role_id': 'c00000001'}
        with mock.patch.object(hxrbac, 'load', return_value=roles):
            self.assertIsNotNone(hxrbac.gate(s, 'ops', '/api/automation', {'action': 'playbook_save'}))
            self.assertIsNone(hxrbac.gate(s, 'ops', '/api/automation', {'action': 'workflow_save'}))


if __name__ == '__main__':
    unittest.main()
