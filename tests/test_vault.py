"""Secrets vault (src/common/hxvault.py): encrypted values, audited reads, values handed to scripts, backup check."""
import contextlib, io, pathlib, secrets, sqlite3, tempfile, unittest
from helpers import ROOT
import hxvault

ME = 'admin @ 192.0.2.10'


class Vault(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        hxvault.KEY = self.dir / 'vault.key'
        hxvault.DB = self.dir / 'vault' / 'vault.sqlite3'
        hxvault.KEY.write_text(secrets.token_hex(32) + '\n')
        self.reads = []

    def audit(self, actor, client, name, detail):
        self.reads.append((actor, client, name, detail))
        return True

    def release(self, *names, audit=None):
        return hxvault.release(list(names), ME, '192.0.2.10', 'FS01', 'Rotate logs', 'abcd', audit=audit or self.audit)

    def test_values_are_encrypted_and_never_listed(self):
        hxvault.put('DB_PASSWORD', "pa'ss wörd", 'SQL service account', ME)
        raw = hxvault.DB.read_bytes()
        self.assertNotIn("pa'ss".encode(), raw)
        self.assertNotIn('wörd'.encode(), raw)
        row = hxvault.listing()[0]
        self.assertEqual((row['name'], row['description'], row['uses']), ('DB_PASSWORD', 'SQL service account', 0))
        self.assertFalse(set(row) & {'value', 'ct', 'salt', 'mac', 'secret'})
        self.assertEqual(self.release('DB_PASSWORD'), {'DB_PASSWORD': "pa'ss wörd"})

    def test_every_read_is_audited_first(self):
        hxvault.put('A_KEY', 'one', '', ME)
        hxvault.put('B_KEY', 'two', '', ME)
        self.release('A_KEY', 'B_KEY')
        self.assertEqual([r[2] for r in self.reads], ['A_KEY', 'B_KEY'])
        self.assertEqual(self.reads[0][3], {'device': 'FS01', 'script': 'Rotate logs', 'run': 'abcd'})
        self.assertEqual({r['name']: r['uses'] for r in hxvault.listing()}, {'A_KEY': 1, 'B_KEY': 1})
        # The audit log does not confirm: nothing is released.
        with self.assertRaisesRegex(hxvault.Error, 'audit log'):
            self.release('A_KEY', audit=lambda *a: False)

    def test_unknown_secret_and_bad_names(self):
        with self.assertRaisesRegex(hxvault.Error, 'HX_SECRET_NOPE'):
            self.release('NOPE')
        for n in ('lower', '1ABC', 'A-B', '', 'A' * 49):
            with self.assertRaises(hxvault.Error):
                hxvault.put(n, 'x', '', ME)
        with self.assertRaises(hxvault.Error):
            hxvault.put('NEW', None, 'no value', ME)
        with self.assertRaises(hxvault.Error):
            hxvault.put('NEW', 'nul\x00', '', ME)

    def test_replace_value_or_description(self):
        hxvault.put('TOKEN', 'old', 'first', ME)
        hxvault.put('TOKEN', None, 'second', ME)
        self.assertEqual(self.release('TOKEN'), {'TOKEN': 'old'})
        hxvault.put('TOKEN', 'new', 'second', ME)
        self.assertEqual(self.release('TOKEN'), {'TOKEN': 'new'})
        hxvault.delete('TOKEN')
        self.assertEqual(hxvault.listing(), [])

    def test_tampering_and_wrong_key_are_refused(self):
        hxvault.put('A_KEY', 'one', '', ME)
        hxvault.put('B_KEY', 'two', '', ME)
        c = sqlite3.connect(hxvault.DB)
        a = c.execute("SELECT salt, ct, mac FROM secrets WHERE name='A_KEY'").fetchone()
        c.execute("UPDATE secrets SET salt=?, ct=?, mac=? WHERE name='B_KEY'", a)   # swap a value under another name
        c.commit(); c.close()
        with self.assertRaisesRegex(hxvault.Error, 'damaged'):
            self.release('B_KEY')
        self.assertEqual([n for n, _ in hxvault.check()], ['B_KEY'])
        hxvault.KEY.write_text(secrets.token_hex(32) + '\n')
        with self.assertRaisesRegex(hxvault.Error, 'does not belong'):
            self.release('A_KEY')
        self.assertIn('does not belong', hxvault.pair_problem(hxvault.KEY, hxvault.DB))
        hxvault.KEY.unlink()
        with self.assertRaisesRegex(hxvault.Error, 'missing'):
            self.release('A_KEY')
        self.assertIn('missing', hxvault.pair_problem(hxvault.KEY, hxvault.DB))

    def test_pair_problem_after_restore(self):
        self.assertEqual(hxvault.pair_problem(hxvault.KEY, hxvault.DB), '')     # no vault yet
        hxvault.put('A_KEY', 'one', '', ME)
        self.assertEqual(hxvault.pair_problem(hxvault.KEY, hxvault.DB), '')

    def test_references(self):
        body = 'echo $HX_SECRET_DB_PASSWORD ${HX_SECRET_API_KEY}\n$env:HX_SECRET_DB_PASSWORD\nHX_SECRET_lower HX_SECRET_X_Y_'
        self.assertEqual(hxvault.references(body), ['API_KEY', 'DB_PASSWORD', 'X_Y_'])
        self.assertEqual(hxvault.references('$HX_SECRET_ABCx'), [])

    def test_prepare_bash(self):
        out = hxvault.prepare('bash', 'echo "$HX_SECRET_P"\n', {'P': "it's"})
        self.assertEqual(out, "export HX_SECRET_P='it'\\''s'\necho \"$HX_SECRET_P\"\n")
        self.assertEqual(hxvault.prepare('bash', 'x', {}), 'x')

    def test_prepare_powershell(self):
        out = hxvault.prepare('powershell', 'Write-Output $env:HX_SECRET_P', {'P': "it’s ' \"$x\""})
        self.assertTrue(out.startswith("$env:HX_SECRET_P = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"))
        self.assertNotIn('it', out.split('\r\n')[0])                  # only Base64 inside the quotes
        self.assertTrue(out.endswith('Write-Output $env:HX_SECRET_P'))
        # A script that starts with param(...) keeps it first, inside a script block.
        body = '# Rotate logs\n#Requires -Version 5\n<# help #>\n[CmdletBinding()]\nparam([int]$Days = 7)\nexit 3'
        out = hxvault.prepare('powershell', body, {'P': 'x'})
        self.assertIn('& {\r\n' + body + '\r\n}\r\nexit $LASTEXITCODE', out)

    def test_masker(self):
        mask = hxvault.masker({'LONG': 'hunter22', 'LONGER': 'hunter22-extra', 'SHORT': 'ab'})
        self.assertEqual(mask(b'x hunter22-extra y hunter22 ab'), b'x [secret LONGER] y [secret LONG] ab')
        self.assertEqual(hxvault.masker({})(b'same'), b'same')

    def test_cli(self):
        hxvault.put('A_KEY', 'one', 'first', ME)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(hxvault.main(['status']), 0)
            self.assertEqual(hxvault.main(['list']), 0)
            self.assertEqual(hxvault.main(['check']), 0)
            self.assertEqual(hxvault.main([]), 2)
        self.assertIn('A_KEY', out.getvalue())
        self.assertNotIn('one ', out.getvalue().replace('used', ''))


class Wiring(unittest.TestCase):
    def test_script_runs_use_the_vault(self):
        lib = (ROOT / 'src/remote/script_library.py').read_text()
        run = lib[lib.index('    async def run_host('):lib.index('    # ---- Linux: root SSH')]
        self.assertIn('hxvault.release', run)
        self.assertIn('hxvault.prepare', run)
        self.assertIn('self.masks.pop', run)
        # The run history keeps the script as written: record() stores s['body'], never the prepared body.
        rec = lib[lib.index('    def record(self'):lib.index('    # ---- Patch Center')]
        self.assertIn("s['body']", rec)
        self.assertNotIn('prepare', rec)

    def test_vault_api_is_for_administrators_and_never_returns_values(self):
        lib = (ROOT / 'src/remote/script_library.py').read_text()
        api = lib[lib.index('    # HX SECRETS VAULT 1.0.0: names and descriptions only'):lib.index("    app.router.add_post(p + 'vault/delete'")]
        self.assertIn('admin_only(r)', api)
        self.assertNotIn('release', api)
        # The request field for a value is "secret", which the audit log never keeps.
        import hxaudit
        self.assertEqual(hxaudit.summarize({'name': 'DB_PASSWORD', 'secret': 'x', 'description': 'd'}), {'name': 'DB_PASSWORD', 'description': 'd'})
        html = (ROOT / 'src/remote/scripts.html').read_text()
        self.assertIn('data-tab="secrets" aria-selected="false" data-hx-change', html)
        self.assertIn("'vault.js':APP/'vault.js'", (ROOT / 'src/remote/broker.py').read_text())

    def test_install_and_backup(self):
        import provision, hxbackup
        self.assertEqual(provision.DIRS[provision.ETC / 'vault'], ('hxremote-native', 'hxremote-native', 0o700))
        self.assertEqual(provision.DIRS[provision.VAR / 'remote' / 'vault'], ('hxremote-native', 'hxremote-native', 0o700))
        self.assertIn("vault_key = ETC / 'vault' / 'vault.key'", (ROOT / 'installer/provision.py').read_text())
        # Both the key and the vault are in every self-backup archive.
        self.assertFalse(hxbackup.excluded('etc/hyperx-rmm/vault/vault.key'))
        self.assertFalse(hxbackup.excluded('var/lib/hyperx-rmm/remote/vault/vault.sqlite3'))
        self.assertFalse(hxbackup.excluded('var/lib/hyperx-rmm/docs/docs.sqlite3'))
        self.assertIn('hxvault.pair_problem', (ROOT / 'src/common/hxbackup.py').read_text())


if __name__ == '__main__':
    unittest.main()
