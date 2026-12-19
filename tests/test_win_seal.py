"""HX SEALED HAND-OVER 1.0: secrets reach a Windows device as encrypted input, never as script text that Script Block
Logging (event 4104) would copy into the event log."""
import asyncio, base64, hashlib, json, os, pathlib, re, shutil, subprocess, sys, tempfile, unittest
import helpers  # noqa: F401
from helpers import ROOT

sys.path.insert(0, str(ROOT / 'src' / 'remote'))
try:
    import aiohttp  # noqa: F401
    from cryptography.hazmat.primitives import hashes, padding as sympad
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    import win_seal, script_library, device_tools, local_admin, certificates, endpoint_security  # noqa: E402
except ImportError:
    aiohttp = None

import hxvault  # noqa: E402

PWSH = shutil.which('pwsh') or ('/opt/pwsh/pwsh' if os.path.exists('/opt/pwsh/pwsh') else None)
SECRET = 'S3cret-Value-For-Test-9f2c'


def b64(n):
    return base64.b64encode(n.to_bytes((n.bit_length() + 7) // 8, 'big')).decode()


def unseal(priv, text):
    """What the runner does, in Python."""
    wrapped, ct = text.split('.')
    kv = priv.decrypt(base64.b64decode(wrapped), padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None))
    dec = Cipher(algorithms.AES(kv[:32]), modes.CBC(kv[32:48])).decryptor()
    un = sympad.PKCS7(128).unpadder()
    return json.loads(un.update(dec.update(base64.b64decode(ct)) + dec.finalize()) + un.finalize())


@unittest.skipIf(aiohttp is None, 'aiohttp or cryptography not installed')
class Sealing(unittest.TestCase):
    def setUp(self):
        self.priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pn = self.priv.public_key().public_numbers()
        self.mod, self.exp = b64(pn.n), b64(pn.e)

    def test_round_trip(self):
        env = {'HX_SECRET_DB': SECRET, 'HX_TOOL_ARGS': 'e30='}
        text = win_seal.seal(self.mod, self.exp, env)
        self.assertNotIn(SECRET, text)
        self.assertEqual(unseal(self.priv, text), env)
        lines = win_seal.lines(text)
        self.assertEqual(lines[-1], '.')
        self.assertTrue(all(len(x) <= win_seal.LINE for x in lines))
        self.assertEqual(''.join(lines[:-1]), text)

    def test_refuses_weak_keys_and_bad_names(self):
        small = rsa.generate_private_key(public_exponent=65537, key_size=1024).public_key().public_numbers()
        with self.assertRaises(win_seal.SealError):
            win_seal.seal(b64(small.n), b64(small.e), {'HX_SECRET_A': 'x'})
        for env in ({'PATH': 'x'}, {'HX_A': 'x' * (win_seal.ENV_MAX + 1)}, {'HX_A': 'a\x00b'}, {}):
            with self.assertRaises(win_seal.SealError):
                win_seal.seal(self.mod, self.exp, env)

    def test_tool_programs_never_carry_arguments_as_text(self):
        args = {'tool': 'laps', 'action': 'set', 'account': 'hxadmin', 'password': SECRET}
        for prog in (lambda a: local_admin.program('windows', a), lambda a: certificates.program('windows', a),
                     lambda a: endpoint_security.program('windows', a), device_tools.windows_program):
            ps, env = prog(args)
            self.assertNotIn(SECRET, ps)
            self.assertNotIn(env['HX_TOOL_ARGS'], ps)
            self.assertTrue(ps.startswith(win_seal.TOOL_PREFIX))
            self.assertEqual(json.loads(base64.b64decode(env['HX_TOOL_ARGS'])), args)

    def test_too_large_secret_is_refused_but_large_upload_still_goes(self):
        with self.assertRaises(win_seal.SealError):
            win_seal.tool_program('x', {'pfx': 'A' * 40000, 'password': 'p'})
        ps, env = win_seal.tool_program('x', {'tool': 'files', 'action': 'upload', 'data': 'A' * 40000})
        self.assertIsNone(env)
        self.assertTrue(ps.startswith("$hxA = '"))

    def test_every_windows_tool_reads_sealed_arguments(self):
        for name in ('local_admin.py', 'certificates.py', 'endpoint_security.py', 'device_tools.py'):
            src = (ROOT / 'src/remote' / name).read_text()
            self.assertNotIn('return "$hxA = \'" + payload', src, name)
            self.assertIn('win_seal.tool_program', src, name)

    def test_vault_secrets_are_sealed_for_powershell(self):
        self.assertEqual(hxvault.environment({'B': '2', 'A': '1'}), {'HX_SECRET_A': '1', 'HX_SECRET_B': '2'})
        src = (ROOT / 'src/remote/script_library.py').read_text()
        self.assertIn("if shell == 'powershell':\n                    sealed = hxvault.environment(values)", src)
        for runner in ('script_runner.ps1', 'device_tools_runner.ps1'):
            text = (ROOT / 'src/remote' / runner).read_text()
            for mark in ('__SEALED_BLOCK__', '__SEALED_SET__', '__SEALED_CLEAR__'):
                self.assertEqual(text.count(mark), 1, (runner, mark))
            self.assertLess(text.index('__SEALED_SET__'), text.index('Start-Process'))


@unittest.skipIf(aiohttp is None, 'aiohttp or cryptography not installed')
class Session(unittest.TestCase):
    """WinSession against a fake agent console: the secret never appears in anything typed."""

    def test_secret_never_typed(self):
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pn = priv.public_key().public_numbers()
        typed = bytearray(); got = {}

        async def go():
            reader = asyncio.StreamReader()
            reader.feed_data(b'PS C:\\> ')

            class W:
                def write(self, data):
                    typed.extend(data)

                async def drain(self):
                    text = typed.decode('utf-8', 'replace')
                    if '[ScriptBlock]::Create' in text and 'key' not in got:
                        n = re.search(r"\$hxR=''", text) and session.n
                        got['key'] = True
                        reader.feed_data(('[HXK%s|%s|%s]\r\n' % (n, b64(pn.n), b64(pn.e))).encode())
                    if text.endswith('.\r') and 'sealed' not in got:
                        after = text.split('[ScriptBlock]::Create', 1)[1].split('\r')[1:-2]
                        got['sealed'] = unseal(priv, ''.join(after))
                        reader.feed_data(('[HXE%s|0|done|0|%s|0]\r\n' % (session.n, hashlib.sha256(b'').hexdigest())).encode())

                def close(self):
                    pass
            session = script_library.WinSession(reader, W(), lambda t, d=b'': d if t == 0 else b'')
            res = await session.run('Write-Output $env:HX_SECRET_DB', 60, {'HX_SECRET_DB': SECRET})
            reader.feed_eof()
            await session.close()
            return res
        res = asyncio.run(go())
        self.assertEqual(res['state'], 'success')
        self.assertEqual(got['sealed'], {'HX_SECRET_DB': SECRET})
        self.assertNotIn(SECRET.encode(), typed)
        self.assertNotIn(base64.b64encode(SECRET.encode()), typed)


@unittest.skipIf(aiohttp is None or PWSH is None, 'PowerShell, aiohttp or cryptography not installed')
class Runner(unittest.TestCase):
    """The real runners in PowerShell: the key, the sealed lines, the variables in the child only."""

    def run_runner(self, name, script, env):
        n = 'abcdef0123456789'
        text = win_seal.runner((ROOT / 'src/remote' / name).read_text(), True).replace('__NONCE__', n).replace('__TIMEOUT__', '60')
        d = pathlib.Path(tempfile.mkdtemp())
        try:
            f = d / 'run.ps1'
            f.write_text("$hxS = '" + base64.b64encode(script.encode()).decode() + "'\n" + text)
            p = subprocess.Popen([PWSH, '-NoLogo', '-NoProfile', '-NonInteractive', '-File', str(f)], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=dict(os.environ, TMPDIR=str(d)))
            line = p.stdout.readline()
            m = re.match(r'\[HXK' + n + r'\|([^|]+)\|([^\]]+)\]', line)
            self.assertTrue(m, line + p.stderr.read() if not m else '')
            for x in win_seal.lines(win_seal.seal(m[1], m[2], env)):
                p.stdin.write(x + '\n')
            p.stdin.flush()
            end = p.stdout.readline()
            m = re.match(r'\[HXE' + n + r'\|(-?\d+)\|(\w+)\|(\d+)\|', end)
            self.assertTrue(m, end + p.stderr.read() if not m else '')
            count = int(m[3])
            p.stdin.write('0-%d\nQ\n' % max(count - 1, 0)); p.stdin.flush()
            out, _ = p.communicate(timeout=60)
            chunks = dict(re.findall(r'\[HXO' + n + r'\|(\d+)\|([A-Za-z0-9+/=]+)\]', out))
            data = base64.b64decode(''.join(chunks[str(i)] for i in range(count))).decode('utf-8', 'replace')
            return m[2], data
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_script_runner_hands_secret_to_the_child_only(self):
        script = ("Write-Output ('secret=' + $env:HX_SECRET_DB)\n"
                  "Write-Output ('parent=' + [string](Get-Process -Id $PID).Parent.Id)\n")
        state, data = self.run_runner('script_runner.ps1', script, {'HX_SECRET_DB': SECRET})
        self.assertEqual(state, 'done', data)
        self.assertIn('secret=' + SECRET, data)

    def test_tool_runner_reads_sealed_arguments(self):
        args = {'tool': 'echo', 'password': SECRET}
        ps, env = win_seal.tool_program(
            "$A = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($hxA)) | ConvertFrom-Json\n"
            "[Console]::Out.WriteLine('@@HXTOOL@@' + (@{pw = $A.password; left = [string]$env:HX_TOOL_ARGS} | ConvertTo-Json -Compress))\n", args)
        state, data = self.run_runner('device_tools_runner.ps1', ps, env)
        self.assertEqual(state, 'done', data)
        answer = json.loads(data.split('@@HXTOOL@@', 1)[1].strip())
        self.assertEqual(answer, {'pw': SECRET, 'left': ''})   # read, then cleared before the tool ran


if __name__ == '__main__':
    unittest.main()
