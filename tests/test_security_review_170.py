"""HX SECURITY REVIEW 1.7.0: the review of the 1.7.0-Build009 features (certificate management, local admin passwords,
session recordings, client reports, network discovery, API and webhooks, onboarding, accounting export, risk scores)."""
import ast, os, pathlib, shutil, subprocess, sys, tempfile, unittest
from helpers import ROOT

LINUX = ROOT / 'src/remote/certificates_linux.py'
WINDOWS = ROOT / 'src/remote/certificates_windows.ps1'


def linux_program():
    """certificates_linux.py as a module, without running main()."""
    src = LINUX.read_text()
    src = src[:src.rindex('\nmain()')]
    ns = {'__name__': 'certificates_linux_under_test'}
    exec(compile(src, str(LINUX), 'exec'), ns)
    return ns


class OpsPostRoutesAnswer(unittest.TestCase):
    def test_every_post_route_that_applies_a_change_answers(self):
        # Reports > every saved change got no answer at all (the page said "The change was not saved (HTTP 502)")
        tree = ast.parse((ROOT / 'src/ops/ops4.py').read_text())
        handler = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'Handler')
        checked = []
        for fn in handler.body:
            if not isinstance(fn, ast.FunctionDef) or not fn.name.endswith('_post'):
                continue
            applies = any(isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr == 'apply' for c in ast.walk(fn))
            if not applies:
                continue
            last = fn.body[-1]
            self.assertTrue(isinstance(last, (ast.Expr, ast.If)) and 'lifecycle_reply' in ast.unparse(last), fn.name + ' ends without an answer')
            checked.append(fn.name)
        self.assertIn('reports_post', checked)


class CertificateFilesOnLinux(unittest.TestCase):
    def setUp(self):
        self.L = linux_program()
        self.dir = pathlib.Path(tempfile.mkdtemp())

    def test_system_and_sign_in_files_are_refused(self):
        for p in ('/etc/shadow', '/etc/passwd', '/etc/sudoers', '/etc/sudoers.d/x.pem', '/etc/ssh/sshd_config', '/root/.ssh/authorized_keys',
                  '/home/ann/.ssh/authorized_keys', '/etc/cron.d/cert', '/etc/systemd/system/x.service', '/etc/ld.so.preload',
                  '/etc/profile.d/x.sh', '/usr/lib/x.pem', '/var/spool/cron/crontabs/root', '/etc/pam.d/sshd', '/etc/hyperx-rmm/x.pem'):
            with self.assertRaises(self.L['Refused'], msg=p):
                self.L['check_path'](p)
        for p in ('/etc/ssl/hyperx/site/fullchain.pem', '/etc/nginx/ssl/site.key', '/srv/certs/site.pem', '/etc/haproxy/certs/site.pem'):
            self.assertEqual(self.L['check_path'](p), p)

    def test_only_certificate_files_are_replaced(self):
        rep = self.L['replaceable']
        (self.dir / 'cert.pem').write_text('-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n')
        (self.dir / 'key.pem').write_text('-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n')
        (self.dir / 'site.der').write_bytes(b'\x30\x82\x01\x0a' + b'\x00' * 20)
        (self.dir / 'empty.pem').write_bytes(b'')
        (self.dir / 'nginx.conf').write_text('server { listen 443 ssl; }\n')
        (self.dir / 'crontab').write_text('0 3 * * * root /usr/bin/true\n')
        os.symlink(self.dir / 'cert.pem', self.dir / 'link.pem')
        for name, ok in (('cert.pem', True), ('key.pem', True), ('site.der', True), ('empty.pem', True), ('new.pem', True),
                         ('nginx.conf', False), ('crontab', False), ('link.pem', False)):
            self.assertEqual(rep(str(self.dir / name)), ok, name)
        f = self.L['Files']()
        with self.assertRaisesRegex(self.L['Refused'], 'not a certificate'):
            f.write(str(self.dir / 'nginx.conf'), 'x', 0o644)
        self.assertEqual((self.dir / 'nginx.conf').read_text(), 'server { listen 443 ssl; }\n')

    def test_reload_names_a_service_never_a_target(self):
        cert = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n'
        key = '-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n'
        for unit in ('reboot.target', 'poweroff.target', 'sshd.socket', '-x', 'a b'):
            args = {'target': 'file', 'cert': cert, 'key': key, 'chain': '',
                    'options': {'cert_path': str(self.dir / 'c.pem'), 'reload': unit}}
            with self.assertRaisesRegex(self.L['Refused'], 'service', msg=unit):
                self.L['deploy'](args)
            self.assertFalse((self.dir / 'c.pem').exists(), unit)   # refused before anything is written

    def test_http01_never_follows_a_link(self):
        root = self.dir / 'www'
        (root / '.well-known').mkdir(parents=True)
        target = self.dir / 'elsewhere'
        target.mkdir()
        os.symlink(target, root / '.well-known' / 'acme-challenge')
        args = {'webroot': str(root), 'token': 'a' * 43, 'content': 'b' * 43 + '.' + 'c' * 43}
        with self.assertRaisesRegex(self.L['Refused'], 'link'):
            self.L['http01_put'](args)
        self.assertEqual(list(target.iterdir()), [])
        os.unlink(root / '.well-known' / 'acme-challenge')
        (root / '.well-known' / 'acme-challenge').mkdir()
        os.symlink(self.dir / 'victim', root / '.well-known' / 'acme-challenge' / args['token'])
        with self.assertRaises(OSError):
            self.L['http01_put'](args)
        self.assertFalse((self.dir / 'victim').exists())


class CertificateTargetsOnTheServer(unittest.TestCase):
    def test_reload_must_be_a_service(self):
        sys.path.insert(0, str(ROOT / 'src/common'))
        import hxcerts
        for unit in ('reboot.target', 'poweroff.target', 'ssh.socket', 'home.mount'):
            with self.assertRaisesRegex(hxcerts.Error, 'service', msg=unit):
                hxcerts.target_options('file', {'cert_path': '/srv/a.pem', 'reload': unit})
        for unit in ('nginx', 'php8.2-fpm', 'apache2.service', 'getty@tty1'):
            self.assertEqual(hxcerts.target_options('file', {'cert_path': '/srv/a.pem', 'reload': unit})['reload'], unit)


class CertificateFilesOnWindows(unittest.TestCase):
    def test_previous_keys_and_new_keys_are_never_readable_through_the_folder(self):
        ps = WINDOWS.read_text()
        body = ps[ps.index('function Write-Bytes'):ps.index('function Deploy')]
        self.assertIn('Need (Replaceable $path)', body)
        # the key file is locked down before the key is written into it, and so is the copy of the previous key
        self.assertLess(body.index('Protect-Secret $path'), body.rindex('[IO.File]::WriteAllBytes($path, $data)'))
        self.assertLess(body.index('Protect-Secret $bak'), body.index('[IO.File]::ReadAllBytes($path)'))
        check = ps[ps.index('function CheckPath'):ps.index('function Replaceable')]
        for part in ("'HyperXAgent'", '$env:ProgramFiles', 'Start Menu'):
            self.assertIn(part, check)

    def test_powershell_parses(self):
        pwsh = shutil.which('pwsh')
        if not pwsh:
            self.skipTest('PowerShell is not installed')
        cmd = ('$e=$null;$t=$null;[void][Management.Automation.Language.Parser]::ParseFile("%s",[ref]$t,[ref]$e);@($e).Count' % WINDOWS)
        out = subprocess.run([pwsh, '-NoProfile', '-NonInteractive', '-Command', cmd], capture_output=True, text=True, timeout=120)
        self.assertEqual(out.stdout.strip(), '0', out.stdout + out.stderr)


if __name__ == '__main__':
    unittest.main()
