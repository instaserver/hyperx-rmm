"""Configuration checks 1.0: agent facts, receiver validation, the rule engine, CVE detection templates, baseline checks,
drift alerts, the compliance view, settings and the page."""
import importlib.util, json, os, pathlib, shutil, sys, tempfile, unittest
from helpers import ROOT

TMP = pathlib.Path(tempfile.mkdtemp())
for p in ('src/ops/sentinel', 'src/common', 'src/command'):
    if str(ROOT / p) not in sys.path: sys.path.insert(0, str(ROOT / p))


def load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


K = load('src/ops/sentinel/hxchecks.py', 'hx_checks_test')
P = load('src/ops/sentinel/protocol.py', 'hx_protocol_checks_test')
NOW = 1.8e9
OSSH = '@' + 'openssh.com'  # algorithm names, kept apart so the lab-data check does not read them as e-mail

LINUX = {
    'sshd.installed': True, 'sshd.permitrootlogin': 'yes', 'sshd.passwordauthentication': 'yes', 'sshd.permitemptypasswords': 'no',
    'sshd.x11forwarding': 'no', 'sshd.maxauthtries': '6', 'sshd.hostbasedauthentication': 'no', 'sshd.ignorerhosts': 'yes', 'sshd.logingracetime': '120',
    'sshd.ciphers': f'chacha20-poly1305{OSSH},aes128-ctr,aes256-gcm{OSSH}', 'sshd.macs': f'umac-64-etm{OSSH},hmac-sha2-256',
    'sshd.kexalgorithms': f'sntrup761x25519-sha512{OSSH},curve25519-sha256',
    'sysctl.kernel.randomize_va_space': '2', 'sysctl.fs.suid_dumpable': '0', 'sysctl.kernel.kptr_restrict': '0', 'sysctl.kernel.dmesg_restrict': '1',
    'sysctl.fs.protected_hardlinks': '1', 'sysctl.fs.protected_symlinks': '1', 'sysctl.net.ipv4.conf.all.accept_redirects': '1',
    'sysctl.net.ipv4.conf.all.accept_source_route': '0', 'sysctl.net.ipv4.tcp_syncookies': '1', 'sysctl.net.ipv4.ip_forward': '1',
    'sysctl.net.ipv4.conf.all.send_redirects': '1', 'mac.apparmor': True,
    'file./etc/shadow': '0640 root:shadow', 'file./etc/passwd': '0644 root:root', 'file./etc/group': '0644 root:root', 'file./etc/ssh/sshd_config': '0644 root:root',
    'mount./dev/shm': 'rw,nosuid,nodev,inode64', 'mount./tmp': None,
    'module.cramfs': False, 'module.freevxfs': False, 'module.hfs': False, 'module.hfsplus': False, 'module.jffs2': False, 'module.udf': False,
    'module.dccp': False, 'module.sctp': True, 'module.rds': False, 'module.tipc': False,
    'accounts.empty_password': [], 'login.ENCRYPT_METHOD': 'YESCRYPT', 'login.UMASK': '022',
    'svc.running': ['cron', 'docker', 'ssh', 'systemd-timesyncd', 'cups-browsed'], 'svc.enabled': ['ssh', 'cups-browsed'],
    'listen.tcp': ['0.0.0.0:22 sshd', '127.0.0.1:25 exim4', '[::]:22 sshd'], 'listen.udp': ['0.0.0.0:631 cups-browsed'],
}
WINDOWS = {
    'smb.server.smb1_enabled': False, 'smb.server.signing_required': False, 'reg.smb.client.mrxsmb10.Start': None, 'reg.smb.client.RequireSecuritySignature': 0,
    'reg.wdigest.UseLogonCredential': None, 'reg.lsa.RunAsPPL': None, 'reg.lsa.LmCompatibilityLevel': None, 'reg.lsa.NoLMHash': 1,
    'reg.lsa.RestrictAnonymousSAM': 1, 'reg.lsa.RestrictAnonymous': 0, 'accounts.guest_enabled': False, 'policy.min_password_length': 7,
    'policy.lockout_threshold': 'Never', 'reg.uac.EnableLUA': 1, 'reg.uac.ConsentPromptBehaviorAdmin': 5, 'reg.dns.EnableMulticast': None,
    'reg.rdp.fDenyTSConnections': 0, 'reg.rdp.UserAuthentication': 1, 'svc.Spooler.state': 'Running', 'svc.Spooler.start': 'Auto',
    'svc.RemoteRegistry.state': 'Stopped', 'svc.LanmanServer.state': 'Running', 'reg.smb.server.DisableCompression': None, 'net.ipv6_bound': True,
    'feature.powershell_v2': False, 'reg.defender.DisableAntiSpyware': None,
}


class Engine(unittest.TestCase):
    def test_rules(self):
        f = dict(a='2', b='yes', lst=['Docker', 'ssh'], csv='aes128-cbc,aes256-ctr', n=None, listen=['127.0.0.1:22 sshd', '[::1]:631 cupsd', '*:80 nginx'])
        E = K.evaluate
        self.assertTrue(E(K.F('a', 'eq', 2), f)); self.assertTrue(E(K.F('a', 'ge', 2), f)); self.assertFalse(E(K.F('b', 'eq', 'no'), f))
        self.assertIsNone(E(K.F('missing', 'eq', 1), f)); self.assertFalse(E(K.F('n', 'eq', 1), f)); self.assertTrue(E(K.F('n', 'ne', 'Running'), f)); self.assertTrue(E(K.F('n', 'eq', 1, default=1), f))
        self.assertTrue(E(K.F('lst', 'has', 'docker'), f)); self.assertTrue(E(K.F('csv', 'has_match', 'cbc$'), f))
        self.assertFalse(E(K.F('listen', 'listens', 'sshd'), f)); self.assertTrue(E(K.F('listen', 'listens', 80), f)); self.assertFalse(E(K.F('listen', 'listens', 631), f))
        self.assertIsNone(E(K.ALL(K.F('a', 'eq', 2), K.F('missing', 'eq', 1)), f)); self.assertFalse(E(K.ALL(K.F('a', 'eq', 3), K.F('missing', 'eq', 1)), f))
        self.assertTrue(E(K.ANY(K.F('missing', 'eq', 1), K.F('a', 'eq', 2)), f)); self.assertIsNone(E(K.NOT(K.F('missing', 'eq', 1)), f))

    def test_check_ids_and_mapping(self):
        ids = [c['id'] for c in K.CHECKS]
        self.assertEqual(len(ids), len(set(ids)))
        for c in K.CHECKS:
            self.assertRegex(c['id'], r'^(LNX|WIN)-[A-Z]{2,5}-\d{2}$'); self.assertIn(c['severity'], ('high', 'medium', 'low'))
            self.assertIn(c['category'], K.CATEGORY_REFS); self.assertTrue(c['why'] and c['fix'])
        for refs in list(K.CATEGORY_REFS.values()) + list(K.POSTURE_REFS.values()) + [K.VULN_REFS]:
            for fw, ids in refs.items():
                for i in ids: self.assertIn(i, K.FRAMEWORKS[fw]['controls'])


class Templates(unittest.TestCase):
    def test_exposure(self):
        self.assertEqual(K.exposure('CVE-2024-6387', 'linux', LINUX)['state'], 'exposed')
        self.assertEqual(K.exposure('CVE-2024-6387', 'linux', dict(LINUX, **{'sshd.logingracetime': '0'}))['state'], 'mitigated')
        self.assertEqual(K.exposure('CVE-2024-6387', 'linux', dict(LINUX, **{'listen.tcp': ['127.0.0.1:22 sshd']}))['state'], 'not_exposed')
        self.assertEqual(K.exposure('CVE-2023-48795', 'linux', LINUX)['state'], 'exposed')
        self.assertEqual(K.exposure('CVE-2023-48795', 'linux', dict(LINUX, **{'sshd.ciphers': f'aes256-gcm{OSSH},aes128-ctr'}))['state'], 'mitigated')
        self.assertEqual(K.exposure('CVE-2024-47176', 'linux', LINUX)['state'], 'exposed')
        self.assertEqual(K.exposure('CVE-2024-47176', 'linux', dict(LINUX, **{'svc.running': ['ssh'], 'svc.enabled': [], 'listen.udp': []}))['state'], 'mitigated')
        self.assertEqual(K.exposure('CVE-2021-34527', 'windows', WINDOWS)['state'], 'exposed')
        self.assertEqual(K.exposure('CVE-2024-38063', 'windows', dict(WINDOWS, **{'net.ipv6_bound': False}))['state'], 'mitigated')
        self.assertIsNone(K.exposure('CVE-2024-6387', 'windows', WINDOWS)); self.assertIsNone(K.exposure('CVE-2000-0001', 'linux', LINUX))
        self.assertEqual(K.exposure('CVE-2024-6387', 'linux', {})['state'], 'unknown')


class Baseline(unittest.TestCase):
    def results(self, facts, kind, cfg=None):
        return K.host_results(kind, facts, cfg or K.settings(TMP / 'none.json'), NOW, 'WEB01')

    def test_linux(self):
        r = {k: v['result'] for k, v in self.results(LINUX, 'linux').items()}
        for k in ('LNX-SSH-01', 'LNX-SSH-02', 'LNX-SSH-05', 'LNX-KRN-03', 'LNX-NET-01', 'LNX-MOD-02', 'LNX-SVC-02', 'LNX-ACC-03', 'LNX-FS-05'): self.assertEqual(r[k], 'fail', k)
        for k in ('LNX-SSH-03', 'LNX-SSH-06', 'LNX-KRN-01', 'LNX-FS-01', 'LNX-FS-02', 'LNX-ACC-01', 'LNX-ACC-02', 'LNX-KRN-06', 'LNX-TIME-01'): self.assertEqual(r[k], 'pass', k)
        self.assertEqual(r['LNX-NET-04'], 'na')  # runs Docker: forwarding is expected
        self.assertEqual(r['LNX-LOG-01'], 'fail')
        no_ssh = {k: v['result'] for k, v in self.results(dict(LINUX, **{'sshd.installed': False}), 'linux').items()}
        self.assertEqual(no_ssh['LNX-SSH-01'], 'na')
        self.assertTrue(all(k.startswith('LNX-') for k in r))

    def test_windows(self):
        r = {k: v['result'] for k, v in self.results(WINDOWS, 'windows').items()}
        for k in ('WIN-SMB-01', 'WIN-SMB-02', 'WIN-AUTH-01', 'WIN-AUTH-04', 'WIN-AUTH-06', 'WIN-UAC-01', 'WIN-RDP-01', 'WIN-PS-01', 'WIN-MAL-01', 'WIN-SVC-01'): self.assertEqual(r[k], 'pass', k)
        for k in ('WIN-SMB-03', 'WIN-SMB-04', 'WIN-AUTH-02', 'WIN-AUTH-03', 'WIN-AUTH-05', 'WIN-AUTH-07', 'WIN-AUTH-08', 'WIN-UAC-02', 'WIN-NET-01', 'WIN-SVC-03'): self.assertEqual(r[k], 'fail', k)
        self.assertEqual(r['WIN-CRY-02'], 'unknown')  # not reported at all

    def test_build_drift_and_compliance(self):
        cfg = K.settings(TMP / 'none.json'); cfg['disabled'] = ['LNX-ACC-03']
        cfg['exceptions'] = [dict(check='LNX-SSH-02', host='WEB01', reason='Jump host', until=NOW + 86400, by='admin')]
        reports = {'WEB01': dict(facts=LINUX, sampled=NOW, received=NOW), 'FS01': dict(facts=WINDOWS, sampled=NOW, received=NOW)}
        posture = dict(hosts=[dict(name='WEB01', checks=dict(firewall=dict(level='critical'), antivirus=dict(level='healthy')))])
        vuln = dict(enabled=True, cves=[dict(level='critical', no_fix=False, hosts=[dict(host='WEB01', first_seen=NOW - 20 * 86400)])], hosts={'WEB01': {}})
        d = K.build({'WEB01': 'linux', 'FS01': 'windows', 'NEW01': 'linux'}, reports, cfg, NOW, posture, vuln)
        web = next(h for h in d['hosts'] if h['name'] == 'WEB01')
        self.assertEqual(web['checks']['LNX-SSH-02']['result'], 'accepted'); self.assertNotIn('LNX-ACC-03', web['checks'])
        self.assertEqual(next(h for h in d['hosts'] if h['name'] == 'NEW01')['state'], 'waiting')
        self.assertEqual(d['summary']['reporting'], 2); self.assertTrue(0 < d['summary']['score'] < 100)
        ce = {c['id']: c for c in d['compliance']['cyber_essentials']['controls']}
        self.assertEqual(ce['Firewalls']['state'], 'not_met'); self.assertEqual(ce['Malware protection']['state'], 'met')
        self.assertEqual(ce['Security update management']['state'], 'partial')  # WEB01 has a critical fix open 20 days
        self.assertIn('not a certification', d['note'])
        # Drift: a check that passed and now fails alerts once.
        state = {}
        self.assertEqual(K.drift(state, d['hosts'], NOW), [])
        reports['WEB01'] = dict(facts=dict(LINUX, **{'sysctl.kernel.randomize_va_space': '0'}), sampled=NOW + 3600, received=NOW + 3600)
        d2 = K.build({'WEB01': 'linux'}, reports, cfg, NOW + 3600)
        ch = K.drift(state, d2['hosts'], NOW + 3600)
        self.assertEqual([(c['host'], c['check']) for c in ch], [('WEB01', 'LNX-KRN-01')])
        self.assertEqual(K.drift(state, d2['hosts'], NOW + 7200), [])
        sent = []
        K.notify_drift(ch, lambda s, b, severity=None: sent.append((s, b, severity)))
        self.assertIn('configuration drift on 1 device', sent[0][0]); self.assertIn('Nothing has been changed', sent[0][1])


class Receiver(unittest.TestCase):
    def test_validate(self):
        r = dict(mode='config', version='1.0.0', host='WEB01', kind='linux', sampled=NOW, facts=dict(LINUX, **{'bad key!': 1, 'x.big': ['a'] * 500, 'x.ctl': 'a\x00b'}))
        d = P.validate(r, 'WEB01', 'linux', NOW)
        self.assertEqual(d['mode'], 'config'); self.assertEqual(d['facts']['sshd.permitrootlogin'], 'yes')
        self.assertNotIn('bad key!', d['facts']); self.assertNotIn('x.big', d['facts']); self.assertEqual(d['facts']['x.ctl'], 'a b')
        with self.assertRaises(ValueError): P.validate(dict(r, facts={str(i): 1 for i in range(700)}), 'WEB01', 'linux', NOW)


class Agents(unittest.TestCase):
    def test_linux_agent_reports_facts(self):
        src = (ROOT / 'src/agent-release/linux-agent.py').read_text()
        self.assertIn('try:facts_send(key)', src)
        block = src[src.index('# HX CONFIG CHECKS 1.0'):src.index('# HX POSTURE 1.0')]
        for args in __import__('re').findall(r"pcmd\((\[[^\]]*\]|\w+)", block):  # only read-only queries
            self.assertTrue(args.startswith(("['ss'", "[sshd,'-T']", "['systemctl']", '[se]')), args)
        for word in ('start', 'stop', 'restart', 'unlink', 'chmod', 'rmtree', 'modprobe', 'sysctl -w'): self.assertNotIn("'" + word, block)
        g = {'__name__': 'agent_facts_test'}
        exec(compile(src, 'linux-agent.py', 'exec'), g)
        r = g['facts']()
        self.assertEqual(r['mode'], 'config')
        d = P.validate(dict(r, host='WEB01', kind='linux', sampled=NOW), 'WEB01', 'linux', NOW)
        self.assertEqual(set(d['facts']), set(r['facts']))
        self.assertIn('sysctl.kernel.randomize_va_space', d['facts'])

    def test_windows_agent_reports_facts(self):
        src = (ROOT / 'src/agent-release/windows-agent.ps1').read_text()
        self.assertIn('function Get-HxFacts', src); self.assertIn("Send-HxFacts ([string]$r.version)", src)
        body = src[src.index('function Get-HxFacts'):src.index('function Send-HxFacts')]
        for bad in ('Set-ItemProperty', 'Set-Service', 'Stop-Service', 'Remove-', 'Invoke-Expression', 'New-ItemProperty', 'Disable-'):
            self.assertNotIn(bad, body)  # read-only
        for key in [k['fact'] for c in K.CHECKS if c['kind'] == 'windows' for k in _facts(c['test'])]:
            if key.startswith('reg.'): self.assertIn("'" + key[4:] + "'", src, key)


def _facts(rule):
    if 'all' in rule or 'any' in rule: return [x for r in rule.get('all', rule.get('any')) for x in _facts(r)]
    if 'not' in rule: return _facts(rule['not'])
    return [rule]


class Settings(unittest.TestCase):
    def setUp(self):
        d = TMP / 'integrations'; shutil.rmtree(d, ignore_errors=True); os.environ['HX_INTEGRATIONS_DIR'] = str(d)
        self.S = load('src/command/check_settings.py', 'hx_check_settings_test'); self.S.refresh = lambda: None; self.logs = []

    def test_routes(self):
        S = self.S; log = lambda who, t: self.logs.append(t)
        S.handle('checks/disable', dict(check='LNX-ACC-03'), 'admin', log, NOW)
        S.handle('checks/accept', dict(check='WIN-AUTH-03', host='FS01', reason='Legacy app needs NTLMv1', days=90), 'admin @ 192.0.2.5', log, NOW)
        S.handle('checks/drift', dict(on=False), 'admin', log, NOW)
        self.assertEqual(oct(S.FILE.stat().st_mode & 0o777), '0o600')
        cfg = K.settings(S.FILE)
        self.assertEqual(cfg['disabled'], ['LNX-ACC-03']); self.assertFalse(cfg['drift_alerts'])
        self.assertEqual(K.accepted(cfg, 'WIN-AUTH-03', 'FS01', NOW + 10)['reason'], 'Legacy app needs NTLMv1'); self.assertIsNone(K.accepted(cfg, 'WIN-AUTH-03', 'FS02', NOW))
        self.assertIsNone(K.accepted(cfg, 'WIN-AUTH-03', 'FS01', NOW + 91 * 86400))
        S.handle('checks/unaccept', dict(check='WIN-AUTH-03', host='FS01'), 'admin', log, NOW)
        S.handle('checks/enable', dict(check='LNX-ACC-03'), 'admin', log, NOW)
        self.assertEqual(K.settings(S.FILE)['disabled'], [])
        for r, bad in (('checks/disable', dict(check='rm -rf')), ('checks/accept', dict(check='WIN-AUTH-03', host='', reason='x', days=30)),
                       ('checks/accept', dict(check='WIN-AUTH-03', host='a b', reason='long enough', days=30)), ('checks/drift', dict(on='yes'))):
            with self.assertRaises(S.Problem): S.handle(r, bad, 'admin', log, NOW)
        self.assertTrue(any('accepted on FS01' in x for x in self.logs))


class Page(unittest.TestCase):
    def test_page(self):
        html = (ROOT / 'src/ops/web/index.html').read_text()
        for x in ('data-tab="checks"', '<section id="checks"', '/checks.js?v=', 'data-ck-view="compliance"'): self.assertIn(x, html)
        js = (ROOT / 'src/ops/web/checks.js').read_text()
        self.assertNotIn('innerHTML', js); self.assertIn('/api/checks', js); self.assertIn('dataset.hxChange', js)
        ops = (ROOT / 'src/ops/ops4.py').read_text(); self.assertIn("u.path=='/api/checks'", ops); self.assertIn("FILES['/checks.js']", ops)


if __name__ == '__main__': unittest.main()
