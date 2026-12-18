"""Software inventory and Vulnerability Intelligence 1.0: agent reports, receiver validation, version comparison, OSV and
MSRC matching, findings that resolve themselves, alerts, the dashboard API and the Vulnerability feeds settings."""
import importlib.util, io, json, os, pathlib, shutil, sqlite3, sys, tempfile, time, unittest, zipfile
from helpers import ROOT

TMP = pathlib.Path(tempfile.mkdtemp())
os.environ.update(HX_VULN_STATE=str(TMP / 'state'), HX_VULN_OPS=str(TMP / 'ops'), HX_VULN_SETTINGS=str(TMP / 'none.json'))
for p in ('src/ops/vuln', 'src/ops/sentinel', 'src/common', 'src/command'):
    if str(ROOT / p) not in sys.path: sys.path.insert(0, str(ROOT / p))


def load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


V = load('src/ops/vuln/hxversion.py', 'hx_version_test')
H = load('src/ops/vuln/hxvuln.py', 'hx_vuln_test')
P = load('src/ops/sentinel/protocol.py', 'hx_protocol_inventory_test')
NOW = 1.8e9


def osv_zip(path, records):
    with zipfile.ZipFile(path, 'w') as z:
        for r in records: z.writestr(r['id'] + '.json', json.dumps(r))


def deb_record(cve, pkg, fixed, eco='Debian:12', urgency='not yet assigned', vector='CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'):
    events = [{'introduced': '0'}] + ([{'fixed': fixed}] if fixed else [])
    return {'id': 'DEBIAN-' + cve, 'upstream': [cve], 'details': 'Test advisory for ' + pkg, 'published': '2026-11-01T00:00:00Z',
            'affected': [{'package': {'name': pkg, 'ecosystem': eco}, 'ranges': [{'type': 'ECOSYSTEM', 'events': events}],
                          'ecosystem_specific': {'urgency': urgency}}],
            'severity': [{'type': 'CVSS_V3', 'score': vector}] if vector else [], 'references': [{'type': 'ADVISORY', 'url': 'https://security-tracker.debian.org/tracker/' + cve}]}


def linux_host(name, packages, version_id='12', ident='debian'):
    return dict(host=name, kind='linux', received=NOW, sampled=NOW, manager='dpkg', os={'id': ident, 'version_id': version_id, 'pretty': 'Debian GNU/Linux 12 (bookworm)'},
                kernel='6.1.0-28-amd64', hardware={}, hotfixes=[], truncated=False, packages=packages)


CVRF = {
    'DocumentTracking': {'Identification': {'ID': {'Value': '2026-Dec'}}},
    'ProductTree': {'FullProductName': [{'ProductID': '12001', 'Value': 'Windows Server 2022'}, {'ProductID': '12002', 'Value': 'Windows Server 2022 (Server Core installation)'},
                                        {'ProductID': '13001', 'Value': 'Windows 11 Version 24H2 for x64-based Systems'}]},
    'Vulnerability': [
        {'CVE': 'CVE-2026-50001', 'Title': {'Value': 'Windows Kernel Elevation of Privilege Vulnerability'},
         'Threats': [{'Type': 3, 'Description': {'Value': 'Important'}, 'ProductID': ['12001', '13001']},
                     {'Type': 1, 'Description': {'Value': 'Publicly Disclosed:No;Exploited:Yes;Latest Software Release:Exploitation Detected'}, 'ProductID': ['12001', '13001']}],
         'CVSSScoreSets': [{'BaseScore': 7.8, 'Vector': 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 'ProductID': ['12001', '13001']}],
         'Remediations': [{'Type': 2, 'Description': {'Value': '5049999'}, 'FixedBuild': '10.0.20348.3000', 'ProductID': ['12001', '12002'], 'URL': 'https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5049999'},
                          {'Type': 2, 'Description': {'Value': '5048888'}, 'FixedBuild': '10.0.26100.2600', 'ProductID': ['13001']}]},
        {'CVE': 'CVE-2026-50002', 'Title': {'Value': 'Windows SMB Remote Code Execution Vulnerability'},
         'Threats': [{'Type': 3, 'Description': {'Value': 'Critical'}, 'ProductID': ['12001']}],
         'CVSSScoreSets': [{'BaseScore': 9.8, 'Vector': '', 'ProductID': ['12001']}],
         'Remediations': [{'Type': 2, 'Description': {'Value': '5047777'}, 'FixedBuild': '10.0.20348.2900', 'ProductID': ['12001']}]},
        {'CVE': 'ADV260001', 'Title': {'Value': 'Not a CVE'}, 'Remediations': []}]}


def win_host(name, ubr, caption='Microsoft Windows Server 2022 Standard', build='20348', installation='Server'):
    return dict(host=name, kind='windows', received=NOW, sampled=NOW, manager='windows', kernel='', hardware={}, hotfixes=['KB5047777'], truncated=False,
                os={'caption': caption, 'version': '10.0.' + build, 'build': build, 'ubr': str(ubr), 'installation': installation, 'arch': '64-bit', 'display_version': '24H2'},
                packages=[('7-Zip 24.08 (x64)', '24.08', 'x64', '', '', 'Igor Pavlov')])


class Versions(unittest.TestCase):
    def test_dpkg(self):
        for a, b, want in [('1:9.2p1-2+deb12u2', '1:9.2p1-2+deb12u3', -1), ('1.0~rc1-1', '1.0-1', -1), ('2.36-9+deb12u10', '2.36-9+deb12u7', 1),
                           ('1.0-1', '1.0-1', 0), ('0.9', '1:0.1', -1), ('6.1.0-28', '6.1.0-28+b1', -1), ('1.2a', '1.2', 1), ('1~~', '1~', -1)]:
            self.assertEqual(V.dpkg_compare(a, b), want, (a, b))

    def test_rpm_and_build(self):
        self.assertEqual(V.rpm_compare('1.0-1.el9', '1.0-2.el9'), -1)
        self.assertEqual(V.rpm_compare('2.0~rc1-1', '2.0-1'), -1)
        self.assertEqual(V.rpm_compare('1:1.0-1', '2.0-1'), 1)
        self.assertEqual(V.build_compare('10.0.20348.2966', '10.0.20348.3000'), -1)
        self.assertIsNone(V.build_tuple('10.0.x'))

    def test_cvss(self):
        self.assertEqual(H.cvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8)
        self.assertEqual(H.cvss3('CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H'), 8.1)
        self.assertEqual(H.cvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'), 6.1)
        self.assertIsNone(H.cvss3('CVSS:4.0/AV:N'))


class Receiver(unittest.TestCase):
    def test_linux_inventory(self):
        r = dict(host='WEB01', kind='linux', mode='inventory', sampled=NOW, manager='dpkg', truncated=False, kernel='6.1.0-28-amd64',
                 packages=[['openssh-server', '1:9.2p1-2+deb12u2', 'amd64', 'openssh', ''], ['bash', '5.2.15-2+b8', 'amd64', 'bash', '5.2.15-2'], ['zlib1g', '1:1.2.13', 'amd64']],
                 os={'id': 'debian', 'version_id': '12', 'version_codename': 'bookworm', 'junk': 'x'}, hardware={'vendor': 'QEMU', 'cores': 4, 'memory_mb': 8192, 'serial': '\x07'})
        d = P.validate(r, 'WEB01', 'linux', NOW)
        self.assertEqual(d['mode'], 'inventory'); self.assertEqual(len(d['packages']), 3)
        self.assertEqual(d['os'], {'id': 'debian', 'version_id': '12', 'version_codename': 'bookworm'})
        self.assertEqual(d['hardware'], {'vendor': 'QEMU', 'cores': 4, 'memory_mb': 8192})
        for bad in ([['x']], [['', '1', 'amd64']], [['a\x00', '1', 'all']], [['a', '1', 'all']] * 8001):
            with self.assertRaises(ValueError): P.validate(dict(r, packages=bad), 'WEB01', 'linux', NOW)
        with self.assertRaises(ValueError): P.validate(dict(r, manager='windows'), 'WEB01', 'linux', NOW)

    def test_windows_inventory(self):
        r = dict(host='FS01', kind='windows', mode='inventory', sampled=NOW, manager='windows', programs=[['7-Zip 24.08 (x64)', '24.08', 'Igor Pavlov', 'x64']],
                 hotfixes=['KB5049999', 'KB5049999', 'KB5048888'], os={'caption': 'Microsoft Windows Server 2022 Standard', 'build': '20348', 'ubr': '2966'})
        d = P.validate(r, 'FS01', 'windows', NOW)
        self.assertEqual(d['hotfixes'], ['KB5048888', 'KB5049999']); self.assertEqual(d['os']['ubr'], '2966')
        with self.assertRaises(ValueError): P.validate(dict(r, hotfixes=['5049999']), 'FS01', 'windows', NOW)
        with self.assertRaises(ValueError): P.validate(dict(r, programs=[['x', '1', 'y']]), 'FS01', 'windows', NOW)

    def test_size_limits(self):
        self.assertIn('REPORT_MAX=1048576', (ROOT / 'src/ops/sentinel/receiver.py').read_text())
        self.assertGreaterEqual(P.INBOX_MAX, 1048576)


class Agents(unittest.TestCase):
    def test_linux_agent_collects_inventory(self):
        src = (ROOT / 'src/agent-release/linux-agent.py').read_text()
        self.assertIn("inv=inventory();inv.update(host=HOST,kind='linux'", src)
        g = {'__name__': 'agent_inventory_test'}
        exec(compile(src, 'linux-agent.py', 'exec'), g)
        if not pathlib.Path('/usr/bin/dpkg-query').exists(): self.skipTest('dpkg not installed here')
        inv = g['inventory']()
        self.assertEqual((inv['mode'], inv['manager']), ('inventory', 'dpkg'))
        self.assertTrue(inv['packages'] and all(len(r) in (3, 5) for r in inv['packages']))
        d = P.validate(dict(inv, host='WEB01', kind='linux', sampled=NOW), 'WEB01', 'linux', NOW)
        self.assertEqual(len(d['packages']), len(inv['packages']))

    def test_windows_agent_collects_inventory(self):
        src = (ROOT / 'src/agent-release/windows-agent.ps1').read_text()
        self.assertIn('function Get-HxInventory', src)
        self.assertIn("$inv=Get-HxInventory;$inv.host=$hostName;$inv.kind='windows'", src)
        # tools/release.py reads the update number from the first version='x.y.z' in the file: the inventory adds none.
        inv = src[src.index('function Get-HxInventory'):src.index('function Test-HxCommandEnvelope')]
        self.assertNotIn("version='", inv)


class Matching(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(TMP / 'state', ignore_errors=True); shutil.rmtree(TMP / 'ops', ignore_errors=True)
        z = TMP / 'state' / 'feeds' / 'osv'; z.mkdir(parents=True)
        osv_zip(z / 'Debian_all.zip', [deb_record('CVE-2026-1001', 'openssh', '1:9.2p1-2+deb12u3'), deb_record('CVE-2026-1002', 'openssh', None),
                                        deb_record('CVE-2026-1003', 'glibc', '2.36-9+deb12u7', urgency='unimportant'),
                                        deb_record('CVE-2026-1004', 'openssh', '1:9.7p1-7', eco='Debian:13'), deb_record('CVE-2026-1005', 'zlib', '1:1.2.13.dfsg-1', vector=None, urgency='high')])
        H.atomic(H.FEEDS / 'meta.json', json.dumps({H.OSV_BUCKET + 'Debian/all.zip': {'checked': time.time()}}))
        self.cfg = H.settings(); self.cfg.update(enabled=True); self.cfg['feeds'].update(msrc=False, kev=False, epss=False)
        self.web = linux_host('WEB01', [('openssh-server', '1:9.2p1-2+deb12u2', 'amd64', 'openssh', '1:9.2p1-2+deb12u2', ''),
                                         ('openssh-client', '1:9.2p1-2+deb12u2', 'amd64', 'openssh', '1:9.2p1-2+deb12u2', ''),
                                         ('libc6', '2.36-9+deb12u4', 'amd64', 'glibc', '2.36-9+deb12u4', ''), ('zlib1g', '1:1.2.13.dfsg-1', 'amd64', 'zlib', '1:1.2.13.dfsg-1', '')])

    def test_linux_findings(self):
        res, cov, status, kev, epss = H.run_match(self.cfg, [self.web, linux_host('ALP01', [], ident='alpine', version_id='3.20.3')], NOW)
        self.assertTrue(status['osv:Debian']['ok'])
        found = {f['cve']: f for f in res['WEB01']}
        self.assertEqual(set(found), {'CVE-2026-1001', 'CVE-2026-1002'})  # unimportant, other release and fixed versions left out
        self.assertEqual(found['CVE-2026-1001']['fixed'], '1:9.2p1-2+deb12u3')
        self.assertEqual(found['CVE-2026-1001']['binaries'], ['openssh-client', 'openssh-server'])
        self.assertIsNone(found['CVE-2026-1002']['fixed'])
        self.assertIn('not covered', cov['ALP01'])
        fix = H.remediation(found['CVE-2026-1001'], 'WEB01')
        self.assertEqual(fix['command'], 'apt-get update && apt-get install --only-upgrade openssh-client openssh-server')

    def test_store_alert_and_resolve(self):
        sent = []
        def send(subject, body, severity=None): sent.append((subject, body, severity)); return 'SMTP sent'
        kev = {'CVE-2026-1002': dict(added='2026-12-01', due='2026-12-22', ransomware=False, action='Apply mitigations', name='x')}
        res, cov, status, _, _ = H.run_match(self.cfg, [self.web], NOW)
        con = H.vuln_db(); H.record(con, res, set(res), NOW)
        data = H.snapshot(con, res, cov, status, {}, {}, [self.web], self.cfg, NOW)
        self.assertEqual(data['summary']['fixable'], 1); self.assertEqual(data['summary']['no_fix'], 1)
        c = {x['cve']: x for x in data['cves']}
        self.assertEqual(c['CVE-2026-1001']['level'], 'critical')
        self.assertEqual(H.notify(con, data['cves'], self.cfg, NOW, send), 'SMTP sent')
        self.assertEqual(len(sent), 1); self.assertIn('CVE-2026-1001', sent[0][1]); self.assertNotIn('CVE-2026-1002', sent[0][1])  # no fix, not exploited
        self.assertEqual(sent[0][2], 'critical'); self.assertIn('Nothing has been changed', sent[0][1])
        self.assertIsNone(H.notify(con, data['cves'], self.cfg, NOW, send))  # once only
        # CISA adds the unfixed one to KEV: it now alerts, as critical.
        data = H.snapshot(con, res, cov, status, kev, {}, [self.web], self.cfg, NOW + 60)
        H.notify(con, data['cves'], self.cfg, NOW + 60, send)
        self.assertEqual(len(sent), 2); self.assertIn('CVE-2026-1002 [CRITICAL] Known exploited (CISA KEV, due 2026-12-22)', sent[1][1])
        # The host is patched: the next run resolves the finding by itself.
        patched = dict(self.web, packages=[(n, '1:9.2p1-2+deb12u3', a, s, '1:9.2p1-2+deb12u3', '') if s == 'openssh' else (n, v, a, s, sv, '') for n, v, a, s, sv, _ in self.web['packages']])
        res2, cov2, status2, _, _ = H.run_match(self.cfg, [patched], NOW + 3600)
        H.record(con, res2, set(res2), NOW + 3600)
        data = H.snapshot(con, res2, cov2, status2, kev, {}, [patched], self.cfg, NOW + 3600)
        self.assertEqual([x['cve'] for x in data['cves']], ['CVE-2026-1002'])
        self.assertEqual([r['cve'] for r in data['resolved']], ['CVE-2026-1001']); self.assertEqual(data['summary']['mttr_days'], round(3600 / 86400, 1))
        # A host that was not evaluated keeps its open findings (it may just be offline).
        H.record(con, {}, set(), NOW + 7200)
        self.assertEqual(con.execute('SELECT count(*) FROM findings WHERE resolved_at IS NULL').fetchone()[0], 1)

    def test_accepted_risk_and_fix_by(self):
        sent = []
        def send(subject, body, severity=None): sent.append(body); return 'sent'
        res, cov, status, _, _ = H.run_match(self.cfg, [self.web], NOW)
        con = H.vuln_db(); H.record(con, res, set(res), NOW)
        data = H.snapshot(con, res, cov, status, {}, {}, [self.web], self.cfg, NOW, accepted=({}, []))
        c = {x['cve']: x for x in data['cves']}
        self.assertEqual(c['CVE-2026-1001']['due'], NOW + 7 * 86400); self.assertFalse(c['CVE-2026-1001']['overdue'])
        self.assertIsNone(c['CVE-2026-1002']['due'])  # no fix and not exploited: no target yet
        # Accepted on WEB01 until tomorrow: not open, not alerted, listed last.
        acc = {('CVE-2026-1001', 'WEB01'): dict(cve='CVE-2026-1001', host='WEB01', reason='Not exposed', by='admin', until=NOW + 86400, created=NOW)}
        data = H.snapshot(con, res, cov, status, {}, {}, [self.web], self.cfg, NOW, accepted=(acc, []))
        c = {x['cve']: x for x in data['cves']}
        self.assertTrue(c['CVE-2026-1001']['accepted']); self.assertEqual(data['cves'][-1]['cve'], 'CVE-2026-1001')
        self.assertEqual(data['summary']['cves'], 1); self.assertEqual(data['summary']['accepted'], 1); self.assertEqual(data['summary']['fixable_critical'], 0)
        self.assertIsNone(H.notify(con, data['cves'], self.cfg, NOW, send)); self.assertEqual(sent, [])
        # The acceptance ends and the target has passed: overdue, and it alerts.
        later = NOW + 8 * 86400
        data = H.snapshot(con, res, cov, status, {}, {}, [self.web], self.cfg, later, accepted=({}, []))
        self.assertEqual(data['summary']['overdue'], 1)
        self.assertEqual(H.notify(con, data['cves'], self.cfg, later, send), 'sent')
        # Once a day, a reminder lists what is overdue.
        rem = []
        path = TMP / 'state' / 'reminder.json'
        self.assertEqual(H.overdue_reminder(data, self.cfg, later, lambda s, b, severity=None: rem.append(s) or 'ok', path), 'ok')
        self.assertIn('1 vulnerability past the fix-by date on 1 device', rem[0])
        self.assertIsNone(H.overdue_reminder(data, self.cfg, later + 3600, lambda s, b, severity=None: rem.append(s), path))
        # A CISA due date earlier than the target wins.
        self.assertLess(H.due_date(NOW, 'low', dict(due=time.strftime('%Y-%m-%d', time.localtime(NOW + 3 * 86400))), self.cfg['sla']), NOW + 4 * 86400)

    def test_detection_template_mitigation(self):
        self.assertEqual(H.exposure('CVE-2024-6387', 'linux', {'sshd.logingracetime': '0'})['state'], 'mitigated')
        res, cov, status, _, _ = H.run_match(self.cfg, [self.web], NOW)
        con = H.vuln_db(); H.record(con, res, set(res), NOW)
        orig = H.exposure
        H.exposure = lambda cve, kind, facts: dict(state='mitigated', text='test') if cve == 'CVE-2026-1001' else None
        try: data = H.snapshot(con, res, cov, status, {}, {}, [self.web], self.cfg, NOW, accepted=({}, []), facts={'WEB01': {}})
        finally: H.exposure = orig
        c = {x['cve']: x for x in data['cves']}
        self.assertEqual(c['CVE-2026-1001']['hosts'][0]['exposure']['state'], 'mitigated')
        self.assertIsNone(H.notify(con, data['cves'], self.cfg, NOW, lambda *a, **k: 'sent'))  # mitigated: listed, not alerted

    def test_device_risk_ranking(self):
        res, cov, status, _, _ = H.run_match(self.cfg, [self.web], NOW)
        con = H.vuln_db(); H.record(con, res, set(res), NOW)
        data = H.snapshot(con, res, cov, status, {}, {}, [self.web], self.cfg, NOW, accepted=({}, []))
        p = data['hosts']['WEB01']
        self.assertEqual((p['open'], p['critical'], p['fixable'], p['no_fix'], p['kind']), (2, 2, 1, 1, 'linux'))
        self.assertEqual(p['top'][0], 'CVE-2026-1001')
        self.assertTrue(0 < p['score'] <= 100); self.assertIn(p['risk'], H.LEVELS)
        # Known exploitation and overdue fixes raise the score; accepted risks leave it.
        kev = {'CVE-2026-1002': dict(added='2026-12-01', due='2026-12-22', ransomware=False, action='x', name='x')}
        worse = H.snapshot(con, res, cov, status, kev, {}, [self.web], self.cfg, NOW + 8 * 86400, accepted=({}, []))['hosts']['WEB01']
        self.assertGreater(worse['score'], p['score']); self.assertEqual(worse['kev'], 1); self.assertGreaterEqual(worse['overdue'], 1)
        self.assertIn('1 known exploited', worse['why'])
        acc = {(c, '*'): dict(cve=c, host='', reason='x', by='admin', until=NOW + 86400, created=NOW) for c in ('CVE-2026-1001', 'CVE-2026-1002')}
        data = H.snapshot(con, res, cov, status, {}, {}, [self.web], self.cfg, NOW, accepted=(acc, []))
        self.assertEqual(data['hosts'], {}); self.assertEqual(data['summary']['hosts_high_risk'], 0)

    def test_risk_score_ordering(self):
        h = lambda host, **k: dict(dict(host=host, accepted=None, overdue=False, exposure=None, kind='linux'), **k)
        c = lambda cve, level, hosts, kev=None, no_fix=False: dict(cve=cve, level=level, kev=kev, exploited=False, no_fix=no_fix, hosts=hosts)
        mediums = [c('CVE-2026-%04d' % i, 'medium', [h('BULK01')]) for i in range(10)]
        exploited = [c('CVE-2026-9%03d' % i, 'critical', [h('EDGE01', exposure=dict(state='exposed'))], kev={'due': ''}) for i in range(3)]
        r = H.device_risk(mediums + exploited + [c('CVE-2026-8000', 'low', [h('QUIET01')])])
        self.assertGreater(r['EDGE01']['score'], r['BULK01']['score']); self.assertGreater(r['BULK01']['score'], r['QUIET01']['score'])
        self.assertEqual(r['EDGE01']['risk'], 'critical'); self.assertEqual(r['QUIET01']['risk'], 'low'); self.assertEqual(r['EDGE01']['exposed'], 3)
        self.assertLessEqual(H.device_risk([c('CVE-2026-%04d' % i, 'critical', [h('X')], kev={'due': ''}) for i in range(500)])['X']['score'], 100)

    def test_off_by_default(self):
        self.assertFalse(H.settings()['enabled'])
        self.assertFalse(H.settings()['feeds']['nvd'])


class Windows(unittest.TestCase):
    def test_parse_and_match(self):
        doc = H.msrc_parse(CVRF)
        self.assertEqual(doc['id'], '2026-Dec'); self.assertEqual([v['cve'] for v in doc['vulns']], ['CVE-2026-50001', 'CVE-2026-50002'])
        found, product = H.match_windows([doc], win_host('FS01', 2966))
        self.assertEqual(product, 'Windows Server 2022')
        f = {x['cve']: x for x in found}
        self.assertEqual(set(f), {'CVE-2026-50001'})  # 2966 >= 2900 already fixes CVE-2026-50002
        self.assertEqual((f['CVE-2026-50001']['fixed'], f['CVE-2026-50001']['kb'], f['CVE-2026-50001']['exploited']), ('10.0.20348.3000', 'KB5049999', True))
        lvl, score, why = H.rank(f['CVE-2026-50001'], {}, {})
        self.assertEqual((lvl, score), ('critical', 7.8)); self.assertIn('Known exploited (Microsoft)', why)
        self.assertEqual(H.match_windows([doc], win_host('FS02', 3000))[0], [])
        core = win_host('FS03', 100, installation='Server Core')
        self.assertEqual(H.windows_products(core), ['Windows Server 2022 (Server Core installation)'])
        self.assertEqual({x['cve'] for x in H.match_windows([doc], core)[0]}, {'CVE-2026-50001'})
        client = win_host('PC01', 2500, caption='Microsoft Windows 11 Pro', build='26100')
        self.assertEqual(H.windows_products(client), ['Windows 11 Version 24H2 for x64-based Systems'])
        self.assertEqual([x['fixed'] for x in H.match_windows([doc], client)[0]], ['10.0.26100.2600'])
        self.assertIsNone(H.match_windows([doc], dict(win_host('FS04', ''), os={'caption': 'Microsoft Windows Server 2022 Standard', 'build': '20348'}))[0])
        self.assertIn('Install KB5049999', H.remediation(f['CVE-2026-50001'], 'FS01')['text'])


class Dashboard(unittest.TestCase):
    def test_inventory_store_and_api(self):
        shutil.rmtree(TMP / 'ops', ignore_errors=True); (TMP / 'ops').mkdir(parents=True)
        web = linux_host('WEB01', [('openssh-server', '1:9.2p1-2+deb12u2', 'amd64', 'openssh', '1:9.2p1-2+deb12u2', ''), ('100%_tool', '1', 'all', '100%_tool', '1', '')])
        rows = H.write_inventory({'WEB01': 'linux', 'FS01': 'windows', 'NEW01': 'linux'}, [web, win_host('FS01', 2966)], NOW)
        self.assertEqual({r['name']: r.get('waiting', False) for r in rows}, {'WEB01': False, 'FS01': False, 'NEW01': True})
        os.environ['HX4_STATE'] = str(TMP / 'ops')
        ops = load('src/ops/ops4.py', 'hx_ops4_inventory_test'); ops.INVENTORY_DB = TMP / 'ops' / 'inventory.db'
        d = ops.inventory_host('WEB01')
        self.assertEqual((d['found'], d['os_label'], len(d['packages'])), (True, 'Debian GNU/Linux 12 (bookworm)', 2))
        self.assertEqual([r['host'] for r in ops.inventory_search('openssh')['rows']], ['WEB01'])
        self.assertEqual([r['name'] for r in ops.inventory_search('7-zip')['rows']], ['7-Zip 24.08 (x64)'])
        self.assertEqual([r['name'] for r in ops.inventory_search('0%_')['rows']], ['100%_tool'])  # LIKE wildcards are literal
        self.assertEqual(ops.inventory_search('%%')['rows'], [])
        for bad in ('x', 'a' * 81):
            with self.assertRaises(ValueError): ops.inventory_search(bad)
        with self.assertRaises(ValueError): ops.inventory_host('../etc')
        self.assertFalse(ops.inventory_host('NOPE')['found'])

    def test_pages(self):
        html = (ROOT / 'src/ops/web/index.html').read_text()
        for x in ('data-tab="vulnerabilities"', 'data-tab="inventory"', 'data-tab="int-vuln"', '<section id="vulnerabilities"', '/vuln.js?v=', 'integrations/?only=vuln'):
            self.assertIn(x, html)
        js = (ROOT / 'src/ops/web/vuln.js').read_text()
        self.assertNotIn('innerHTML', js); self.assertIn('/api/vulnerabilities', js)
        self.assertIn('Devices by risk', html); self.assertIn('id="vx-risk"', html); self.assertIn('device-risk.csv', js)
        self.assertIn('This product uses the NVD API but is not endorsed or certified by the NVD.', ' '.join(H.ATTRIBUTION))


class FeedSettings(unittest.TestCase):
    def setUp(self):
        d = TMP / 'integrations'; shutil.rmtree(d, ignore_errors=True)
        os.environ['HX_INTEGRATIONS_DIR'] = str(d); os.environ['HX_VULN_SNAPSHOT'] = str(TMP / 'snap.json')
        self.S = load('src/command/vuln_settings.py', 'hx_vuln_settings_test'); self.S.start_run = lambda: True
        self.logs = []

    def test_save_and_secret(self):
        S = self.S; log = lambda who, text: self.logs.append(text)
        self.assertFalse(S.public()['enabled'])
        body = dict(feeds=dict(osv=True, msrc=True, kev=True, epss=False, nvd=True), notify='critical', msrc_months=12, hide_unimportant=True, nvd_api_key='abcdef01-2345-6789-abcd-ef0123456789')
        out = S.handle('vuln/save', body, 'admin @ 192.0.2.5', log)
        self.assertTrue(out['enabled']); self.assertTrue(out['nvd_key_set']); self.assertNotIn('nvd_api_key', out)
        self.assertEqual(oct(S.FILE.stat().st_mode & 0o777), '0o600')
        saved = json.loads(S.FILE.read_text()); self.assertEqual(saved['nvd_api_key'], 'abcdef01-2345-6789-abcd-ef0123456789')
        S.handle('vuln/save', dict(body, nvd_api_key=''), 'admin', log)  # empty keeps the key
        self.assertTrue(S.public()['nvd_key_set'])
        S.handle('vuln/save', dict(body, nvd_api_key='', clear_nvd_key=True), 'admin', log)
        self.assertFalse(S.public()['nvd_key_set'])
        for bad in (dict(body, feeds=dict(osv=False, msrc=False)), dict(body, notify='loud'), dict(body, msrc_months=0), dict(body, nvd_api_key='bad key!')):
            with self.assertRaises(S.Problem): S.handle('vuln/save', bad, 'admin', log)
        S.handle('vuln/off', {}, 'admin', log); self.assertFalse(S.public()['enabled'])
        with self.assertRaises(S.Problem): S.handle('vuln/run', {}, 'admin', log)
        self.assertTrue(any('turned on' in x for x in self.logs))
        # The collector reads the same file.
        cfg = H.settings(S.FILE); self.assertFalse(cfg['enabled']); self.assertEqual(cfg['notify'], 'critical'); self.assertEqual(cfg['msrc_months'], 12)

    def test_accept_risk(self):
        S = self.S; log = lambda who, text: self.logs.append(text)
        e = S.handle('vuln/accept', dict(cve='CVE-2026-1001', host='WEB01', reason='  Not exposed;\nfix in next window ', days=30), 'admin @ 192.0.2.5', log)['exception']
        self.assertEqual(e['reason'], 'Not exposed; fix in next window'); self.assertEqual(oct(S.EXCEPTIONS.stat().st_mode & 0o777), '0o600')
        S.handle('vuln/accept', dict(cve='CVE-2026-1001', host='WEB01', reason='Longer wait', days=90), 'admin', log)  # replaces
        S.handle('vuln/accept', dict(cve='CVE-2026-1002', host='', reason='Every device', days=1), 'admin', log)
        active, expired = H.exceptions(time.time(), S.EXCEPTIONS)
        self.assertEqual(set(active), {('CVE-2026-1001', 'WEB01'), ('CVE-2026-1002', '*')}); self.assertEqual(active[('CVE-2026-1001', 'WEB01')]['reason'], 'Longer wait')
        active, expired = H.exceptions(time.time() + 2 * 86400, S.EXCEPTIONS)
        self.assertEqual(set(active), {('CVE-2026-1001', 'WEB01')}); self.assertEqual([x['cve'] for x in expired], ['CVE-2026-1002'])
        for bad in (dict(cve='x; rm', host='', reason='ok ok', days=30), dict(cve='CVE-2026-1001', host='../etc', reason='ok ok', days=30),
                    dict(cve='CVE-2026-1001', host='', reason='no', days=30), dict(cve='CVE-2026-1001', host='', reason='ok ok', days=366), dict(cve='CVE-2026-1001', host='', reason='ok ok', days='30')):
            with self.assertRaises(S.Problem): S.handle('vuln/accept', bad, 'admin', log)
        S.handle('vuln/unaccept', dict(cve='CVE-2026-1001', host='WEB01'), 'admin', log)
        with self.assertRaises(S.Problem): S.handle('vuln/unaccept', dict(cve='CVE-2026-1001', host='WEB01'), 'admin', log)
        self.assertTrue(any('risk accepted' in x for x in self.logs))

    def test_fix_by_targets(self):
        S = self.S; log = lambda who, text: None
        body = dict(feeds=dict(osv=True), notify='high', msrc_months=6, sla=dict(critical=3, high=14, medium=60, low=120))
        S.handle('vuln/save', body, 'admin', log); self.assertEqual(H.settings(S.FILE)['sla'], dict(critical=3, high=14, medium=60, low=120))
        S.handle('vuln/save', dict(body, sla=None), 'admin', log); self.assertEqual(S.load()['sla']['critical'], 3)  # left out: kept
        with self.assertRaises(S.Problem): S.handle('vuln/save', dict(body, sla=dict(critical=0, high=14, medium=60, low=120)), 'admin', log)


if __name__ == '__main__': unittest.main()
