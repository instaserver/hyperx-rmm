"""Vulnerability Intelligence 1.1: Proxmox and Synology advisories, container images on Docker hosts, offline signed
feed bundles, and the new settings."""
import base64, gzip, importlib.util, json, os, pathlib, shutil, sys, tarfile, tempfile, time, unittest, zipfile
from helpers import ROOT

TMP = pathlib.Path(tempfile.mkdtemp())
os.environ.update(HX_VULN_STATE=str(TMP / 'state'), HX_VULN_OPS=str(TMP / 'ops'), HX_VULN_SETTINGS=str(TMP / 'none.json'), HX_INTEGRATIONS_DIR=str(TMP / 'int'))
for p in ('src/ops/vuln', 'src/ops/sentinel', 'src/common', 'src/command'):
    if str(ROOT / p) not in sys.path: sys.path.insert(0, str(ROOT / p))


def load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


V = load('src/ops/vuln/hxversion.py', 'hx_version_cov')
H = load('src/ops/vuln/hxvuln.py', 'hx_vuln_cov')
A = load('src/ops/vuln/hxadvisories.py', 'hx_adv_cov')
C = load('src/ops/vuln/hxcontainers.py', 'hx_containers_cov')
B = load('src/ops/vuln/hxbundle.py', 'hx_bundle_cov')
NOW = 1.8e9
OPENSSL = shutil.which('openssl')

PVE_URL = 'https://forum.proxmox.com/threads/proxmox-virtual-environment-security-advisories.149331/'
PVE_PAGE = '''<html><body>
<article class="message message--post" data-author="ProxmoxSecurityAdvisory" data-content="post-700001" id="js-post-700001">
<div class="message-content"><div class="bbWrapper"><b>PSA-2025-00010-1: libtpms vulnerabilities</b><br /><br />
<b>Advisory date:</b> 2025-06-23<br /><b>Packages:</b> libtpms0<br /><b>Details:</b><br />Out-of-bounds read in the TPM 2.0 emulation &gt; guest crash.<br /><br />
<b>Fixed:</b><br />libtpms0 &gt;= 0.9.7+pve1<br /><br /><b>References:</b><br /><a href="https://example.com">CVE-2025-49133</a><br />CVE-2025-2884</div>
<aside class="message-signature"><div class="bbWrapper">Best regards, PSA-1999-00000-9 Fixed: x &gt;= 1</div></aside></div></article>
<article class="message message--post" data-content="post-700002"><div class="bbWrapper">PSA-2026-00012-1: corosync<br>Advisory date: 2026-04-15<br>
Packages: corosync<br>Details: Crafted packets crash corosync.<br>Fixed:<br>PVE 8.x: corosync &gt;= 3.1.9-pve2<br>corosync &gt;= 3.1.10-pve2 (PVE 9.x)<br>References: CVE-2026-35091</div></article>
<article class="message message--post" data-content="post-700003"><div class="bbWrapper">PSA-2026-00012-2: corosync (revised)<br>Advisory date: 2026-04-16<br>
Packages: corosync<br>Details: Crafted packets crash corosync.<br>Fixed:<br>PVE 8.x: corosync &gt;= 3.1.9-pve2<br>corosync &gt;= 3.1.10-pve3 (PVE 9.x)<br>References: CVE-2026-35091</div></article>
<article class="message message--post" data-content="post-700004"><div class="bbWrapper">PSA-2025-00009-1: pve-manager XSS<br>Packages: pve-manager<br>Details: Stored XSS.<br>Fixed: pve-manager &gt;= 8.3.6, libpve-common-perl &gt;= 8.3.1</div></article>
<article class="message message--post" data-content="post-700005"><div class="bbWrapper">Thanks for the update!</div></article>
<div class="pageNav"><a href="/threads/proxmox-virtual-environment-security-advisories.149331/page-2">2</a><a href="/threads/proxmox-virtual-environment-security-advisories.149331/page-3">3</a></div>
</body></html>'''

SYN_RSS = '''<?xml version="1.0" encoding="utf-8" ?><rss version="2.0"><channel><title>Synology Security Advisory</title>
<item><title>Synology-SA-26:20 NGINX2Root</title><link>https://www.synology.com/en-global/security/advisory/Synology_SA_26_20</link>
<description><![CDATA[Multiple vulnerabilities: CVE-2026-123007 allows remote attackers ...]]></description><pubDate>Thu, 03 Dec 2026 14:57:55 +0800</pubDate></item>
<item><title>Not an advisory</title><link>https://www.example.com/x</link></item>
<item><title>Synology-SA-26:21 Elsewhere</title><link>https://www.example.com/security/advisory/Synology_SA_26_21</link></item>
</channel></rss>'''

SYN_PAGE = '''<html><body><h1>Synology-SA-26:20 NGINX2Root</h1><p>Severity</p><p>Critical</p>
<h2>Affected Products</h2><table><thead><tr><th>Product</th><th>Severity</th><th>Fixed Release Availability</th></tr></thead><tbody>
<tr><td>DSM 7.4</td><td>Critical</td><td>Upgrade to 7.4.1-90080-2 or above.</td></tr>
<tr><td>DSM 7.2.2</td><td>Important</td><td>Upgrade to 7.2.2-72806-4 or above.</td></tr>
<tr><td>DSM 7.2</td><td>Important</td><td>Upgrade to 7.2.2-72806-4 or above.</td></tr>
<tr><td>DSM 7.1</td><td>Important</td><td>Ongoing</td></tr>
<tr><td>SRM 1.3</td><td>-</td><td>Not affected</td></tr></tbody></table>
<h2>Detail</h2><p>CVE-2026-123007</p><p>Severity: Important</p><p>CVSS3 Base Score: 8.1</p><p>CVSS3 Vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H</p></body></html>'''


def pve_host(name, version, pkgs):
    return dict(host=name, kind='linux', received=NOW, sampled=NOW, manager='dpkg', kernel='', hardware={}, hotfixes=[], truncated=False,
                os={'id': 'debian', 'version_id': '13', 'product': 'Proxmox VE', 'product_version': version}, packages=[(n, v, 'amd64', n, v, '') for n, v in pkgs])


def osv_zip(path, records):
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, 'w') as z:
        for r in records: z.writestr(r['id'] + '.json', json.dumps(r))


def osv_record(cve, eco, pkg, fixed):
    return {'id': cve, 'affected': [{'package': {'name': pkg, 'ecosystem': eco}, 'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}] + ([{'fixed': fixed}] if fixed else [])}]}],
            'details': 'Test ' + pkg, 'published': '2026-11-01T00:00:00Z', 'references': []}


def scan_output(containers, images, pending=()):
    d = dict(containers=containers, images=images, pending=list(pending))
    return 'some output\nHXSCAN ' + base64.b64encode(gzip.compress(json.dumps(d).encode())).decode() + '\n'


IMG_A = 'sha256:' + 'a' * 64
IMG_D = 'sha256:' + 'd' * 64
IMG_R = 'sha256:' + 'e' * 64


class ApkVersions(unittest.TestCase):
    def test_apk(self):
        for a, b, want in [('1.2.3-r0', '1.2.3-r1', -1), ('3.3.2-r0', '3.3.10-r0', -1), ('1.2_rc1-r0', '1.2-r0', -1), ('1.2_p1-r0', '1.2-r0', 1),
                           ('1.2a-r0', '1.2-r0', 1), ('8.11.1-r0', '8.11.1-r0', 0), ('2.40-r3', '2.40.1-r0', -1), ('1.37.0-r12', '1.37.0-r14', -1)]:
            self.assertEqual(V.compare('apk', a, b), want, (a, b))
        with self.assertRaises(ValueError): V.compare('apk', 'not a version', '1.0')


class Proxmox(unittest.TestCase):
    def test_parse_page(self):
        found = A.proxmox_parse_page(PVE_PAGE, 'Proxmox VE', PVE_URL)
        self.assertEqual([a['id'] for a in found], ['PSA-2025-00010-1', 'PSA-2026-00012-1', 'PSA-2026-00012-2', 'PSA-2025-00009-1'])  # the signature is not a post
        a = found[0]
        self.assertEqual(a['cves'], ['CVE-2025-2884', 'CVE-2025-49133']); self.assertEqual(a['published'], '2025-06-23')
        self.assertEqual(a['fixes'], [dict(package='libtpms0', fixed='0.9.7+pve1', product='', major='')]); self.assertEqual(a['url'], 'https://forum.proxmox.com/posts/700001/')
        self.assertEqual([(f['package'], f['fixed'], f['product'], f['major']) for f in found[2]['fixes']], [('corosync', '3.1.9-pve2', 'PVE', '8'), ('corosync', '3.1.10-pve3', 'PVE', '9')])
        self.assertEqual({f['package'] for f in found[3]['fixes']}, {'pve-manager', 'libpve-common-perl'})
        self.assertEqual(A.proxmox_last_page(PVE_PAGE, PVE_URL), 3)

    def test_match(self):
        adv = A.proxmox_merge({}, A.proxmox_parse_page(PVE_PAGE, 'Proxmox VE', PVE_URL))
        self.assertEqual(adv['PSA-2026-00012']['revision'], 2)  # the revision replaces the first post
        h9 = pve_host('PVE01', '9.0.3', [('corosync', '3.1.10-pve2'), ('libtpms0', '0.9.6-1'), ('pve-manager', '9.0.3'), ('libpve-common-perl', '9.0.1')])
        got = {(f['cve'], f['package']): f for f in A.match_proxmox(adv, h9)}
        self.assertEqual(set(got), {('CVE-2025-2884', 'libtpms0'), ('CVE-2025-49133', 'libtpms0'), ('CVE-2026-35091', 'corosync')})
        self.assertEqual(got[('CVE-2026-35091', 'corosync')]['fixed'], '3.1.10-pve3')  # the PVE 9 line, not the lower PVE 8 one
        self.assertEqual(got[('CVE-2026-35091', 'corosync')]['source'], 'proxmox:PSA-2026-00012-2')
        h8 = pve_host('PVE02', '8.4.1', [('corosync', '3.1.9-pve1'), ('pve-manager', '8.3.5')])
        got = {(f['cve'], f['package']): f for f in A.match_proxmox(adv, h8)}
        self.assertEqual(got[('CVE-2026-35091', 'corosync')]['fixed'], '3.1.9-pve2')
        self.assertIn(('PSA-2025-00009', 'pve-manager'), got)  # no CVE: listed under the PSA number
        plain = dict(h8, os={'id': 'debian', 'version_id': '12'})
        self.assertEqual(A.match_proxmox(adv, plain), [])  # not a Proxmox host

    def test_run_match_scope(self):
        shutil.rmtree(TMP / 'state', ignore_errors=True)
        d = H.FEEDS / 'proxmox'; d.mkdir(parents=True)
        (d / 'advisories.json').write_text(json.dumps(A.proxmox_merge({}, A.proxmox_parse_page(PVE_PAGE, 'Proxmox VE', PVE_URL))))
        cfg = H.settings(); cfg.update(enabled=True, offline=True); cfg['feeds'].update(osv=False, msrc=False, kev=False, epss=False)
        H.OFFLINE = True
        try:
            scopes = set(); h = pve_host('PVE01', '9.0.3', [('corosync', '3.1.10-pve2')])
            res, cov, status, _, _ = H.run_match(cfg, [h], NOW, scopes)
        finally: H.OFFLINE = False
        self.assertTrue(status['proxmox']['ok']); self.assertEqual(scopes, {('PVE01', 'proxmox')})
        self.assertEqual([f['cve'] for f in res['PVE01']], ['CVE-2026-35091'])
        con = H.vuln_db(); H.record(con, {'PVE01': [dict(cve='CVE-2026-1', package='openssl', installed='1', fixed='2', source='osv:Debian:13', confidence='confirmed')]}, {('PVE01', 'agent')}, NOW)
        H.record(con, res, scopes, NOW + 60)  # the Proxmox check ran, OSV did not: the OSV finding stays open
        self.assertEqual(sorted(r[0] for r in con.execute('SELECT cve FROM findings WHERE resolved_at IS NULL')), ['CVE-2026-1', 'CVE-2026-35091'])


class Synology(unittest.TestCase):
    ADV = None

    def setUp(self):
        items = A.synology_rss(SYN_RSS)
        self.assertEqual([i['id'] for i in items], ['Synology-SA-26:20'])  # other hosts and non-advisories are ignored
        p = A.synology_parse_page(SYN_PAGE)
        self.adv = {items[0]['id']: dict(items[0], rows=p['rows'], vectors=p['vectors'], severity=p['severity'], published=A.rfc822_date(items[0]['updated']),
                                         cves=sorted(set(items[0]['cves']) | set(p['vectors'])))}

    def test_parse(self):
        a = self.adv['Synology-SA-26:20']
        self.assertEqual(a['cves'], ['CVE-2026-123007']); self.assertEqual(a['published'], '2026-12-03')
        self.assertEqual(a['vectors']['CVE-2026-123007'], 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H')
        self.assertEqual(len(a['rows']), 5); self.assertEqual(a['rows'][0], dict(product='DSM 7.4', severity='Critical', fixed='Upgrade to 7.4.1-90080-2 or above.'))
        self.assertEqual(A.nas_version('DSM 7.2.2-72806 Update 3'), ('DSM', (7, 2, 2), 72806, 3))
        self.assertIsNone(A.nas_version(''))

    def test_match(self):
        got = A.match_synology(self.adv, 'NAS01', 'DSM 7.2.2-72806 Update 3')
        self.assertEqual([(f['cve'], f['fixed'], f['words']) for f in got], [('CVE-2026-123007', '7.2.2-72806-4', 'important')])  # most specific row: DSM 7.2.2
        self.assertEqual(H.rank(dict(got[0], cvss=None), {}, {})[0], 'high')  # CVSS 8.1 from the vector
        self.assertEqual(A.match_synology(self.adv, 'NAS01', 'DSM 7.2.2-72806 Update 4'), [])
        self.assertEqual(A.match_synology(self.adv, 'NAS01', 'DSM 7.4.1-90080 Update 2'), [])
        self.assertEqual([f['fixed'] for f in A.match_synology(self.adv, 'NAS01', 'DSM 7.1.1-42962 Update 9')], [None])  # ongoing: affected, no fix
        self.assertEqual(A.match_synology(self.adv, 'NAS01', 'DSM 6.2.4-25556 Update 8'), [])  # no row for 6.2
        self.assertIsNone(A.match_synology(self.adv, 'NAS01', ''))
        fix = H.remediation(got[0], 'NAS01'); self.assertEqual(fix['kind'], 'nas'); self.assertIn('Control Panel > Update & Restore', fix['text'])

    def test_run_match_and_snapshot(self):
        shutil.rmtree(TMP / 'state', ignore_errors=True); shutil.rmtree(TMP / 'ops', ignore_errors=True)
        d = H.FEEDS / 'synology'; d.mkdir(parents=True); (d / 'advisories.json').write_text(json.dumps(self.adv))
        cfg = H.settings(); cfg.update(enabled=True); cfg['feeds'].update(osv=False, msrc=False, kev=False, epss=False)
        H.OFFLINE = True
        try:
            scopes = set(); nas = {'NAS01': dict(firmware='DSM 7.2.2-72806 Update 3', model='DS923+'), 'NAS02': dict(firmware='', model='')}
            res, cov, status, kev, epss = H.run_match(cfg, [], NOW, scopes, None, nas)
        finally: H.OFFLINE = False
        self.assertEqual(scopes, {('NAS01', 'nas')}); self.assertIn('not read yet', cov['NAS02'])
        con = H.vuln_db(); H.record(con, res, scopes, NOW)
        data = H.snapshot(con, res, cov, status, {}, {}, [], cfg, NOW, accepted=({}, []), nas=nas)
        h = data['cves'][0]['hosts'][0]
        self.assertEqual((h['host'], h['kind'], h['fixed']), ('NAS01', 'nas', '7.2.2-72806-4'))
        self.assertEqual(data['nas'], [dict(name='NAS01', model='DS923+', firmware='DSM 7.2.2-72806 Update 3', cves=1), dict(name='NAS02', model='', firmware='', cves=0)])

    def test_firmware_remembered_by_collector(self):
        S = load('src/common/hxsynology.py', 'hx_syn_cov')
        (TMP / 'int').mkdir(exist_ok=True); S.FILE = TMP / 'int' / 'synology.json'
        S.FILE.write_text(json.dumps({'systems': {'NAS01': {'url': 'https://nas01.example.com:5001', 'password': 'x'}, 'NAS02': {}}}))
        out = TMP / 'ops-syn.json'
        S.remember({'NAS01': dict(model='DS923+', firmware='DSM 7.2.2-72806 Update 3', checked=NOW)}, out)
        S.remember({'NAS02': dict(model='DS224+', firmware='DSM 7.2.1-69057 Update 5', checked=NOW)}, out)
        d = json.loads(out.read_text())['systems']
        self.assertEqual(set(d), {'NAS01', 'NAS02'}); self.assertNotIn('password', json.dumps(d)); self.assertNotIn('url', json.dumps(d))


class Containers(unittest.TestCase):
    CONTAINERS = [['web', 'nginx:1.27-alpine', IMG_A, 'running', 'shop'], ['db', 'debian:12-slim', IMG_D, 'exited', ''], ['rk', 'rockylinux:9-minimal', IMG_R, 'running', ''],
                  ['bad name;', 'x', IMG_A, 'running', ''], ['other', 'x', 'sha256:short', 'running', '']]
    IMAGES = {IMG_A: dict(os=dict(id='alpine', version_id='3.20.3', pretty_name='Alpine Linux v3.20'), m='apk', p=[['openssl', '3.3.2-r0', ['libssl3', 'libcrypto3']], ['busybox', '1.36.1-r31', ['busybox']]]),
              IMG_D: dict(os=dict(id='debian', version_id='12'), m='dpkg', p=[['glibc', '2.36-9+deb12u4', ['libc6']]]),
              IMG_R: dict(os=dict(id='rocky', version_id='9.5'), m='rpm', p=[])}

    def test_script(self):
        s = C.script({IMG_A, 'not an id'})
        self.assertIn(json.dumps([IMG_A]), s); self.assertNotIn('not an id', s)
        self.assertIn("'create', '--network', 'none'", s); self.assertIn("'rm', '-f', '-v'", s)
        self.assertNotIn("'start'", s); self.assertNotIn("'pull'", s); self.assertNotIn("'exec'", s)  # never runs or changes a container or image
        self.assertLess(len(C.script({'sha256:%064x' % i for i in range(C.MAX_IMAGES)}).encode()), 64 * 1024)  # Script Library body limit

    def test_parse_and_state(self):
        r = C.parse(scan_output(self.CONTAINERS, self.IMAGES, [IMG_D, 'junk']))
        self.assertEqual([c['name'] for c in r['containers']], ['web', 'db', 'rk']); self.assertEqual(r['containers'][0]['project'], 'shop')
        self.assertEqual(r['images'][IMG_A]['manager'], 'apk'); self.assertEqual(r['pending'], [IMG_D])
        with self.assertRaises(ValueError): C.parse('HXERR Docker is not installed on this device (no docker command)')
        with self.assertRaises(ValueError): C.parse('no marker')
        state = C.update({}, 'DOCKER01', r, NOW)
        self.assertEqual(C.due(state, ['DOCKER01', 'DOCKER02'], NOW + 60), ['DOCKER01', 'DOCKER02'])  # pending images, never scanned
        state['hosts']['DOCKER01']['pending'] = []
        self.assertEqual(C.due(state, ['DOCKER01'], NOW + 60), []); self.assertEqual(C.due(state, ['DOCKER01'], NOW + C.SCAN_EVERY), ['DOCKER01'])
        r2 = C.parse(scan_output([['db', 'debian:12-slim', IMG_D, 'running', '']], {}))
        C.update(state, 'DOCKER01', r2, NOW + 100)
        self.assertEqual(set(state['images']), {IMG_D})  # images no container uses any more are dropped

    def test_scan_host_through_broker(self):
        calls = []
        def call(req, timeout):
            calls.append(req); return dict(state='success', output=scan_output(self.CONTAINERS[:1], {IMG_A: self.IMAGES[IMG_A]}))
        r = C.scan_host('DOCKER01', set(), call)
        self.assertEqual(calls[0]['op'], 'run'); self.assertEqual(calls[0]['shell'], 'bash'); self.assertEqual(calls[0]['actor'], 'Vulnerability Intelligence')
        self.assertIn(IMG_A, r['images'])
        with self.assertRaises(RuntimeError): C.scan_host('DOCKER01', set(), lambda req, t: dict(state='error', message='DOCKER01: not reachable'))

    def test_matching(self):
        shutil.rmtree(TMP / 'state', ignore_errors=True); shutil.rmtree(TMP / 'ops', ignore_errors=True)
        osv_zip(H.FEEDS / 'osv' / 'Alpine_all.zip', [osv_record('CVE-2026-2001', 'Alpine:v3.20', 'openssl', '3.3.3-r0'), osv_record('CVE-2026-2002', 'Alpine:v3.20', 'busybox', None),
                                                     osv_record('CVE-2026-2003', 'Alpine:v3.21', 'openssl', '3.3.9-r0')])
        osv_zip(H.FEEDS / 'osv' / 'Debian_all.zip', [dict(osv_record('DEBIAN-CVE-2026-2004', 'Debian:12', 'glibc', '2.36-9+deb12u7'), upstream=['CVE-2026-2004'])])
        state = C.update({}, 'DOCKER01', C.parse(scan_output(self.CONTAINERS, self.IMAGES)), NOW)
        recs = H.image_records(state)
        self.assertEqual([(r[1], r[4]) for r in recs if r[4]], [(IMG_R, 'rpm-based images are not read yet')])
        cfg = H.settings(); cfg.update(enabled=True); cfg['feeds'].update(msrc=False, kev=False, epss=False, proxmox=False, synology=False)
        H.OFFLINE = True
        try:
            scopes = set(); res, cov, status, _, _ = H.run_match(cfg, [], NOW, scopes, recs, {})
        finally: H.OFFLINE = False
        self.assertTrue(status['osv:Alpine']['ok']); self.assertEqual(scopes, {('DOCKER01', 'image')})
        got = {(f['cve'], f['package']): f for f in res['DOCKER01']}
        self.assertEqual(set(got), {('CVE-2026-2001', 'openssl in nginx:1.27-alpine'), ('CVE-2026-2002', 'busybox in nginx:1.27-alpine'), ('CVE-2026-2004', 'glibc in debian:12-slim')})
        f = got[('CVE-2026-2001', 'openssl in nginx:1.27-alpine')]
        self.assertTrue(f['source'].startswith('image:osv:')); self.assertEqual(f['image']['containers'][0]['project'], 'shop')
        fix = H.remediation(f, 'DOCKER01')
        self.assertEqual(fix['kind'], 'image'); self.assertIn('3.3.3-r0', fix['text']); self.assertIn('docker compose pull', fix['text']); self.assertNotIn('command', fix)
        con = H.vuln_db(); H.record(con, res, scopes, NOW)
        data = H.snapshot(con, res, cov, status, {}, {}, [], cfg, NOW, accepted=({}, []), images=recs)
        rows = {r['image']: r for r in data['containers']}
        self.assertEqual(rows['nginx:1.27-alpine']['cves'], 2); self.assertFalse(rows['rockylinux:9-minimal']['checked'])
        # The image is replaced by a patched one: its findings resolve; the host's own (agent) findings are not touched.
        H.record(con, {'DOCKER01': [dict(cve='CVE-2026-9', package='bash', installed='1', fixed='2', source='osv:Debian:12', confidence='confirmed')]}, {('DOCKER01', 'agent')}, NOW + 1)
        patched = json.loads(json.dumps(self.IMAGES)); patched[IMG_A]['p'][0][1] = '3.3.3-r0'
        C.update(state, 'DOCKER01', C.parse(scan_output(self.CONTAINERS, patched)), NOW + 2); state['images'][IMG_A]['packages'][0][1] = '3.3.3-r0'
        H.OFFLINE = True
        try:
            scopes = set(); res, *_ = H.run_match(cfg, [], NOW + 3600, scopes, H.image_records(state), {})
        finally: H.OFFLINE = False
        H.record(con, res, scopes, NOW + 3600)
        open_ = sorted(r[0] for r in con.execute('SELECT cve FROM findings WHERE resolved_at IS NULL'))
        self.assertEqual(open_, ['CVE-2026-2002', 'CVE-2026-2004', 'CVE-2026-9'])


@unittest.skipUnless(OPENSSL, 'openssl is needed for bundle signatures')
class Bundles(unittest.TestCase):
    def setUp(self):
        self.d = pathlib.Path(tempfile.mkdtemp()); st = self.d / 'stage'
        (st / 'osv').mkdir(parents=True); (st / 'msrc').mkdir()
        (st / 'kev.json').write_text('{"vulnerabilities": []}'); (st / 'osv' / 'Debian_all.zip').write_bytes(os.urandom(5000))
        (st / 'msrc' / '2026-Dec.json').write_text('{}')
        self.integ = self.d / 'int'; self.feeds = self.d / 'feeds'

    def make(self, name, created, key='key/signing.key'):
        return B.create(self.d / 'stage', self.d / name, self.d / key, dict(request={'osv': ['Debian:12']}), created)

    def test_round_trip_and_refusals(self):
        info = self.make('a.hxvuln', NOW)
        self.assertEqual(info['files'], 3); self.assertEqual(oct((self.d / 'key/signing.key').stat().st_mode & 0o777), '0o600')
        with self.assertRaises(B.BundleError): B.install(self.d / 'a.hxvuln', self.integ, self.feeds, now=NOW)  # no trusted key yet
        fp = B.trust(self.d / 'key/signing.pub', self.integ)
        self.assertEqual(fp, info['fingerprint']); self.assertEqual(B.trusted_fingerprint(self.integ), fp)
        with self.assertRaises(B.BundleError): B.trust(self.d / 'key/signing.key', self.integ)  # a private key is not accepted as the trusted key
        got = B.install(self.d / 'a.hxvuln', self.integ, self.feeds, now=NOW + 10)
        self.assertEqual(got['files'], 3); self.assertEqual(B.imported(self.feeds)['created'], NOW)
        self.assertEqual((self.feeds / 'kev.json').read_text(), '{"vulnerabilities": []}')
        # Changed content, another key, an older bundle, an extra file: all refused, nothing written.
        raw = bytearray((self.d / 'a.hxvuln').read_bytes()); i = raw.find(b'{"vulnerabilities": []}'); raw[i + 2] = ord('V')
        (self.d / 'bad.hxvuln').write_bytes(bytes(raw))
        with self.assertRaisesRegex(B.BundleError, 'Checksum'): B.install(self.d / 'bad.hxvuln', self.integ, self.feeds, now=NOW + 10)
        self.make('other.hxvuln', NOW + 100, key='key2/other.key')
        with self.assertRaisesRegex(B.BundleError, 'signature'): B.install(self.d / 'other.hxvuln', self.integ, self.feeds, now=NOW + 200)
        self.make('old.hxvuln', NOW - 100)
        with self.assertRaisesRegex(B.BundleError, 'older'): B.install(self.d / 'old.hxvuln', self.integ, self.feeds, now=NOW + 200)
        B.install(self.d / 'old.hxvuln', self.integ, self.feeds, allow_older=True, now=NOW + 200)
        shutil.copy(self.d / 'a.hxvuln', self.d / 'extra.hxvuln')
        with tarfile.open(self.d / 'extra.hxvuln', 'a') as tf: tf.add(str(self.d / 'stage' / 'kev.json'), 'files/../../evil')
        with self.assertRaisesRegex(B.BundleError, 'does not list'): B.install(self.d / 'extra.hxvuln', self.integ, self.feeds, now=NOW + 300)
        self.assertFalse((self.d / 'evil').exists())
        (self.d / 'junk').write_text('not a tar')
        with self.assertRaises(B.BundleError): B.install(self.d / 'junk', self.integ, self.feeds, now=NOW)

    def test_offline_mode_never_downloads(self):
        shutil.rmtree(TMP / 'state', ignore_errors=True)
        H.OFFLINE = True
        try:
            with self.assertRaises(FileNotFoundError): H.download('https://example.com/feed', H.FEEDS / 'missing.json')
            (H.FEEDS).mkdir(parents=True, exist_ok=True); (H.FEEDS / 'have.json').write_text('{}')
            self.assertFalse(H.download('https://example.com/feed', H.FEEDS / 'have.json'))
            with self.assertRaises(FileNotFoundError): H.get_json('https://api.msrc.microsoft.com/cvrf/v3.0/updates')
            m = H.FEEDS / 'msrc'; m.mkdir()
            for ident in ('2026-Oct', '2026-Dec', '2026-Nov'): (m / (ident + '.json')).write_text(json.dumps(dict(id=ident, products={}, vulns=[])))
            self.assertEqual([x['id'] for x in H.msrc_load(dict(msrc_months=2))], ['2026-Dec', '2026-Nov'])
        finally: H.OFFLINE = False

    def test_request(self):
        req = H.clean_request(dict(format='hyperx-rmm-vuln-request', osv=['Debian:12', 'Alpine:v3.20', 'Ubuntu:24.04:LTS'], msrc_months=6, kev=True, epss=False))
        self.assertEqual(req['osv'], ['Alpine:v3.20', 'Debian:12', 'Ubuntu:24.04:LTS']); self.assertFalse(req['epss']); self.assertTrue(req['proxmox'])
        for bad in (dict(osv=['Debian:12']), dict(format='hyperx-rmm-vuln-request', osv=['../etc']), dict(format='hyperx-rmm-vuln-request', osv=[], msrc_months=99)):
            with self.assertRaises(ValueError): H.clean_request(bad)


class NewSettings(unittest.TestCase):
    def test_offline_and_new_feeds(self):
        d = TMP / 'int2'; shutil.rmtree(d, ignore_errors=True)
        os.environ['HX_INTEGRATIONS_DIR'] = str(d); os.environ['HX_VULN_SNAPSHOT'] = str(TMP / 'snap.json'); os.environ['HX_VULN_BUNDLE'] = str(TMP / 'nobundle.json')
        S = load('src/command/vuln_settings.py', 'hx_vuln_settings_cov'); S.start_run = lambda: True
        logs = []; log = lambda who, text: logs.append(text)
        body = dict(feeds=dict(osv=False, msrc=False, proxmox=True, synology=False, docker=True, nvd=True), notify='high', msrc_months=6, offline=True)
        out = S.handle('vuln/save', body, 'admin', log)
        self.assertTrue(out['offline']); self.assertFalse(out['feeds']['nvd']); self.assertFalse(out['bundle_key']); self.assertIsNone(out['bundle'])
        self.assertIn('offline', logs[-1])
        cfg = H.settings(S.FILE)
        self.assertTrue(cfg['offline']); self.assertEqual({k for k, v in cfg['feeds'].items() if v}, {'proxmox', 'docker'})
        with self.assertRaises(S.Problem): S.handle('vuln/save', dict(body, feeds=dict(docker=True)), 'admin', log)  # images alone need OSV
        os.environ['HX_INTEGRATIONS_DIR'] = str(TMP / 'int')


if __name__ == '__main__': unittest.main()
