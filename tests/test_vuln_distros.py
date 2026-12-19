"""HX VULNERABILITY COVERAGE 1.1: Red Hat Enterprise Linux, SUSE Linux Enterprise and openSUSE through OSV.dev, and
pacman and Portage inventories, which are accepted and shown as not covered rather than as free of CVEs."""
import json, pathlib, tempfile, unittest, zipfile
from test_vulnerabilities import H, P


def rec(id_, eco, pkg, fixed, cve):
    return dict(id=id_, aliases=[cve], affected=[dict(package=dict(name=pkg, ecosystem=e), ranges=[dict(type='ECOSYSTEM', events=[{'introduced': '0'}, {'fixed': fixed}])]) for e in eco])


def host(ident, ver, pk, manager='rpm'):
    return dict(host='FS01', kind='linux', manager=manager, os=dict(id=ident, version_id=ver), packages=[(n, v, 'x86_64', n, v, '') for n, v in pk])


class Ecosystems(unittest.TestCase):
    def test_keys(self):
        for ident, ver, want in (('rhel', '9.4', 'Red Hat:enterprise_linux:9'), ('rhel', '10.1', 'Red Hat:enterprise_linux:10'),
                                 ('sles', '15.6', 'SUSE:Linux Enterprise 15 SP6'), ('sles', '16.0', 'SUSE:Linux Enterprise 16'),
                                 ('opensuse-leap', '15.6', 'openSUSE:Leap 15.6'), ('opensuse-tumbleweed', '20241201', 'openSUSE:Tumbleweed')):
            self.assertEqual(H.ecosystem(host(ident, ver, [])), (want, 'rpm'), ident)
            self.assertTrue(H.OSV_ECOSYSTEM.fullmatch(want), want)
        for manager, ident in (('pacman', 'arch'), ('portage', 'gentoo')):
            eco, why = H.ecosystem(host(ident, '', [], manager))
            self.assertIsNone(eco); self.assertIn('not covered', why)

    def test_families(self):
        rhel = H.eco_family('Red Hat:enterprise_linux:9')
        for e in ('Red Hat:enterprise_linux:9::baseos', 'Red Hat:enterprise_linux:9::appstream'):
            self.assertTrue(rhel.fullmatch(e), e)
        for e in ('Red Hat:enterprise_linux:8::baseos', 'Red Hat:enterprise_linux:90::baseos', 'Red Hat:rhel_eus:9.4::baseos'):
            self.assertFalse(rhel.fullmatch(e), e)
        self.assertTrue(H.eco_family('Red Hat:enterprise_linux:10').fullmatch('Red Hat:enterprise_linux:10.1'))
        sle = H.eco_family('SUSE:Linux Enterprise 15 SP6')
        for e in ('SUSE:Linux Enterprise Server 15 SP6', 'SUSE:Linux Enterprise Module for Basesystem 15 SP6'):
            self.assertTrue(sle.fullmatch(e), e)
        for e in ('SUSE:Linux Enterprise Server 15 SP5', 'SUSE:Linux Enterprise Server 15 SP6-LTSS', 'openSUSE:Leap 15.6'):
            self.assertFalse(sle.fullmatch(e), e)
        self.assertIsNone(H.eco_family('openSUSE:Leap 15.6'))
        self.assertEqual(H.osv_sources('SUSE:Linux Enterprise 15 SP6'), [('SUSE/all.zip', None), ('openSUSE/all.zip', None)])

    def test_rhel_matching_once_per_advisory(self):
        d = pathlib.Path(tempfile.mkdtemp()); z = d / 'rh.zip'
        with zipfile.ZipFile(z, 'w') as f:
            f.writestr('RHSA-1.json', json.dumps(rec('RHSA-2025:1', ['Red Hat:enterprise_linux:9::baseos', 'Red Hat:enterprise_linux:9::appstream'],
                                                     'openssl', '1:3.2.2-6.el9_5.1', 'CVE-2024-0001')))
            f.writestr('RHSA-2.json', json.dumps(rec('RHSA-2025:2', ['Red Hat:enterprise_linux:8::baseos'], 'openssl', '1:9.9-1.el8', 'CVE-2024-0002')))
        con = H.osv_db()
        h = host('rhel', '9.4', [('openssl', '1:3.0.7-24.el9')])
        eco, _ = H.ecosystem(h)
        self.assertEqual(H.osv_index(con, 'Red Hat/all.zip', z, {eco}, None), 2)
        found, note = H.match_linux(con, h, {'hide_unimportant': False})
        self.assertEqual([(f['cve'], f['fixed']) for f in found], [('CVE-2024-0001', '1:3.2.2-6.el9_5.1')])
        self.assertEqual(note, 'Red Hat:enterprise_linux:9')


class Inventory(unittest.TestCase):
    def test_pacman_and_portage_reports_are_accepted(self):
        for manager in ('pacman', 'portage'):
            d = {}
            P.validate_inventory(dict(manager=manager, packages=[['sys-libs/glibc', '2.40-r5', 'amd64']], kernel='6.12', os={}, hardware={}), d, 'linux')
            self.assertEqual(d['manager'], manager)


class DevicePage(unittest.TestCase):
    def test_not_checked_is_not_shown_as_zero(self):
        js = (pathlib.Path(__file__).resolve().parent.parent / 'src/ops/web/devicehub.js').read_text()
        self.assertIn("note('Not checked: '", js)
        self.assertIn('does not mean the device is safe', js)
        self.assertIn("/^(OSV|MSRC|Synology advisories:) /", js)    # the same rule as the Vulnerabilities page
        vjs = (pathlib.Path(__file__).resolve().parent.parent / 'src/ops/web/vuln.js').read_text()
        self.assertIn("/^(OSV|MSRC|Synology advisories:) /", vjs)
        h = dict(host='GT01', kind='linux', manager='portage', os=dict(id='gentoo', version_id='2.17', name='Gentoo Linux'), packages=[])
        eco, note = H.ecosystem(h)
        self.assertIsNone(eco)
        self.assertIn('not covered', note)


if __name__ == '__main__':
    unittest.main()


class FeedHealth(unittest.TestCase):
    def run_once(self, status, previous, now):
        sent = []
        out = H.feed_health(status, previous, now, send=lambda s, b, severity=None: sent.append((s, b, severity)) or 'sent')
        return out, sent, {'feeds': status}

    def test_stale_after_a_day_and_warned_once(self):
        t = 1.8e9
        _, sent, prev = self.run_once({'osv': {'ok': True}, 'kev': {'ok': True}}, {}, t)
        self.assertEqual(prev['feeds']['osv']['last_ok'], t)
        self.assertEqual(sent, [])
        _, sent, prev = self.run_once({'osv': {'ok': False, 'error': 'URLError: timed out'}, 'kev': {'ok': True}}, prev, t + 3600)
        self.assertEqual((prev['feeds']['osv']['last_ok'], prev['feeds']['osv']['stale']), (t, False))
        self.assertEqual(sent, [])
        out, sent, prev = self.run_once({'osv': {'ok': False, 'error': 'URLError: timed out'}, 'kev': {'ok': True}}, prev, t + 86400)
        self.assertTrue(prev['feeds']['osv']['stale'])
        self.assertFalse(prev['feeds']['kev']['stale'])
        self.assertEqual(out, 'sent')
        self.assertEqual(len(sent), 1)
        self.assertIn('osv', sent[0][1])
        self.assertEqual(sent[0][2], 'warning')
        _, sent, prev = self.run_once({'osv': {'ok': False}, 'kev': {'ok': True}}, prev, t + 90000)
        self.assertEqual(sent, [])                                       # once per stale spell
        _, sent, prev = self.run_once({'osv': {'ok': True}, 'kev': {'ok': True}}, prev, t + 95000)
        self.assertFalse(prev['feeds']['osv']['stale'])
        _, sent, prev = self.run_once({'osv': {'ok': False}, 'kev': {'ok': True}}, prev, t + 96000)
        self.assertEqual((prev['feeds']['osv']['first_failed'], prev['feeds']['osv']['stale']), (t + 96000, False))

    def test_never_read_counts_from_the_first_failure(self):
        t = 1.8e9
        _, _, prev = self.run_once({'epss': {'ok': False}}, {}, t)
        _, sent, prev = self.run_once({'epss': {'ok': False}}, prev, t + 86400)
        self.assertTrue(prev['feeds']['epss']['stale'])
        self.assertIn('last good read never', sent[0][1])
