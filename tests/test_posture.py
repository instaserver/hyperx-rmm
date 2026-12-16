"""Security posture (HX POSTURE 1.0): agent collection, receiver validation, server evaluation and the Posture page."""
import importlib.util, json, pathlib, re, sys, tempfile, unittest
from helpers import ROOT

sys.path.insert(0, str(ROOT / 'src/ops/sentinel'))


def load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


p = load('src/ops/sentinel/protocol.py', 'protocol')
sys.modules['protocol'] = p
P = load('src/ops/sentinel/posture.py', 'rmm_posture')
NOW = 1.8e9


def linux_agent():
    g = {'__name__': 'agent_test'}
    exec(compile((ROOT / 'src/agent-release/linux-agent.py').read_text(), 'linux-agent.py', 'exec'), g)
    return g


WINDOWS = dict(host='FS01', kind='windows', mode='posture', sampled=NOW, version='1.0.0',
               defender=dict(present=True, antivirus=True, realtime=True, tamper=True, mode='Normal', signature_version='1.421.0.0',
                             signature_age_hours=5, others=[]),
               firewall=dict(profiles={'Domain': {'enabled': True, 'inbound': 'Block'}, 'Private': {'enabled': True, 'inbound': 'Block'},
                                       'Public': {'enabled': True, 'inbound': 'Block'}}, active=['Domain']),
               bitlocker=dict(available=True, volumes=[dict(mount='C:', os=True, protection=1, conversion=1)]),
               secure_boot='on',
               admins=dict(members=[dict(name='FS01\\Administrator', type='User', source='Local', sid='S-1-5-21-1-2-3-500'),
                                    dict(name='EXAMPLE\\Domain Admins', type='Group', source='ActiveDirectory', sid='S-1-5-21-4-5-6-512')],
                           domain_controller=False))
LINUX = dict(host='WEB01', kind='linux', mode='posture', sampled=NOW, version='1.0.0', container=False,
             firewall=dict(ufw='active', firewalld='absent', input='drop', rules=12),
             encryption=[['/', 'luks'], ['swap', 'luks']], secure_boot='on',
             admins=dict(groups={'sudo': ['alice']}, uid0=[], sudoers=[['%sudo', False]]),
             updates=dict(manager='apt', installed=True, enabled=True, detail='unattended-upgrades installed'))


def copy(d):
    return json.loads(json.dumps(d))


class Receiver(unittest.TestCase):
    def test_valid_reports(self):
        w = p.validate(copy(WINDOWS), 'FS01', 'windows', NOW)
        self.assertEqual((w['mode'], w['defender']['signature_age_hours'], w['firewall']['active'], w['bitlocker']['volumes'][0]['mount']),
                         ('posture', 5, ['Domain'], 'C:'))
        self.assertNotIn('updates', w)
        l = p.validate(copy(LINUX), 'WEB01', 'linux', NOW)
        self.assertEqual((l['firewall']['ufw'], l['encryption'], l['admins']['groups'], l['container']),
                         ('active', [['/', 'luks'], ['swap', 'luks']], {'sudo': ['alice']}, False))

    def test_bad_section_is_dropped_not_fatal(self):
        r = copy(WINDOWS); r['bitlocker']['volumes'][0]['mount'] = 'C:\\x'; r['secure_boot'] = 'container'
        r['admins']['members'][0]['sid'] = 'not a sid'
        w = p.validate(r, 'FS01', 'windows', NOW)
        self.assertEqual((w['bitlocker'], w['secure_boot'], w['admins']), (None, None, None))
        self.assertEqual(w['defender']['present'], True)
        r = copy(LINUX); r['encryption'] = [['/etc', 'luks']]; r['admins']['groups']['root'] = ['x']; r['firewall']['rules'] = -1
        r['updates']['detail'] = 'bad\x07'
        l = p.validate(r, 'WEB01', 'linux', NOW)
        self.assertEqual((l['encryption'], l['admins'], l['firewall'], l['updates']), (None, None, None, None))

    def test_identity_and_clock(self):
        with self.assertRaises(ValueError):
            p.validate(copy(WINDOWS), 'FS02', 'windows', NOW)
        r = copy(LINUX); r['sampled'] = NOW - 7200
        with self.assertRaises(ValueError):
            p.validate(r, 'WEB01', 'linux', NOW)

    def test_linux_agent_output_validates(self):
        r = linux_agent()['posture']()
        r.update(host='WEB01', kind='linux', sampled=NOW)
        d = p.validate(r, 'WEB01', 'linux', NOW)
        self.assertEqual(d['mode'], 'posture')
        json.dumps(d, allow_nan=False)


class LinuxAgent(unittest.TestCase):
    def test_nft_input(self):
        g = linux_agent()
        chain = lambda policy: {'chain': {'family': 'inet', 'table': 'filter', 'name': 'input', 'type': 'filter', 'hook': 'input', 'policy': policy}}
        rule = lambda *expr: {'rule': {'family': 'inet', 'table': 'filter', 'chain': 'input', 'expr': list(expr)}}
        self.assertEqual(g['nft_input']([chain('drop'), rule({'accept': None})]), ('drop', 1))
        self.assertEqual(g['nft_input']([chain('accept'), rule({'match': {}}, {'accept': None})]), ('accept', 1))
        self.assertEqual(g['nft_input']([chain('accept'), rule({'match': {}}, {'accept': None}), rule({'counter': {}}, {'reject': None})]), ('drop', 2))
        self.assertEqual(g['nft_input']([]), ('none', 0))

    def test_secure_boot(self):
        g = linux_agent(); t = pathlib.Path(tempfile.mkdtemp())
        self.assertEqual(g['posture_secure_boot'](str(t / 'missing')), 'bios')
        (t / 'efivars').mkdir()
        self.assertEqual(g['posture_secure_boot'](str(t)), 'off')
        var = t / 'efivars' / g['SECURE_BOOT_VAR']
        var.write_bytes(b'\x06\x00\x00\x00\x01'); self.assertEqual(g['posture_secure_boot'](str(t)), 'on')
        var.write_bytes(b'\x06\x00\x00\x00\x00'); self.assertEqual(g['posture_secure_boot'](str(t)), 'off')

    def test_admins(self):
        g = linux_agent(); t = pathlib.Path(tempfile.mkdtemp())
        (t / 'passwd').write_text('root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:27::/home/bob:/bin/bash\n')
        (t / 'group').write_text('root:x:0:\nsudo:x:27:alice\nusers:x:100:\n')
        (t / 'sudoers').write_text('Defaults env_reset\n# comment\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n')
        (t / 'sudoers.d').mkdir()
        (t / 'sudoers.d' / 'deploy').write_text('deploy ALL=(ALL) NOPASSWD: \\\n  ALL\nCmnd_Alias X = /bin/true\n')
        (t / 'sudoers.d' / 'ignored.bak').write_text('mallory ALL=(ALL) ALL\n')
        a = g['posture_admins'](str(t))
        self.assertEqual(a, dict(groups={'sudo': ['alice', 'bob']}, uid0=['toor'], sudoers=[['%sudo', False], ['deploy', True]]))
        self.assertEqual(p.posture_admins(a, 'linux')['sudoers'], [['%sudo', False], ['deploy', True]])

    def test_send_once_an_hour(self):
        g = linux_agent(); t = pathlib.Path(tempfile.mkdtemp()) / 'posture.sent'
        self.assertTrue(g['posture_due'](t))
        t.write_text('%s %d' % (g['VERSION'], int(__import__('time').time()))); self.assertFalse(g['posture_due'](t))
        t.write_text('0.9.0 %d' % int(__import__('time').time())); self.assertTrue(g['posture_due'](t))
        t.write_text(g['VERSION'] + ' 1000'); self.assertTrue(g['posture_due'](t))

    def test_read_only(self):
        src = (ROOT / 'src/agent-release/linux-agent.py').read_text()
        block = src[src.index('# HX POSTURE 1.0'):src.index('def heartbeat():')]
        # Every external command is a read-only query.
        for args in re.findall(r"pcmd\(\[([^\]]*)\]", block):
            first = args.split(',')[0].strip()
            self.assertIn(first, ("t", "'lsblk'", "'findmnt'", "'dpkg-query'", "'apt-config'", "'systemctl'", "ptool('iptables')"), args)
        self.assertNotIn('subprocess.run([', block.replace("x=subprocess.run(args", ''))
        for word in ('enable', 'disable', 'start', 'stop', 'restart', 'unlink', 'chmod', 'write_text(', 'rmtree'):
            body = block.replace("stamp.write_text(VERSION", '')  # the agent's own once-an-hour marker
            self.assertNotIn("'" + word + "'", body)
            if word.endswith('('):
                self.assertNotIn(word, body)
        self.assertIn("[t,'status']", block); self.assertIn("'is-enabled'", block)
        self.assertIn('try:posture_send(key)', src)


class WindowsAgent(unittest.TestCase):
    def test_read_only(self):
        src = (ROOT / 'src/agent-release/windows-agent.ps1').read_text()
        block = src[src.index('# HX POSTURE 1.0'):src.index('# HX Command. Fixed actions')]
        for verb in ('Set-', 'Enable-', 'Disable-', 'Remove-', 'Add-', 'Start-', 'Stop-', 'Update-MpSignature', 'Suspend-', 'Resume-', 'Invoke-Expression', 'New-Item'):
            self.assertNotIn(verb, block, verb)
        # The only method called through CIM reads the BitLocker conversion state.
        self.assertEqual(re.findall(r"-MethodName (\w+)", block), ['GetConversionStatus'])
        self.assertIn("Send-HxPosture ([string]$r.version)", src)
        for cmd in ('Get-MpComputerStatus', 'Get-NetFirewallProfile -PolicyStore ActiveStore', 'Win32_EncryptableVolume', 'Confirm-SecureBootUEFI', "Get-LocalGroupMember -SID 'S-1-5-32-544'"):
            self.assertIn(cmd, block)


def ev(r, kind, **cfg):
    c = P.settings(pathlib.Path('/nonexistent'))
    for k, v in cfg.items():
        if k in P.CHECKS:
            c['severity'][k] = v
        else:
            c[k] = v
    return P.evaluate(p.validate(copy(r), r['host'], kind, NOW), kind, c)


class Evaluate(unittest.TestCase):
    def test_healthy(self):
        w = ev(WINDOWS, 'windows')
        self.assertEqual({k: v['level'] for k, v in w.items()},
                         dict(antivirus='healthy', firewall='healthy', encryption='healthy', secure_boot='healthy', admins='healthy', updates='na'))
        self.assertEqual(w['antivirus']['text'], 'Defender · 5 h old')
        l = ev(LINUX, 'linux')
        self.assertEqual({k: v['level'] for k, v in l.items()},
                         dict(antivirus='na', firewall='healthy', encryption='healthy', secure_boot='healthy', admins='warning', updates='healthy'))
        self.assertEqual(l['admins']['text'], '1 with sudo, 1 to review')
        self.assertEqual(ev(LINUX, 'linux', admin_allow=['ALICE'])['admins']['level'], 'healthy')

    def test_defender(self):
        r = copy(WINDOWS); r['defender']['signature_age_hours'] = 100
        self.assertEqual(ev(r, 'windows')['antivirus']['level'], 'warning')
        r['defender']['signature_age_hours'] = 200
        self.assertEqual((ev(r, 'windows')['antivirus']['level'], ev(r, 'windows')['antivirus']['text']), ('critical', 'Signatures 8 days old'))
        self.assertEqual(ev(r, 'windows', antivirus='off')['antivirus']['level'], 'info')
        r = copy(WINDOWS); r['defender'].update(realtime=False)
        self.assertEqual(ev(r, 'windows')['antivirus']['text'], 'Defender real-time protection off')
        r['defender']['others'] = [dict(name='Example AV', enabled=True, current=True)]
        self.assertEqual(ev(r, 'windows')['antivirus'], dict(level='healthy', text='Example AV on', detail=ev(r, 'windows')['antivirus']['detail']))
        r = copy(WINDOWS); r['defender'] = dict(present=False, others=[])
        self.assertEqual(ev(r, 'windows')['antivirus']['text'], 'No antivirus reported')
        r = copy(WINDOWS); r['defender']['mode'] = 'Passive Mode'
        self.assertEqual(ev(r, 'windows')['antivirus']['level'], 'warning')

    def test_firewall(self):
        r = copy(WINDOWS); r['firewall']['profiles']['Public']['enabled'] = False
        self.assertEqual(ev(r, 'windows')['firewall']['text'], 'Public off (not in use)')
        r['firewall']['active'] = ['Public']
        self.assertEqual(ev(r, 'windows')['firewall']['level'], 'warning')
        self.assertEqual(ev(r, 'windows', firewall='critical')['firewall']['level'], 'critical')
        r = copy(LINUX); r['firewall'].update(ufw='inactive', input='accept')
        self.assertEqual(ev(r, 'linux')['firewall']['text'], 'No host firewall')
        r['firewall']['input'] = 'drop'
        self.assertEqual(ev(r, 'linux')['firewall']['text'], 'nftables, inbound dropped')

    def test_encryption(self):
        r = copy(WINDOWS); r['bitlocker']['volumes'].append(dict(mount='D:', os=False, protection=0, conversion=0))
        self.assertEqual(ev(r, 'windows')['encryption']['text'], 'Not encrypted: D:')
        r['bitlocker']['volumes'][1].update(conversion=1)
        self.assertEqual(ev(r, 'windows')['encryption']['text'], 'Protection suspended: D:')
        r['bitlocker'] = dict(available=False, volumes=[])
        self.assertEqual(ev(r, 'windows')['encryption']['text'], 'BitLocker not installed')
        r = copy(LINUX); r['encryption'] = [['/', 'zfs'], ['swap', 'none']]
        self.assertEqual(ev(r, 'linux')['encryption']['text'], 'Not encrypted: swap')
        r['container'] = True; r['secure_boot'] = 'container'
        self.assertEqual((ev(r, 'linux')['encryption']['level'], ev(r, 'linux')['secure_boot']['level']), ('na', 'na'))

    def test_secure_boot_admins_updates(self):
        r = copy(WINDOWS); r['secure_boot'] = 'bios'
        self.assertEqual(ev(r, 'windows')['secure_boot']['text'], 'BIOS boot')
        r['admins']['members'].append(dict(name='FS01\\helpdesk', type='User', source='Local', sid='S-1-5-21-1-2-3-1001'))
        self.assertEqual(ev(r, 'windows')['admins']['text'], '3 members, 1 to review')
        self.assertEqual(ev(r, 'windows', admin_allow=['helpdesk'])['admins']['level'], 'healthy')
        r = copy(LINUX); r['admins']['uid0'] = ['toor']
        self.assertEqual(ev(r, 'linux', admin_allow=['*'])['admins']['level'], 'critical')
        r = copy(LINUX); r['updates'].update(enabled=False)
        self.assertEqual(ev(r, 'linux')['updates']['level'], 'warning')
        self.assertEqual(ev(r, 'linux', unattended_upgrades='forbidden')['updates']['level'], 'healthy')
        self.assertEqual(ev(LINUX, 'linux', unattended_upgrades='forbidden')['updates']['level'], 'warning')
        self.assertEqual(ev(LINUX, 'linux', unattended_upgrades='either')['updates']['level'], 'info')

    def test_settings_file(self):
        f = pathlib.Path(tempfile.mkdtemp()) / 'posture.json'
        f.write_text(json.dumps({'severity': {'secure_boot': 'off', 'firewall': 'bogus', 'nope': 'critical'}, 'signature_warning_hours': 24,
                                 'signature_critical_hours': 12, 'admin_allow': ['EXAMPLE\\IT Admins', 5], 'unattended_upgrades': 'forbidden'}))
        c = P.settings(f)
        self.assertEqual((c['severity']['secure_boot'], c['severity']['firewall'], c['signature_warning_hours'], c['signature_critical_hours'],
                          c['admin_allow'], c['unattended_upgrades']), ('off', 'warning', 24, 24, ['EXAMPLE\\IT Admins'], 'forbidden'))
        f.write_text('not json'); self.assertEqual(P.settings(f), P.settings(pathlib.Path('/nonexistent')))

    def test_build(self):
        w = p.validate(copy(WINDOWS), 'FS01', 'windows', NOW)
        l = p.validate(copy(LINUX), 'WEB01', 'linux', NOW); l['received'] = NOW - 4 * 3600
        hb = {'FS01': {'os': {'caption': 'Microsoft Windows Server 2022 Standard'}}}
        out = P.build({'FS01': 'windows', 'WEB01': 'linux', 'DB01': 'linux'}, {'FS01': w, 'WEB01': l}, hb, P.settings(pathlib.Path('/nonexistent')), NOW)
        rows = {h['name']: h for h in out['hosts']}
        self.assertEqual((rows['FS01']['state'], rows['FS01']['level'], rows['FS01']['os']), ('current', 'healthy', 'Microsoft Windows Server 2022 Standard'))
        self.assertEqual((rows['WEB01']['state'], rows['WEB01']['level']), ('stale', 'unknown'))
        self.assertEqual((rows['DB01']['state'], rows['DB01']['checks']), ('waiting', {}))
        self.assertEqual((out['waiting'], out['stale'], out['counts']['antivirus']['healthy']), (1, 1, 1))
        json.dumps(out, allow_nan=False)


class Wiring(unittest.TestCase):
    def test_page_and_api(self):
        html = (ROOT / 'src/ops/web/index.html').read_text()
        self.assertIn('<a href="#posture" data-tab="posture"><span>Security posture</span></a>', html)
        self.assertIn('<section id="posture" class="page" hidden>', html)
        self.assertIn('/posture.js?v=1.0.0', html)
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        self.assertIn("FILES['/posture.js']", ops); self.assertIn("u.path=='/api/posture'", ops)
        self.assertIn("posture.write(registered,now,ROOT/'posture.json')", (ROOT / 'src/ops/sentinel/collector.py').read_text())
        js = (ROOT / 'src/ops/web/posture.js').read_text()
        self.assertNotIn('innerHTML', js); self.assertNotIn("method:'POST'", js)
        for key in P.CHECKS:
            self.assertIn("['" + key + "'", js)


if __name__ == '__main__':
    unittest.main()
