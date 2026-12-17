"""Hyper-V: the Windows agent's read-only VM report (PowerShell, against mocked Hyper-V cmdlets), its validation in the
Sentinel protocol, and the Integrations card built from the reports. No Hyper-V host needed."""
import json, pathlib, shutil, subprocess, sys, tempfile, time, types, unittest
from unittest import mock
import helpers
from helpers import ROOT

helpers.load_settings({'ops_url': 'https://ops.example.com', 'server_name': 'RMM01'})
sys.path.insert(0, str(ROOT / 'src/ops/sentinel'))
import protocol  # noqa: E402
import hyperv_integration as V  # noqa: E402
import hxrbac  # noqa: E402

PWSH = shutil.which('pwsh') or ('/opt/pwsh/pwsh' if pathlib.Path('/opt/pwsh/pwsh').exists() else None)
NOW = 1_800_000_000
G1, G2, G3 = '0f6b1c2e-1111-4a5b-9c8d-000000000001', '0f6b1c2e-1111-4a5b-9c8d-000000000002', '0f6b1c2e-1111-4a5b-9c8d-000000000003'


def raw(**kw):
    vms = [dict(id=G1, name='old-fileserver', state='Running', cpus=4, memory_mb=8192, uptime=3600, heartbeat='OkApplicationsHealthy',
                replication='NotApplicable', checkpoints=1, oldest_checkpoint=NOW - 30 * 86400, guest_host='fs01.example.com', ips=['192.0.2.21', 'fe80::1'], generation=2, config_version='12.0'),
           dict(id=G2, name='DC01', state='Off', cpus=2, memory_mb=4096, heartbeat='', replication='Critical', checkpoints=0, guest_host='', ips=[]),
           dict(id=G3, name='LAB-TEST', state='Running', cpus=2, memory_mb=2048, heartbeat='LostCommunication', replication='', checkpoints=0, ips=['not an ip'])]
    return dict(dict(mode='hyperv', host='HV01', kind='windows', version='1.3.0', sampled=NOW - 60, vms=vms), **kw)


class Protocol(unittest.TestCase):
    def test_validates_rows_and_drops_bad_ones(self):
        r = raw(); r['vms'].append(dict(id='../../etc', name='evil', state='Running')); r['vms'].append('nope')
        d = protocol.validate(r, 'HV01', 'windows', NOW)
        self.assertEqual((d['mode'], len(d['vms'])), ('hyperv', 3))
        self.assertEqual(d['vms'][0]['ips'], ['192.0.2.21', 'fe80::1']); self.assertEqual(d['vms'][2]['ips'], [])
        self.assertEqual(d['vms'][0]['id'], G1)

    def test_only_windows_and_bounded(self):
        with self.assertRaises(ValueError): protocol.validate(dict(raw(), kind='linux'), 'HV01', 'linux', NOW)
        with self.assertRaises(ValueError): protocol.validate(raw(vms=[{}] * 301), 'HV01', 'windows', NOW)
        with self.assertRaises(ValueError): protocol.validate(raw(host='OTHER'), 'HV01', 'windows', NOW)


class Card(unittest.TestCase):
    def rep(self): return protocol.validate(raw(), 'HV01', 'windows', NOW)

    def test_build(self):
        s = V.build({'HV01': 'windows', 'FS01': 'windows', 'DC01': 'windows', 'WEB01': 'linux'}, {'HV01': self.rep(), 'FS01': None}, NOW)
        self.assertEqual(s['level'], 'critical')
        texts = [p['text'] for p in s['problems']]
        self.assertIn('1 VM with a HyperX agent not running: DC01 (DC01)', texts)
        self.assertIn('1 VM without a guest heartbeat: LAB-TEST', texts)
        self.assertIn('Replication not healthy for 1 VM: DC01', texts)
        self.assertTrue(any('checkpoint older than 7 days: old-fileserver' in t for t in texts))
        self.assertEqual(s['devices']['FS01'], dict(platform='hyperv', host='HV01', vm='old-fileserver', state='running'))
        self.assertEqual(s['summary'], dict(total=3, running=2, with_agent=2, without_agent=['LAB-TEST']))
        row = next(r for r in s['table']['rows'] if r[0] == 'old-fileserver')
        self.assertEqual((row[6], row[7], row[8]), ('FS01', 'ok', '1'))

    def test_stale_host_and_nothing_reported(self):
        s = V.build({'HV01': 'windows'}, {'HV01': self.rep()}, NOW + 3 * 3600)
        self.assertIn('Hyper-V host HV01 has not reported its VMs for 3 h', [p['text'] for p in s['problems']])
        self.assertEqual(V.build({'WS01': 'windows'}, {'WS01': None}, NOW)['level'], 'none')

    def test_alerts_only_for_new_problems(self):
        d = pathlib.Path(tempfile.mkdtemp())
        sent = []
        with mock.patch.object(V, 'RESULT', d / 'hyperv.json'), mock.patch.object(V, 'FILE', d / 's.json'), \
                mock.patch.object(V, '_notify', lambda a, b: sent.append(b)), mock.patch.object(V, 'report', side_effect=lambda h: self.rep() if h == 'HV01' else None), \
                mock.patch.object(V.time, 'time', return_value=NOW):
            V.check({'HV01': 'windows'}); self.assertEqual(sent, [])               # first reading: quiet
            V.check({'HV01': 'windows', 'DC01': 'windows'})                       # DC01 now has an agent: its VM is off
            self.assertEqual(sent, ['1 VM with a HyperX agent not running: DC01 (DC01)'])
            V.check({'HV01': 'windows', 'DC01': 'windows'}); self.assertEqual(len(sent), 1)
            V.handle('alerts', {'on': False}, 'admin', lambda *a: None, {})
            self.assertIs(V.public({})['alerts'], False)

    def test_wired_into_integrations(self):
        src = (ROOT / 'src/command/integrations.py').read_text()
        for x in ("r.startswith('hyperv/')", "'integrations-hyperv.js'", 'hyperv=hyperv_integration.public(kinds)', 'hyperv_integration.start(log, C.registered)'):
            self.assertIn(x, src)
        html = (ROOT / 'src/command/integrations.html').read_text()
        for x in ('id="card-hyperv"', 'id="hyperv-summary"', 'integrations-hyperv.js?v='): self.assertIn(x, html)
        self.assertIn('window.hxHyperVRender?.()', (ROOT / 'src/command/integrations.js').read_text())
        dash = (ROOT / 'src/ops/web/index.html').read_text()
        self.assertIn('src="/updates/command/integrations/?only=hyperv"', dash)
        self.assertEqual(hxrbac.classify('command', '/updates/command/integrations/api/hyperv/alerts', {}), ('settings', []))

    def test_agent_sends_it_from_the_heartbeat(self):
        s = (ROOT / 'src/agent-release/windows-agent.ps1').read_text()
        self.assertIn("try{Send-HxHyperV ([string]$r.version)}", s)
        self.assertIn("if(-not (Get-Command Get-VM -ErrorAction SilentlyContinue)){return $null}", s)


@unittest.skipUnless(PWSH, 'PowerShell is not installed')
class Agent(unittest.TestCase):
    def test_collects_vms_read_only(self):
        s = (ROOT / 'src/agent-release/windows-agent.ps1').read_text()

        def fn(name):
            import re
            i = re.search(r'function ' + re.escape(name) + r'[ (]', s).start(); j = s.index('{', i); d = 0
            for k in range(j, len(s)):
                d += {'{': 1, '}': -1}.get(s[k], 0)
                if d == 0: return s[i:k + 1]
        script = pathlib.Path(tempfile.mkdtemp()) / 't.ps1'
        script.write_text('$ErrorActionPreference="Stop"\n' + '\n'.join(fn(n) for n in ('ConvertTo-HxPostureText', 'Get-HxHyperVGuest', 'Get-HxHyperV')) + r'''
$script:calls=New-Object System.Collections.ArrayList
function Get-VM {[void]$script:calls.Add('Get-VM');@(
 [pscustomobject]@{Id=[guid]'0f6b1c2e-1111-4a5b-9c8d-000000000001';Name='old-fileserver';State='Running';ProcessorCount=4;MemoryAssigned=8GB;MemoryStartup=4GB;Uptime=[timespan]::FromHours(2);Heartbeat='OkApplicationsHealthy';ReplicationHealth='NotApplicable';Generation=2;Version='12.0'},
 [pscustomobject]@{Id=[guid]'0f6b1c2e-1111-4a5b-9c8d-000000000002';Name='DC01';State='Off';ProcessorCount=2;MemoryAssigned=0;MemoryStartup=4GB;Uptime=[timespan]::Zero;Heartbeat=$null;ReplicationHealth='Critical';Generation=2;Version='12.0'})}
function Get-VMNetworkAdapter($VM){[void]$script:calls.Add('Get-VMNetworkAdapter');if($VM.Name -eq 'DC01'){throw 'no adapter'};[pscustomobject]@{IPAddresses=@('192.0.2.21','fe80::1','bad value!')}}
function Get-VMSnapshot($VM){[void]$script:calls.Add('Get-VMSnapshot');if($VM.Name -eq 'old-fileserver'){@([pscustomobject]@{CreationTime=[datetime]::new(2026,1,2,3,4,5,[DateTimeKind]::Utc)},[pscustomobject]@{CreationTime=[datetime]::new(2026,6,1,0,0,0,[DateTimeKind]::Utc)})}}
function Get-CimInstance{param($Namespace,$ClassName,$Filter)[void]$script:calls.Add('Get-CimInstance');if($Filter -notmatch '000000000001'){return $null}
 [pscustomobject]@{GuestIntrinsicExchangeItems=@('<INSTANCE CLASSNAME="Msvm_KvpExchangeDataItem"><PROPERTY NAME="Data" TYPE="string"><VALUE>fs01.example.com</VALUE></PROPERTY><PROPERTY NAME="Name" TYPE="string"><VALUE>FullyQualifiedDomainName</VALUE></PROPERTY></INSTANCE>')}}
$r=Get-HxHyperV '1.3.0'
$r|ConvertTo-Json -Depth 5 -Compress
($script:calls|Sort-Object -Unique) -join ','
''')
        p = subprocess.run([PWSH, '-NoProfile', '-NonInteractive', '-File', str(script)], capture_output=True, text=True, timeout=120)
        lines = p.stdout.strip().split('\n'); self.assertEqual(len(lines), 2, p.stderr)
        r = json.loads(lines[0])
        self.assertEqual((r['mode'], len(r['vms'])), ('hyperv', 2))
        a, b = r['vms']
        self.assertEqual((a['name'], a['state'], a['cpus'], a['memory_mb'], a['guest_host'], a['checkpoints'], a['oldest_checkpoint']),
                         ('old-fileserver', 'Running', 4, 8192, 'fs01.example.com', 2, 1767323045))
        self.assertEqual(a['ips'], ['192.0.2.21', 'fe80::1']); self.assertEqual(b['memory_mb'], 4096); self.assertEqual(b['ips'], [])
        self.assertEqual(lines[1], 'Get-CimInstance,Get-VM,Get-VMNetworkAdapter,Get-VMSnapshot')   # nothing but reads
        d = protocol.validate(dict(r, host='HV01', kind='windows', sampled=NOW), 'HV01', 'windows', NOW)
        self.assertEqual(len(d['vms']), 2)


if __name__ == '__main__':
    unittest.main()
