"""Full-machine image backup: the Linux device program and the recovery kit against a test S3 service (disks are
plain files here), the layout found on a made-up computer (GPT, MBR with logical partitions, LVM, swap), the
server's plans, jobs, scripts, retention and scheduler, and the generated recovery kit run as its own program."""
import datetime, json, os, pathlib, shutil, struct, subprocess, sys, tempfile, threading, time, unittest, uuid, zlib
from unittest import mock
import helpers  # noqa: F401  (puts src/common and src/command on the path)
import test_file_backup  # noqa: F401  (first: it points hxfilebackup at its temporary folders before anything imports it)
import fake_s3
import hxfilebackup as HX
import hxfilebackup_device as F
import hximagebackup as IM
import hximagebackup_device as I
import hxrbac
import file_backup as FB

SEC = 512
PW = 'a long passphrase'
ROOT = os.geteuid() == 0
PWSH = shutil.which('pwsh') or ('/opt/pwsh/pwsh' if os.path.exists('/opt/pwsh/pwsh') else None)


def use_tmp_state(test):
    d = pathlib.Path(tempfile.mkdtemp())
    for k, v in (('ETC', d / 'etc'), ('TARGETS', d / 'etc' / 'targets.json'), ('DB', d / 'state' / 'file-backup.sqlite3'),
                 ('VAULT_DB', d / 'no-vault.sqlite3')):
        p = mock.patch.object(HX, k, v); p.start(); test.addCleanup(p.stop)
    test.addCleanup(shutil.rmtree, d, True)
    return d


def gpt_disk(path, size, parts, sector=SEC):
    """A disk image file with a valid GPT (primary and backup) and the given (start, size) partitions."""
    with open(path, 'wb') as f:
        f.truncate(size)
    fd = os.open(path, os.O_RDWR)
    ents = bytearray(128 * 128)
    for i, (start, n) in enumerate(parts):
        struct.pack_into('<16s16sQQQ', ents, i * 128, uuid.uuid4().bytes_le, uuid.uuid4().bytes_le, start // sector, (start + n) // sector - 1, 0)
    last = size // sector - 1
    h = bytearray(92); h[:8] = b'EFI PART'
    struct.pack_into('<IIIIQQQQ16sQIII', h, 8, 0x10000, 92, 0, 0, 1, last, 34, last - 33, uuid.uuid4().bytes_le, 2, 128, 128, zlib.crc32(ents))
    struct.pack_into('<I', h, 16, zlib.crc32(bytes(h)))
    mbr = bytearray(512); mbr[446 + 4] = 0xee; struct.pack_into('<II', mbr, 446 + 8, 1, last); mbr[510:512] = b'\x55\xaa'
    os.pwrite(fd, bytes(mbr), 0); os.pwrite(fd, bytes(h) + bytes(sector - 92), sector); os.pwrite(fd, bytes(ents), 2 * sector)
    I.fix_gpt(fd, size, sector)
    os.close(fd)


def read_gpt(path, sector=SEC):
    """(primary, backup) header fields after checking every checksum."""
    data = pathlib.Path(path).read_bytes()
    out = []
    for lba in (1, len(data) // sector - 1):
        h = bytearray(data[lba * sector:lba * sector + 92])
        assert h[:8] == b'EFI PART', 'no GPT header at %d' % lba
        crc = struct.unpack_from('<I', h, 16)[0]; struct.pack_into('<I', h, 16, 0)
        assert zlib.crc32(bytes(h)) == crc, 'header checksum'
        my, alt, first, last_usable = struct.unpack_from('<QQQQ', h, 24)
        el, n, es, ecrc = struct.unpack_from('<QIII', h, 72)
        assert zlib.crc32(data[el * sector:el * sector + n * es]) == ecrc, 'entries checksum'
        out.append(dict(my=my, alt=alt, last_usable=last_usable, entries=el))
    return out


def layout(disk, size, parts, label='gpt', head=1 << 20, ebr=()):
    return [dict(n=0, name='vda', path=disk, size=size, sector=SEC, label=label, model='Test disk', head=head, ebr=list(ebr), parts=[
        dict(n=n, start=start, size=psize, fs=fs, mount=mount, method=method, live=live, note='',
             regions=regions if regions is not None else [(0, psize, disk, start, None)])
        for n, start, psize, fs, mount, method, live, regions in parts])]


class Device(unittest.TestCase):
    def setUp(self):
        self.fake = fake_s3.S3Fake(); self.t = self.fake.target()
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.part = F.PART; F.PART = 1 << 20          # several upload parts per object
        self.env = {'HXIMG_S3_SECRET': self.fake.secret, 'HXIMG_PASSPHRASE': PW}

    def tearDown(self):
        F.PART = self.part; self.fake.close(); shutil.rmtree(self.dir, ignore_errors=True)

    def disk(self, size=64 << 20):
        path = str(self.dir / 'disk.raw')
        self.P = [(1 << 20, 8 << 20), (9 << 20, 40 << 20)]
        gpt_disk(path, size, self.P)
        fd = os.open(path, os.O_RDWR)
        os.pwrite(fd, os.urandom(3 << 20), (1 << 20) + 4096)
        os.pwrite(fd, b'root file system ' * 5000, (9 << 20) + (5 << 20))
        os.close(fd)
        self.layout = layout(path, size, [(1, self.P[0][0], self.P[0][1], 'vfat', '/boot/efi', 'raw', False, None),
                                          (2, self.P[1][0], self.P[1][1], 'ext4', '/', 'raw', True, None)])
        return path

    def backup(self, base='hx/WEB01/image-20261217-010000/', disks=None, **kw):
        job = dict(v=1, op='image', host='WEB01', target=self.t, base=base, time=1700000000, delete=[], **kw)
        return I.backup(job, self.fake.secret, PW, disks=disks or self.layout)

    def kit(self, r, *argv, env=None):
        kit = dict(host='WEB01', target=self.t, location=r['location'], manifest=r['manifest'], images='hx/WEB01/image-')
        return I.kit_main(kit, list(argv), env=dict(self.env, **(env or {})), ask=lambda q: self.fail('asked: ' + q))

    def test_round_trip_is_bit_exact(self):
        src = self.disk()
        r = self.backup()
        self.assertEqual(r['files'], 2)
        self.assertEqual(sorted(self.fake.objects), ['hx/WEB01/image-20261217-010000/' + x for x in
                                                     ('disk0-head.hximg', 'disk0-p1.hximg', 'disk0-p2.hximg', 'manifest.hxfb')])
        self.assertLess(len(self.fake.objects['hx/WEB01/image-20261217-010000/disk0-p2.hximg']), 64 << 10)    # zeros cost nothing
        self.assertEqual(r['warnings'], ['vda partition 2 (/) was read while in use'])
        self.assertTrue(r['manifest']['disks'][0]['parts'][1]['live'])
        self.assertLess(len(json.dumps(r)), 6000)                     # travels in the last 8 KB of the run's output
        self.assertEqual(self.kit(r, '--verify'), 0)
        out = str(self.dir / 'back.raw')
        self.assertEqual(self.kit(r, '--disk', '0=' + out, '--yes'), 0)
        self.assertEqual(pathlib.Path(src).read_bytes(), pathlib.Path(out).read_bytes())

    def test_bigger_disk_gets_a_new_backup_gpt_smaller_is_refused(self):
        self.disk()
        r = self.backup()
        big = self.dir / 'big.raw'
        with open(big, 'wb') as f:
            f.truncate(128 << 20)
        self.assertEqual(self.kit(r, '--disk', '0=%s' % big, '--yes'), 0)
        primary, backup = read_gpt(big)
        last = (128 << 20) // SEC - 1
        self.assertEqual((primary['my'], primary['alt'], backup['my'], backup['alt']), (1, last, last, 1))
        self.assertEqual(backup['entries'], last - 32)
        small = self.dir / 'small.raw'                                # a disk image file grows to the original size
        with open(small, 'wb') as f:
            f.truncate(32 << 20)
        self.assertEqual(self.kit(r, '--disk', '0=%s' % small, '--yes'), 0)
        self.assertEqual(small.stat().st_size, 64 << 20)
        with mock.patch('os.stat', return_value=mock.Mock(st_mode=0o60600)), mock.patch('os.open', return_value=99), \
                mock.patch('os.lseek', return_value=32 << 20), self.assertRaisesRegex(F.Fail, 'this image needs at least'):
            I.Target('/dev/sdz', I.needed(r['manifest']['disks'][0]), SEC)

    def test_wrong_passphrase_and_tampering(self):
        self.disk()
        r = self.backup()
        with mock.patch('builtins.print') as p:
            self.assertEqual(self.kit(r, '--disk', '0=%s' % (self.dir / 'never.raw'), '--yes', env={'HXIMG_PASSPHRASE': 'wrong'}), 2)
        self.assertIn('manifest.hxfb does not match', ' '.join(str(c) for c in p.call_args_list))
        self.assertFalse((self.dir / 'never.raw').exists())           # a wrong passphrase writes nothing
        key = 'hx/WEB01/image-20261217-010000/disk0-p1.hximg'
        obj = bytearray(self.fake.objects[key]); obj[-100] ^= 1; self.fake.objects[key] = bytes(obj)
        out = self.dir / 'x.raw'
        with mock.patch('builtins.print') as p:
            self.assertEqual(self.kit(r, '--disk', '0=%s' % out, '--yes'), 2)
        self.assertIn('seal of %s does not match' % key, ' '.join(str(c) for c in p.call_args_list))
        self.assertEqual(pathlib.Path(out).read_bytes()[self.P[0][0]:self.P[0][0] + (1 << 20)], bytes(1 << 20))   # never half-written

    def test_readable_without_hyperx(self):
        self.disk()
        self.backup()
        data = self.fake.objects['hx/WEB01/image-20261217-010000/disk0-p1.hximg']
        n = int.from_bytes(data[6:10], 'big')
        p = subprocess.run(['openssl', 'enc', '-d', '-aes-256-cbc', '-pbkdf2', '-iter', str(F.ITER), '-md', 'sha256', '-pass', 'env:P'],
                           input=data[10 + n:-32], capture_output=True, env={'P': PW, 'PATH': '/usr/bin:/bin'})
        self.assertEqual(p.returncode, 0)
        plain = zlib.decompress(p.stdout, 31)
        self.assertTrue(plain.startswith(I.IMG))

    def test_list_and_restore_another_image_from_the_bucket(self):
        src = self.disk()
        old = self.backup('hx/WEB01/image-20261210-010000/')
        fd = os.open(src, os.O_RDWR); os.pwrite(fd, b'newer', (9 << 20) + 4096); os.close(fd)
        self.backup()
        with mock.patch('builtins.print') as p:
            self.assertEqual(self.kit(old, '--list'), 0)
        said = [c.args[0] for c in p.call_args_list]
        self.assertEqual(said[1:3], ['hx/WEB01/image-20261217-010000/', 'hx/WEB01/image-20261210-010000/'])
        out = str(self.dir / 'newer.raw')
        self.assertEqual(self.kit(old, '--image', 'hx/WEB01/image-20261217-010000', '--disk', '0=' + out, '--yes'), 0)
        self.assertEqual(pathlib.Path(src).read_bytes(), pathlib.Path(out).read_bytes())
        self.assertEqual(self.kit(old, '--image', 'hx/PC01/image-1/', '--verify'), 2)

    def test_lvm_physical_volume_keeps_only_used_extents(self):
        size = 64 << 20; path = str(self.dir / 'lvm.raw')
        gpt_disk(path, size, [(1 << 20, 60 << 20)])
        pv = 1 << 20; pe = 1 << 20; ext = 4 << 20
        fd = os.open(path, os.O_RDWR)
        os.pwrite(fd, b'LABELONE' + os.urandom(1000), pv + 512)              # the LVM header
        root = os.urandom(8 << 20); junk = os.urandom(4 << 20)
        os.pwrite(fd, root, pv + pe + 2 * ext)                               # extents 2-3: an LV
        os.pwrite(fd, junk, pv + pe + 6 * ext)                               # extent 6: free space with old data
        os.close(fd)
        seg = dict(vg_name='vg0', lv_name='root', lv_path='/dev/vg0/root', lv_attr='-wi-a-----', lv_size=str(8 << 20), segtype='linear',
                   seg_start='0', seg_size=str(8 << 20), seg_pe_ranges='/dev/vda1:2-3', vg_extent_size=str(ext), vg_free=str(0))
        with mock.patch('os.path.realpath', lambda p: p):
            regions = I.plan_pv(dict(path='/dev/vda1'), pe, [seg])
        self.assertEqual(regions, [(0, pe, None), (pe + 2 * ext, 2 * ext, seg)])
        disks = layout(path, size, [(1, pv, 60 << 20, 'LVM2_member', '', 'pv', False, [(o, n, path, pv + o, s) for o, n, s in regions])])
        made = I.snapshots(disks, run=lambda *a, **k: self.fail('not in use: no snapshot'))
        self.assertEqual(made, [])
        r = self.backup(disks=disks)
        self.assertEqual(r['bytes'], (1 << 20) + pe + 2 * ext)            # the disk head, the LVM header, one LV
        out = str(self.dir / 'lvm-back.raw')
        self.assertEqual(self.kit(r, '--disk', '0=' + out, '--yes'), 0)
        got = pathlib.Path(out).read_bytes()
        self.assertEqual(got[pv + 512:pv + 520], b'LABELONE')
        self.assertEqual(got[pv + pe + 2 * ext:pv + pe + 4 * ext], root)
        self.assertEqual(got[pv + pe + 6 * ext:pv + pe + 7 * ext], bytes(ext))           # free extents are not kept

    def test_logical_volume_in_use_is_read_from_a_snapshot(self):
        ext = 4 << 20
        seg = dict(vg_name='vg0', lv_name='root', lv_path='/dev/vg0/root', lv_attr='-wi-ao----', lv_size=str(40 << 30), segtype='linear',
                   seg_start=str(8 << 20), seg_size=str(8 << 20), seg_pe_ranges='/dev/vda1:2-3', vg_extent_size=str(ext), vg_free=str(10 << 30))
        disks = layout('/dev/vda', 1 << 40, [(1, 1 << 20, 1 << 39, 'LVM2_member', '', 'pv', False, [(0, 1 << 20, '/dev/vda', 1 << 20, None),
                                                                                                     (9 << 20, 8 << 20, '/dev/vda', 10 << 20, seg)])])
        calls = []

        def run(args, **kw):
            calls.append(args); return mock.Mock(returncode=0, stdout='')
        with mock.patch('builtins.print'):
            made = I.snapshots(disks, run)
        self.assertEqual(len(made), 1)
        self.assertEqual(calls[0][:5], ['lvcreate', '-q', '-s', '-n', made[0][1]])
        self.assertEqual(calls[0][-1], 'vg0/root')
        self.assertEqual(disks[0]['parts'][0]['regions'][1][2:4], ('/dev/vg0/%s' % made[0][1], 8 << 20))
        self.assertFalse(disks[0]['parts'][0]['live'])
        seg2 = dict(seg, vg_free=str(100 << 20))                     # no room for a snapshot: read live, and say so
        disks2 = layout('/dev/vda', 1 << 40, [(1, 1 << 20, 1 << 39, 'LVM2_member', '', 'pv', False, [(9 << 20, 8 << 20, '/dev/vda', 10 << 20, seg2)])])
        with mock.patch('builtins.print'):
            self.assertEqual(I.snapshots(disks2, run), [])
        self.assertTrue(disks2[0]['parts'][0]['live'])
        I.drop_snapshots(made, run)
        self.assertEqual(calls[-1], ['lvremove', '-q', '-f', 'vg0/' + made[0][1]])

    def test_mbr_with_logical_partitions(self):
        size = 32 << 20; path = str(self.dir / 'mbr.raw')
        with open(path, 'wb') as f:
            f.truncate(size)
        fd = os.open(path, os.O_RDWR)
        mbr = bytearray(512); mbr[510:512] = b'\x55\xaa'
        mbr[:4] = b'GRUB'
        struct.pack_into('<B3xBxxxII', mbr, 446, 0x80, 0x83, 2048, 20480)          # primary 1: 10 MB
        struct.pack_into('<4xBxxxII', mbr, 462, 0x05, 22528, 40960)                # extended: 20 MB
        os.pwrite(fd, bytes(mbr), 0)
        ebr1 = bytearray(512); ebr1[510:512] = b'\x55\xaa'
        struct.pack_into('<4xBxxxII', ebr1, 446, 0x82, 2048, 8192)                 # logical 5 (swap)
        struct.pack_into('<4xBxxxII', ebr1, 462, 0x05, 12288, 20480)               # next record
        ebr2 = bytearray(512); ebr2[510:512] = b'\x55\xaa'
        struct.pack_into('<4xBxxxII', ebr2, 446, 0x83, 2048, 10240)                # logical 6
        os.pwrite(fd, bytes(ebr1), 22528 * SEC); os.pwrite(fd, bytes(ebr2), (22528 + 12288) * SEC)
        os.pwrite(fd, os.urandom(1 << 20), 2048 * SEC)
        os.pwrite(fd, b'SWAPSPACE2', (22528 + 2048) * SEC + 4086)
        os.pwrite(fd, os.urandom(2 << 20), (22528 + 12288 + 2048) * SEC)
        os.close(fd)
        self.assertEqual(I.table_kind(path, SEC), 'mbr')
        ebr = I.ebr_sectors(path)
        self.assertEqual(ebr, [22528 * SEC, (22528 + 12288) * SEC])
        parts = [(1, 2048 * SEC, 20480 * SEC, 'ext4', '/', 'raw', True, None),
                 (2, 22528 * SEC, 1024, '', '', 'skip', False, []),
                 (5, (22528 + 2048) * SEC, 8192 * SEC, 'swap', '', 'swap', False, [(0, I.SWAP_HEAD, path, (22528 + 2048) * SEC, None)]),
                 (6, (22528 + 12288 + 2048) * SEC, 10240 * SEC, 'ext4', '/srv', 'raw', True, None)]
        r = self.backup(disks=layout(path, size, parts, label='mbr', head=2048 * SEC, ebr=ebr))
        out = str(self.dir / 'mbr-back.raw')
        self.assertEqual(self.kit(r, '--disk', '0=' + out, '--yes'), 0)
        self.assertEqual(pathlib.Path(path).read_bytes(), pathlib.Path(out).read_bytes())

    def test_parser_refuses_records_outside_the_partition(self):
        p = I.Parser(4096, lambda o, b: None, lambda o, n: None)
        p.feed(I.IMG + (2).to_bytes(4, 'big') + b'{}')
        with self.assertRaisesRegex(F.Fail, 'outside the disk'):
            p.feed(I.REC.pack(4000, 200, I.DATA) + bytes(200))


@unittest.skipUnless(PWSH, 'PowerShell 7 (pwsh) is not installed')
class WindowsEngine(unittest.TestCase):
    """The Windows program's C# (with file backup's S3 client and seal) writes an image of a disk file; the Linux
    recovery kit puts it back. Shadow copies and the cluster map need Windows; regions stand in for them here."""

    def test_windows_image_restored_by_the_kit(self):
        import re as _re
        fake = fake_s3.S3Fake(); self.addCleanup(fake.close)
        d = pathlib.Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree, d, True)
        src = str(d / 'disk.raw'); size = 32 << 20
        gpt_disk(src, size, [(1 << 20, 4 << 20), (5 << 20, 24 << 20)])
        fd = os.open(src, os.O_RDWR)
        os.pwrite(fd, os.urandom(2 << 20), 1 << 20)                              # EFI partition, read whole
        used = os.urandom(3 << 20); os.pwrite(fd, used, (5 << 20) + (4 << 20))     # NTFS: the clusters in use
        os.pwrite(fd, os.urandom(1 << 20), (5 << 20) + (12 << 20))                # free clusters with old data
        tail = os.urandom(512); os.pwrite(fd, tail, (5 << 20) + (24 << 20) - 512)  # the boot sector copy
        os.close(fd)
        cs = _re.search(r"-TypeDefinition @'\n(.*?)\n'@", IM.windows_program(), _re.S).group(1)
        (d / 'engine.cs').write_text(cs)
        base = 'hx/PC01/image-1/'
        script = d / 'run.ps1'
        script.write_text("""$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition ([IO.File]::ReadAllText('%(cs)s'))
$s3 = New-Object HxFileBackup.S3 -ArgumentList '%(ep)s', 'us-east-1', 'backups', '%(ak)s', $env:S3
function NewRegion($dst, $len, $src) { New-Object HxImageBackup.Region -ArgumentList ([long]$dst), ([long]$len), '%(disk)s', ([long]$src) }
$h = [HxImageBackup.Engine]::Image($s3, '%(base)sdisk0-head.hximg', $env:PW, '{"what":"head"}', [Collections.Generic.List[HxImageBackup.Region]]@((NewRegion 0 1MB 0)))
$p1 = [HxImageBackup.Engine]::Image($s3, '%(base)sdisk0-p1.hximg', $env:PW, '{"what":"partition"}', [Collections.Generic.List[HxImageBackup.Region]]@((NewRegion 0 4MB 1MB)))
$p2 = [HxImageBackup.Engine]::Image($s3, '%(base)sdisk0-p2.hximg', $env:PW, '{"what":"partition"}', [Collections.Generic.List[HxImageBackup.Region]]@((NewRegion 0 64KB 5MB), (NewRegion 4MB 3MB 9MB), (NewRegion 23MB 1MB 28MB)))
$null = [HxImageBackup.Engine]::Json($s3, '%(base)smanifest.hxfb', $env:PW, '{"v":1,"disks":[]}')
Write-Output ('SIZES ' + $h[0] + ' ' + $p1[0] + ' ' + $p2[0] + ' ' + $p2[1])
""" % dict(cs=d / 'engine.cs', ep=fake.endpoint, ak=fake.access, disk=src, base=base))
        r = subprocess.run([PWSH, '-NoLogo', '-NoProfile', '-File', str(script)], capture_output=True, text=True, timeout=300,
                           env=dict(os.environ, S3=fake.secret, PW=PW))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        h, p1, p2, data = (int(x) for x in r.stdout.split('SIZES ')[1].split())
        self.assertEqual(data, (3 << 20) + (1 << 20))                        # the first 64 KB are zeros: a length only
        manifest = dict(v=1, host='PC01', platform='windows', created=1, disks=[dict(n=0, size=size, sector=SEC, label='gpt', head=dict(stored=h),
            parts=[dict(n=1, start=1 << 20, size=4 << 20, method='raw', stored=p1), dict(n=2, start=5 << 20, size=24 << 20, method='used', stored=p2)])])
        kit = dict(host='PC01', target=fake.target(), location=base, manifest=manifest, images='hx/PC01/image-')
        out = d / 'back.raw'
        with mock.patch('builtins.print'):
            self.assertEqual(I.kit_main(kit, ['--disk', '0=%s' % out, '--yes'], env={'HXIMG_S3_SECRET': fake.secret, 'HXIMG_PASSPHRASE': PW}), 0)
        a, b = pathlib.Path(src).read_bytes(), out.read_bytes()
        self.assertEqual(a[:(5 << 20) + (12 << 20)], b[:(5 << 20) + (12 << 20)])
        self.assertEqual(b[(5 << 20) + (12 << 20):(5 << 20) + (13 << 20)], bytes(1 << 20))      # free clusters are not kept
        self.assertEqual(a[(5 << 20) + (13 << 20):], b[(5 << 20) + (13 << 20):])
        read_gpt(out)


class Discover(unittest.TestCase):
    """The layout of a made-up computer: lsblk, /sys/block, /proc/self/mounts and LVM, all from files."""

    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)
        sysb = self.dir / 'sys'
        self.disk = str(self.dir / 'sda')
        gpt_disk(self.disk, 64 << 20, [(1 << 20, 8 << 20), (9 << 20, 16 << 20), (25 << 20, 8 << 20), (33 << 20, 28 << 20)])
        other = str(self.dir / 'sdb'); gpt_disk(other, 16 << 20, [(1 << 20, 8 << 20)])

        def put(path, text):
            (sysb / path).parent.mkdir(parents=True, exist_ok=True); (sysb / path).write_text(str(text) + '\n')
        for name, size in (('sda', 64 << 20), ('sdb', 16 << 20)):
            put(name + '/size', size // 512); put(name + '/queue/logical_block_size', 512); put(name + '/device/model', 'Disk ' + name)
        for n, (start, size) in enumerate([(1 << 20, 8 << 20), (9 << 20, 16 << 20), (25 << 20, 8 << 20), (33 << 20, 28 << 20)], 1):
            put('sda/sda%d/partition' % n, n); put('sda/sda%d/start' % n, start // 512); put('sda/sda%d/size' % n, size // 512)
        put('sdb/sdb1/partition', 1); put('sdb/sdb1/start', 2048); put('sdb/sdb1/size', 16384)
        d = str(self.dir)
        rows = [dict(name='sda', kname='sda', path=self.disk, type='disk', fstype=None, mountpoint=None, pkname=None, rm=False, tran='sata', ro=False),
                dict(name='sda1', kname='sda1', path=d + '/sda1', type='part', fstype='vfat', pkname='sda', rm=False, ro=False),
                dict(name='sda2', kname='sda2', path=d + '/sda2', type='part', fstype='ext4', pkname='sda', rm=False, ro=False),
                dict(name='sda3', kname='sda3', path=d + '/sda3', type='part', fstype='swap', pkname='sda', rm=False, ro=False),
                dict(name='sda4', kname='sda4', path=d + '/sda4', type='part', fstype='LVM2_member', pkname='sda', rm=False, ro=False),
                dict(name='vg0-data', kname='dm-0', path=d + '/vg0-data', type='lvm', fstype='xfs', pkname='sda4', rm=False, ro=False),
                dict(name='sdb', kname='sdb', path=other, type='disk', pkname=None, rm=False, tran='sata', ro=False),
                dict(name='sdb1', kname='sdb1', path=d + '/sdb1', type='part', fstype='ext4', pkname='sdb', rm=False, ro=False),
                dict(name='sdc', kname='sdc', path=d + '/sdc', type='disk', pkname=None, rm=True, tran='usb', ro=False),
                dict(name='zram0', kname='zram0', path='/dev/zram0', type='disk', pkname=None, rm=False, ro=False)]
        (self.dir / 'mounts').write_text('%s/sda1 /boot/efi vfat rw 0 0\n%s/sda2 / ext4 rw,relatime 0 0\n%s/vg0-data /srv xfs rw 0 0\n'
                                         '%s/sdb1 /backup ext4 ro 0 0\n' % (d, d, d, d))
        seg = dict(vg_name='vg0', lv_name='data', lv_path=d + '/vg0-data', lv_attr='-wi-ao----', lv_size=str(8 << 20), segtype='linear',
                   seg_start='0', seg_size=str(8 << 20), seg_pe_ranges=d + '/sda4:0-1', vg_extent_size=str(4 << 20), vg_free=str(16 << 20))
        out = {'lsblk': {'blockdevices': rows}, 'pvs': {'report': [{'pv': [dict(pv_name=d + '/sda4', vg_name='vg0', pe_start=str(1 << 20))]}]},
               'lvs': {'report': [{'lv': [seg]}]}}
        self.run_ = lambda args, **kw: mock.Mock(returncode=0, stdout=json.dumps(out[args[0]]), stderr='')
        for k, v in (('SYS_BLOCK', str(sysb)), ('MOUNTS', str(self.dir / 'mounts'))):
            p = mock.patch.object(I, k, v); p.start(); self.addCleanup(p.stop)

    def test_system_disk(self):
        disks = I.discover('system', self.run_)
        self.assertEqual([d['name'] for d in disks], ['sda'])
        d = disks[0]
        self.assertEqual((d['label'], d['head'], d['size'], d['model']), ('gpt', 1 << 20, 64 << 20, 'Disk sda'))
        got = {p['n']: (p['fs'], p['method'], p['live'], p['mount']) for p in d['parts']}
        self.assertEqual(got, {1: ('vfat', 'raw', False, '/boot/efi'), 2: ('ext4', 'raw', True, '/'), 3: ('swap', 'swap', False, ''),
                               4: ('LVM2_member', 'pv', False, '/srv')})
        pv = d['parts'][3]['regions']
        self.assertEqual([r[:4] for r in pv], [(0, 1 << 20, self.disk, 33 << 20), (1 << 20, 8 << 20, self.disk, (33 << 20) + (1 << 20))])
        self.assertEqual(d['parts'][2]['regions'][0][:2], (0, I.SWAP_HEAD))

    def test_all_disks_leave_out_usb_and_zram(self):
        self.assertEqual([d['name'] for d in I.discover('all', self.run_)], ['sda', 'sdb'])
        sdb = I.discover('all', self.run_)[1]
        self.assertEqual((sdb['parts'][0]['method'], sdb['parts'][0]['live']), ('raw', False))     # mounted read-only


class Server(unittest.TestCase):
    def setUp(self):
        use_tmp_state(self)
        self.t = HX.save_target(dict(kind='s3', name='Offsite', endpoint='https://s3.example.com', region='us-east-1', bucket='backups',
                                     prefix='hx/', access_key='AKTEST', secret_name='S3_SECRET', key_name='FILE_BACKUP_KEY'), 'admin')
        self.pbs = HX.save_target(dict(kind='pbs', name='PBS', server='pbs.example.com', port='8007', datastore='store', auth_id='backup@pbs!hx',
                                       fingerprint='', namespace='', secret_name='PBS_SECRET', key_name='PBS_KEY'), 'admin')

    def plan(self, **kw):
        d = dict(target=self.t['id'], disks='system', days=[5], at='02:00', keep=2, hours=8); d.update(kw)
        return IM.save_plan('WEB01', 'linux', d, 'admin')

    def test_plans(self):
        p = self.plan()
        self.assertEqual((p['disks'], p['keep'], p['hours'], p['enabled']), ('system', 2, 8, True))
        for bad, msg in ((dict(target=self.pbs['id']), 'S3 storage'), (dict(disks='usb'), 'which disks'), (dict(keep=0), 'Keep between'),
                         (dict(hours=24), 'time limit'), (dict(days=[]), 'at least one day')):
            with self.assertRaisesRegex(HX.Error, msg):
                self.plan(**bad)
        with self.assertRaisesRegex(HX.Error, 'Still used by the backup plan of WEB01'):
            HX.delete_target(self.t['id'])
        IM.delete_plan('WEB01')
        self.assertIsNone(IM.plan('WEB01'))

    def finish(self, location, manifest, deleted=()):
        p = IM.plan('WEB01')
        job = IM.job_for('image', 'WEB01', p, self.t, time.time())
        rid = HX.new_run('WEB01', 'image', 'manual', 'admin', self.t['id'], job)
        res = dict(ok=True, location=location, size=100, bytes=1000, files=2, manifest=manifest, warnings=[], deleted=list(deleted))
        self.assertEqual(HX.finish(rid, {'output': 'x\nHXFB-RESULT ' + json.dumps(res), 'run': 'r1'}), 'success')
        return job

    def test_jobs_points_and_retention(self):
        self.plan()
        m = dict(v=1, disks=[dict(n=0, size=1 << 30, label='gpt', model='Disk', head=dict(stored=1, data=1),
                                  parts=[dict(n=1, method='raw', size=1, fs='vfat', live=False), dict(n=2, method='skip', size=1)])])
        job = self.finish('hx/WEB01/image-1/', m)
        self.assertTrue(job['base'].startswith('hx/WEB01/image-'))
        self.assertEqual(job['delete'], [])
        self.finish('hx/WEB01/image-2/', m)
        job = IM.job_for('image', 'WEB01', IM.plan('WEB01'), self.t, time.time())
        self.assertEqual(job['delete'], [dict(location='hx/WEB01/image-1/', keys=['hx/WEB01/image-1/disk0-head.hximg', 'hx/WEB01/image-1/disk0-p1.hximg',
                                                                                     'hx/WEB01/image-1/manifest.hxfb'])])
        self.finish('hx/WEB01/image-3/', m, deleted=['hx/WEB01/image-1/'])
        self.assertEqual([p['location'] for p in IM.points('WEB01')], ['hx/WEB01/image-3/', 'hx/WEB01/image-2/'])
        self.assertEqual(HX.points('WEB01'), [])                     # file restores never see images
        self.assertIn('2 partition(s)', HX.runs('WEB01')[0]['message'])
        self.assertEqual(IM.overview()[0]['last_state'], 'success')

    def test_scripts_fit_and_name_their_secrets(self):
        p = self.plan()
        job = IM.job_for('image', 'WEB01', p, self.t, time.time())
        for platform in ('linux', 'windows'):
            shell, name, body = IM.script(platform, job, self.t)
            self.assertLessEqual(len(body.encode()), 64 * 1024)
            self.assertIn('HX_SECRET_S3_SECRET', body); self.assertIn('HX_SECRET_FILE_BACKUP_KEY', body)
            self.assertNotIn('__HX', body)
            self.assertEqual(name, 'Image backup · Offsite')
        prog = IM.python_program(device=True)
        compile(prog, 'device', 'exec')
        for gone in ('def kit_main', 'def s3_restore', 'def pbs_backup', '"""'):
            self.assertNotIn(gone, prog)
        ns = {}
        exec(compile(prog, 'device', 'exec'), ns)
        self.assertIn(('image', 'image_test'), ns['main'].__code__.co_consts)     # the image program's entry point, not file backup's
        for name in ('backup', 'discover', 'snapshots', 'S3', 'Uploader', 'Sealed', '_sysfs'):
            self.assertTrue(callable(ns[name]), name)
        win = IM.windows_program()
        self.assertIn('namespace HxFileBackup', win); self.assertIn('namespace HxImageBackup', win)

    def test_generated_kit_runs_on_its_own(self):
        fake = fake_s3.S3Fake(); self.addCleanup(fake.close)
        d = pathlib.Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree, d, True)
        src = str(d / 'disk.raw'); gpt_disk(src, 16 << 20, [(1 << 20, 12 << 20)])
        fd = os.open(src, os.O_RDWR); os.pwrite(fd, os.urandom(1 << 20), 2 << 20); os.close(fd)
        rows = HX.load_targets()
        for r in rows:
            if r['id'] == self.t['id']:
                r.update(endpoint=fake.endpoint, access_key=fake.access)
        HX.save_targets(rows); t = HX.target(self.t['id'])
        self.plan()
        job = IM.job_for('image', 'WEB01', IM.plan('WEB01'), t, time.time())
        with mock.patch('builtins.print'):
            res = I.backup(job, fake.secret, PW, disks=layout(src, 16 << 20, [(1, 1 << 20, 12 << 20, 'ext4', '/', 'raw', False, None)]))
        rid = HX.new_run('WEB01', 'image', 'manual', 'admin', t['id'], job)
        HX.finish(rid, {'output': 'HXFB-RESULT ' + json.dumps(dict(res, ok=True))})
        pt = IM.point(IM.points('WEB01')[0]['id'], 'WEB01')
        name, text = IM.kit('WEB01', pt, t)
        self.assertTrue(name.startswith('hx-recovery-WEB01-') and name.endswith('.py'))
        self.assertNotIn(fake.secret, text); self.assertNotIn(PW, text)
        kit = d / name; kit.write_text(text)
        h = subprocess.run([sys.executable, '-I', str(kit), '--help'], capture_output=True, text=True)
        self.assertEqual(h.returncode, 0); self.assertIn('--verify', h.stdout)
        out = d / 'restored.raw'
        env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HXIMG_S3_SECRET': fake.secret, 'HXIMG_PASSPHRASE': PW}
        r = subprocess.run([sys.executable, '-I', str(kit), '--disk', '0=%s' % out, '--yes'], capture_output=True, text=True, env=env, timeout=120)
        if ROOT:
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(pathlib.Path(src).read_bytes(), out.read_bytes())
        else:
            self.assertIn('as root', r.stdout)
        v = subprocess.run([sys.executable, '-I', str(kit), '--verify'], capture_output=True, text=True, env=env, timeout=120)
        self.assertEqual(v.returncode, 0, v.stdout + v.stderr)


class Scheduler(unittest.TestCase):
    def setUp(self):
        use_tmp_state(self)
        self.t = HX.save_target(dict(kind='s3', name='Offsite', endpoint='https://s3.example.com', region='us-east-1', bucket='backups',
                                     prefix='hx/', access_key='AKTEST', secret_name='S3_SECRET', key_name='FILE_BACKUP_KEY'), 'admin')
        self.now = datetime.datetime(2026, 12, 16, 1, 31).timestamp()
        before = datetime.datetime(2026, 12, 14, 12, 0).timestamp()
        HX.save_plan('WEB01', 'linux', dict(target=self.t['id'], paths=['/etc'], days=[2], at='01:30', keep=3), 'admin', now=before)
        IM.save_plan('WEB01', 'linux', dict(target=self.t['id'], days=[2], at='01:30', keep=2, hours=8), 'admin', now=before)

    def run_tick(self, now, broker):
        with mock.patch.object(FB, 'notify'), mock.patch.object(FB, 'audit'):
            started = FB.tick(now, broker)
            for th in [t for t in threading.enumerate() if t.name.startswith('file-backup-')]:
                th.join(10)
        return started

    def test_files_then_image_one_at_a_time(self):
        seen = []

        def ok(req, timeout, rid):
            seen.append((req['name'], req['timeout']))
            if req['name'].startswith('Image'):
                return {'run': 'b', 'state': 'success', 'output': 'HXFB-RESULT ' + json.dumps(dict(ok=True, location='hx/WEB01/image-x/', size=5, bytes=9,
                                                                                                    files=1, manifest={'v': 1, 'disks': []}, warnings=[], deleted=[]))}
            return {'run': 'a', 'state': 'success', 'output': 'HXFB-RESULT {"ok":true,"location":"hx/WEB01/x.hxfb","size":1,"files":1,"bytes":1,"deleted":[]}'}
        self.assertEqual(self.run_tick(self.now, ok), ['WEB01'])
        self.assertEqual(seen[0][0], 'File backup · Offsite')
        self.assertEqual(self.run_tick(self.now + 30, ok), ['WEB01'])
        self.assertEqual(seen[1], ('Image backup · Offsite', 8 * 3600))
        self.assertEqual(self.run_tick(self.now + 60, ok), [])
        self.assertEqual([r['op'] for r in HX.runs('WEB01')], ['image', 'backup'])
        self.assertEqual(IM.points('WEB01')[0]['location'], 'hx/WEB01/image-x/')

    def test_offline_image_is_retried_on_its_own_plan(self):
        HX.delete_plan('WEB01')

        def offline(req, timeout, rid):
            raise FB.BrokerError('WEB01: not reachable')
        self.assertEqual(self.run_tick(self.now, offline), ['WEB01'])
        self.assertIn('tried again', HX.runs('WEB01')[0]['message'])
        self.assertEqual(self.run_tick(self.now + 60, offline), [])
        self.assertEqual(self.run_tick(self.now + HX.RETRY + 1, offline), ['WEB01'])
        self.assertEqual(self.run_tick(self.now + HX.GRACE + 60, offline), [])
        self.assertEqual(HX.runs('WEB01')[0]['state'], 'missed')


class Web(unittest.TestCase):
    class Handler:
        def __init__(self, path, body=None):
            self.path = path; self.body = body; self.hx_view = None; self.out = None
            self.headers = {'X-HX-FileBackup': '1', 'Origin': 'https://ops.example.com', 'X-HX-Client': '192.0.2.10'}

        def data(self, limit):
            return self.body

        def reply(self, status, obj):
            self.out = (status, obj)

    def setUp(self):
        use_tmp_state(self)
        self.t = HX.save_target(dict(kind='s3', name='Offsite', endpoint='https://s3.example.com', region='us-east-1', bucket='backups',
                                     prefix='hx/', access_key='AKTEST', secret_name='S3_SECRET', key_name='FILE_BACKUP_KEY'), 'admin')
        fleet = [{'name': 'WEB01', 'kind': 'linux', 'online': True}, {'name': 'PC01', 'kind': 'windows', 'online': False}]
        self.cmd = mock.Mock(PREFIX='/updates/command/', HOST='ops.example.com', fleet=lambda: fleet, ops_read_only=lambda a: False)

    def call(self, path, body=None, post=True):
        h = self.Handler('/updates/command/file-backup/' + path, body)
        with mock.patch.object(FB, 'can', lambda a, p, host=None: True), mock.patch.object(FB, 'audit') as self.audit:
            FB.web(h, post, h.path.split('?')[0], {'user': 'admin'}, self.cmd)
        return h.out

    def test_image_plan_run_state_and_kit(self):
        plan = dict(target=self.t['id'], disks='all', days=[6], at='03:00', keep=3, hours=4)
        self.assertEqual(self.call('api/image_plan', {'host': 'PC01', 'plan': plan})[0], 200)       # offline is fine for a plan
        self.assertEqual(self.call('api/image_plan', {'host': 'WEB01', 'plan': plan})[0], 200)
        started = []
        with mock.patch.object(FB, 'launch', lambda *a, **k: started.append(a)):
            self.assertEqual(self.call('api/image_run', {'host': 'WEB01'})[0], 200)
        self.assertEqual((started[0][1], started[0][4]['op'], started[0][4]['disks'], started[0][5]), ('WEB01', 'image', 'all', 4))
        self.assertEqual(self.call('api/image_run', {'host': 'PC01'}), (400, {'error': 'PC01 is offline'}))
        st, out = self.call('api/state?host=WEB01', post=False)
        self.assertEqual((out['image_plan']['disks'], out['image_points'], out['image_hours']), ('all', [], list(IM.HOURS)))
        HX.finish(HX.runs('WEB01')[0]['id'], {'output': 'HXFB-RESULT ' + json.dumps(dict(
            ok=True, location='hx/WEB01/image-x/', size=5, bytes=9, files=1, warnings=[], deleted=[],
            manifest={'v': 1, 'host': 'WEB01', 'created': 1, 'disks': [{'n': 0, 'size': 1, 'sector': 512, 'label': 'gpt', 'parts': []}]}))})
        pid = IM.points('WEB01')[0]['id']
        st, out = self.call('api/image_kit', {'host': 'PC01', 'point': pid})
        self.assertEqual((st, out['error']), (400, 'That image is no longer available'))
        st, out = self.call('api/image_kit', {'host': 'WEB01', 'point': pid})
        self.assertEqual(st, 200)
        self.assertIn('kit_main(KIT', out['text'])
        self.assertEqual(self.audit.call_args[0][:2], ('imagebackup.kit', 'admin @ 192.0.2.10'))
        self.assertEqual(self.call('api/state', post=False)[1]['image_plans'][0]['host'], 'PC01')

    def test_routes(self):
        P = '/updates/command/file-backup/api/'
        for op in ('image_run', 'image_test', 'image_kit'):
            self.assertEqual(hxrbac.classify('command', P + op, {'host': 'WEB01'}), ('backup', ['WEB01']))
        for op in ('image_plan', 'image_plan_delete'):
            self.assertEqual(hxrbac.classify('command', P + op, {'host': 'WEB01'}), ('settings', []))


if __name__ == '__main__':
    unittest.main()
