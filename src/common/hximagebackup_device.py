#!/usr/bin/env python3
"""HyperX RMM image backup: the Linux device program, and the recovery kit that puts an image back on bare metal.

Like the file backup program (hxfilebackup_device.py), this file is never copied to a device. hximagebackup.py puts
the file backup program (for its S3 client, multipart uploader and seal) and this text into one generated script,
which the Remote broker runs as root with the two vault secrets of the storage target, for that run only.

What an image holds
  For every chosen disk: its first sectors (partition table, boot code, the gap where GRUB lives on BIOS disks, and
  the extended boot records of logical partitions), and every partition:
    raw   every byte of the partition (file systems, BIOS boot and EFI partitions, LUKS, RAID members, unknown ones).
          Runs of zeros are stored as a length only.
    pv    an LVM physical volume: its LVM header (read before anything else changes it) and, at their place in the
          volume, the extents of each logical volume. Logical volumes in use are read from an LVM snapshot when the
          volume group has free space, so they are consistent; free extents are not stored.
    swap  only the swap header (the rest is never needed).
    skip  the extended partition of an MBR disk (its boot records are in the disk's first object).
  A partition that is read while it is mounted and written to is marked "live": its image is like a power cut in the
  middle of the read, so the recovery kit runs a file system check on it after the restore. Use LVM with free space
  in the volume group to avoid this.

Storage (S3 only; Proxmox Backup Server has no way to put an image back on bare metal)
  <prefix><HOST>/image-<YYYYmmdd-HHMMSS>/disk<N>-head.hximg      the disk's first sectors
                                       /disk<N>-p<M>.hximg        partition M of disk N
                                       /manifest.hxfb             the layout (JSON), so a kit can restore any image
  Every object is the file backup's sealed container (see hxfilebackup_device.py) with "format" "hximg.gz" (or
  "json.gz" for the manifest): openssl -d and gunzip give the plain stream below, so an image is readable without
  HyperX RMM too.

Plain image stream
  "HXIMG1\\n"  4-byte big-endian length  JSON {"v":1,"size":<bytes the offsets are within>,"what":...}
  records    8-byte offset  4-byte length  1-byte kind (0 data, followed by the bytes; 1 zeros)
  end        offset 2^64-1, length 0, kind 255, then the 8-byte count of data bytes
Offsets are from the start of the partition (from the start of the disk in the head object).

The recovery kit (op "kit", see hximagebackup.py) is this program with the image's manifest and storage target in
front of it, run as root from any Linux live USB with python3 and openssl (Ubuntu Desktop "Try Ubuntu", Debian live,
SystemRescue). It asks for the storage secret and the encryption passphrase, writes the disks, rebuilds the GPT
backup header for the new disk's size and checks file systems that were imaged live. It can also restore into a
disk image file (a .raw file for a virtual machine) and list or check every image of the device in the bucket.
"""
import base64, getpass, hashlib, hmac, io, json, os, re, stat, struct, subprocess, sys, threading, time, zlib

try:                       # in a generated script or kit the file backup program is in front of this one
    from hxfilebackup_device import Fail, need, say, human, S3, Uploader, mac_key, MAGIC, ITER, openssl_args, openssl_env
except ImportError:
    pass

IMG = b'HXIMG1\n'
REC = struct.Struct('>QIB')
END = (1 << 64) - 1
DATA, ZEROS, STOP = 0, 1, 255
BLOCK = 1 << 20
ZERO = bytes(BLOCK)
MAX_HEAD = 16 << 20                 # disk head object: up to the first partition, at most 16 MB
SWAP_HEAD = 64 << 10
EXTENDED = (0x05, 0x0f, 0x85)
GPT_SIG = b'EFI PART'
SYSTEM_MOUNTS = ('/', '/boot', '/boot/efi', '/efi', '/usr', '/var')
QUIET_MOUNTS = ('/boot', '/boot/efi', '/efi')     # written only by kernel and boot loader updates: not flagged as in use
SNAP_MIN = 256 << 20
SYS_BLOCK = '/sys/block'            # (tests point these at a made-up computer)
MOUNTS = '/proc/self/mounts'


# ---------------------------------------------------------------------------------------------- the sealed container
def box_header(salt, fmt):
    h = json.dumps({'v': 1, 'format': fmt, 'iter': ITER, 'salt': base64.b64encode(salt).decode()}, separators=(',', ':')).encode()
    return MAGIC + len(h).to_bytes(4, 'big') + h


def parse_box_header(data):
    """(header, length) from the first bytes of a sealed object."""
    need(data[:len(MAGIC)] == MAGIC, 'This is not a HyperX RMM backup object')
    n = int.from_bytes(data[6:10], 'big')
    need(0 < n <= 4096 and len(data) >= 10 + n, 'The object header is damaged')
    h = json.loads(data[10:10 + n])
    need(isinstance(h, dict) and h.get('v') == 1 and h.get('format') in ('hximg.gz', 'json.gz') and type(h.get('iter')) is int
         and 1000 <= h['iter'] <= 10000000, 'The object header is not supported')
    h['salt'] = base64.b64decode(h['salt'])
    need(len(h['salt']) == 16, 'The object header is damaged')
    return h, 10 + n


class Sealed:
    """Plain bytes in; gzip, openssl AES-256-CBC, the HMAC seal and an S3 multipart upload out."""

    def __init__(self, s3, key, passphrase, fmt='hximg.gz'):
        salt = os.urandom(16)
        self.up = Uploader(s3, key, hmac.new(mac_key(passphrase, salt), digestmod=hashlib.sha256))
        self.z = zlib.compressobj(6, zlib.DEFLATED, 31)
        self.errors = []; self.proc = None
        try:
            self.up.write(box_header(salt, fmt))
            self.proc = subprocess.Popen(openssl_args(False, ITER), stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=openssl_env(passphrase))
        except BaseException:
            self.up.abort(); raise
        self.th = threading.Thread(target=self._pump, daemon=True); self.th.start()

    def _pump(self):
        try:
            while True:
                b = self.proc.stdout.read(BLOCK)
                if not b:
                    return
                if not self.errors:
                    self.up.write(b)
        except BaseException as e:
            self.errors.append(e)
            try:                       # keep openssl's output flowing so the writer never blocks
                while self.proc.stdout.read(BLOCK):
                    pass
            except (OSError, ValueError):
                pass

    def write(self, b):
        if self.errors:
            raise self.errors[0]
        c = self.z.compress(b)
        if c:
            self.proc.stdin.write(c)

    def close(self):
        self.proc.stdin.write(self.z.flush()); self.proc.stdin.close()
        self.th.join(); rc = self.proc.wait(); self.proc.stdout.close()
        if self.errors:
            raise self.errors[0]
        need(rc == 0, 'openssl could not encrypt the image (exit %d)' % rc)
        return self.up.close()

    def abort(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
        for f in (self.proc.stdin, self.proc.stdout) if self.proc else ():
            try:
                f.close()
            except OSError:
                pass
        self.up.abort()


class Image:
    """Writes the plain image stream (records) into a Sealed sink."""

    def __init__(self, out, meta):
        self.out = out; self.data = 0; self.zero_at = None; self.zero_n = 0
        m = json.dumps(dict(meta, v=1), separators=(',', ':')).encode()
        out.write(IMG + len(m).to_bytes(4, 'big') + m)

    def _flush_zeros(self):
        if self.zero_n:
            self.out.write(REC.pack(self.zero_at, self.zero_n, ZEROS))
        self.zero_at, self.zero_n = None, 0

    def block(self, off, b):
        if b == ZERO[:len(b)]:
            if self.zero_n and self.zero_at + self.zero_n == off and self.zero_n + len(b) < (1 << 30):
                self.zero_n += len(b)
            else:
                self._flush_zeros(); self.zero_at, self.zero_n = off, len(b)
            return
        self._flush_zeros()
        self.out.write(REC.pack(off, len(b), DATA)); self.out.write(b); self.data += len(b)

    def close(self):
        self._flush_zeros()
        self.out.write(REC.pack(END, 0, STOP) + self.data.to_bytes(8, 'big'))


def copy_region(img, fd, src_off, length, dst_off, what):
    done = 0
    while done < length:
        n = min(BLOCK - (dst_off + done) % BLOCK, length - done)
        try:
            b = os.pread(fd, n, src_off + done)
        except OSError as e:
            raise Fail('Could not read %s at %s: %s' % (what, human(src_off + done), e.strerror or type(e).__name__))
        need(len(b) == n, '%s ended before the expected size' % what)
        img.block(dst_off + done, b); done += n
        if done % (256 * BLOCK) == 0:
            try:
                os.posix_fadvise(fd, src_off, done, os.POSIX_FADV_DONTNEED)   # do not push the device's cache out
            except (OSError, AttributeError):
                pass


# ---------------------------------------------------------------------------------------------- partition tables
def read_at(path, off, n):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        try:
            try:          # LVM writes its header past the cache: read what is on the disk
                os.posix_fadvise(fd, off, n, os.POSIX_FADV_DONTNEED)
            except (OSError, AttributeError):
                pass
            return os.pread(fd, n, off)
        finally:
            os.close(fd)
    except OSError as e:
        raise Fail('Cannot read %s: %s' % (path, e.strerror or type(e).__name__))


def table_kind(path, sector):
    head = read_at(path, 0, 2 * sector)
    if len(head) >= sector + 8 and head[sector:sector + 8] == GPT_SIG:
        return 'gpt'
    if len(head) >= 512 and head[510:512] == b'\x55\xaa':
        return 'mbr'
    return 'none'


def mbr_entries(sector0):
    """[(slot 1-4, type, first LBA, sectors)] of an MBR."""
    out = []
    for i in range(4):
        e = sector0[446 + 16 * i:462 + 16 * i]
        typ = e[4]; lba, n = struct.unpack('<II', e[8:16])
        if typ and n:
            out.append((i + 1, typ, lba, n))
    return out


def ebr_sectors(path, sector=512):
    """Disk offsets of the extended boot records of an MBR disk (they chain the logical partitions)."""
    s0 = read_at(path, 0, 512)
    ext = next((e for e in mbr_entries(s0) if e[1] in EXTENDED), None)
    if not ext:
        return []
    base = ext[2]; lba = base; out = []
    for _ in range(128):
        need(lba not in [o // sector for o in out], 'The extended partition chain loops')
        out.append(lba * sector)
        b = read_at(path, lba * sector, 512)
        if len(b) < 512 or b[510:512] != b'\x55\xaa':
            break
        typ, rel = b[462 + 4], struct.unpack_from('<I', b, 462 + 8)[0]     # the second entry links to the next record
        if typ not in EXTENDED or not rel:
            break
        lba = base + rel
    return out


def fix_gpt(fd, size, sector):
    """After the first sectors of a GPT disk were written to a disk of `size` bytes: point the primary header at the new
    end of the disk and write the backup entries and header there (both with new checksums). Returns the last LBA."""
    hdr = bytearray(os.pread(fd, sector, sector))
    need(hdr[:8] == GPT_SIG, 'The restored disk has no GPT header')
    hsize = struct.unpack_from('<I', hdr, 12)[0]
    need(92 <= hsize <= sector, 'The GPT header is damaged')
    entries_lba, count, esize = struct.unpack_from('<QII', hdr, 72)
    need(0 < count <= 4096 and 128 <= esize <= 1024 and esize % 8 == 0, 'The GPT header is damaged')
    table = os.pread(fd, count * esize, entries_lba * sector)
    need(len(table) == count * esize, 'The GPT entries are missing')
    need(zlib.crc32(table) & 0xffffffff == struct.unpack_from('<I', hdr, 88)[0], 'The GPT entries do not match their checksum')
    last = size // sector - 1
    ents = -(-count * esize // sector)
    last_usable = last - ents - 1
    used_end = max([struct.unpack_from('<Q', table, i * esize + 40)[0] for i in range(count)
                    if table[i * esize:i * esize + 16] != bytes(16)] or [0])
    need(used_end <= last_usable, 'The disk is too small for the partitions of this image')

    def seal(h):
        struct.pack_into('<I', h, 16, 0)
        struct.pack_into('<I', h, 16, zlib.crc32(bytes(h[:hsize])) & 0xffffffff)
        return bytes(h)
    struct.pack_into('<QQ', hdr, 24, 1, last)            # this header, the other one
    struct.pack_into('<Q', hdr, 48, last_usable)
    os.pwrite(fd, seal(hdr), sector)
    back = bytearray(hdr)
    struct.pack_into('<QQ', back, 24, last, 1)
    struct.pack_into('<Q', back, 72, last - ents)
    os.pwrite(fd, table + bytes(ents * sector - len(table)), (last - ents) * sector)
    os.pwrite(fd, seal(back), last * sector)
    mbr = bytearray(os.pread(fd, 512, 0))                 # the protective MBR covers the whole disk
    if mbr[510:512] == b'\x55\xaa' and mbr[446 + 4] == 0xee:
        struct.pack_into('<I', mbr, 446 + 12, min(last, 0xffffffff))
        os.pwrite(fd, bytes(mbr), 0)
    return last


# ---------------------------------------------------------------------------------------------- what is on this computer
def _json(run, args):
    r = run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=120)
    need(r.returncode == 0, '%s failed: %s' % (args[0], (r.stderr or '').strip()[:200]))
    return json.loads(r.stdout or '{}')


def _sysfs(*p):
    with open(os.path.join(SYS_BLOCK, *p)) as f:
        return f.read().strip()


def lvm_report(run):
    """({pv path: (pe_start, vg)}, [lv segment rows]) or ({}, []) when LVM is not installed."""
    env_lvm = ['--reportformat', 'json', '--units', 'b', '--nosuffix']
    try:
        pvs = _json(run, ['pvs'] + env_lvm + ['-o', 'pv_name,vg_name,pe_start'])
    except FileNotFoundError:
        return {}, []
    lvs = _json(run, ['lvs', '--segments'] + env_lvm + ['-o', 'vg_name,lv_name,lv_path,lv_attr,lv_size,segtype,seg_start,seg_size,'
                                                                 'seg_pe_ranges,vg_extent_size,vg_free'])
    rows = lambda d, k: [r for rep in d.get('report', []) for r in rep.get(k, [])]
    return {os.path.realpath(r['pv_name']): (int(r['pe_start'] or 0), r.get('vg_name', '')) for r in rows(pvs, 'pv')}, rows(lvs, 'lv')


def plan_pv(part, pe_start, segs):
    """[(offset in the volume, length, lv segment or None)] of an LVM physical volume: its header, then the extents of
    each logical volume. None when it holds something other than linear logical volumes."""
    regions = [(0, pe_start, None)]
    for s in segs:
        if s['segtype'] not in ('linear', 'striped'):
            return None
        ranges = s['seg_pe_ranges'].split()
        if len(ranges) != 1:
            return None
        dev, _, rng = ranges[0].rpartition(':')
        if os.path.realpath(dev) != part['path']:
            continue
        a, b = (int(x) for x in rng.split('-'))
        ext = int(s['vg_extent_size'])
        regions.append((pe_start + a * ext, (b - a + 1) * ext, s))
    return regions


def discover(mode, run=subprocess.run):
    """The disks to image: [{n, name, path, size, sector, label, model, head, ebr, parts}] (see the module docstring)."""
    rows = _json(run, ['lsblk', '-J', '-b', '-l', '-o', 'NAME,KNAME,PATH,TYPE,FSTYPE,MOUNTPOINT,PKNAME,RM,TRAN,RO'])['blockdevices']
    by = {}
    for r in rows:
        by.setdefault(r['kname'], dict(r, parents=set()))['parents'].add(r.get('pkname'))
    disks = [r for r in by.values() if r['type'] == 'disk' and not re.match(r'(zram|ram|loop|nbd|fd)\d', r['kname']) and str(r.get('rm')) in ('0', 'False', 'false') and r.get('tran') != 'usb'
             and str(r.get('ro')) in ('0', 'False', 'false')]
    mounts = {}
    with open(MOUNTS) as f:
        for line in f:
            p = line.split()
            if len(p) >= 4:
                mounts.setdefault(os.path.realpath(p[0]), []).append((p[1].replace('\\040', ' '), 'rw' in p[3].split(',')))

    def ancestors(k, seen=None):
        seen = seen or set()
        for p in by.get(k, {}).get('parents', ()):
            if p and p not in seen:
                seen.add(p); ancestors(p, seen)
        return seen

    def users(k):          # k itself and every device stacked on it, with their mounts
        out = [k]; stack = [k]
        while stack:
            x = stack.pop()
            for r in by.values():
                if x in r['parents'] and r['kname'] not in out:
                    out.append(r['kname']); stack.append(r['kname'])
        return out

    def mounted(k):
        return [m for u in users(k) for m in mounts.get(os.path.realpath(by[u]['path'] or '/dev/' + u), [])]
    if mode == 'system':
        keep = set()
        for r in by.values():
            if any(m in SYSTEM_MOUNTS for m, _ in mounts.get(os.path.realpath(r['path'] or '/dev/' + r['kname']), [])):
                keep |= ancestors(r['kname']) | {r['kname']}
        disks = [d for d in disks if d['kname'] in keep]
    need(disks, 'No disk to image was found (USB and removable disks are left out)')
    pvs, segs = lvm_report(run)
    out = []
    for n, d in enumerate(sorted(disks, key=lambda d: d['kname'])):
        k = d['kname']; path = os.path.realpath(d['path'])
        size = int(_sysfs(k, 'size')) * 512; sector = int(_sysfs(k, 'queue', 'logical_block_size'))
        try:
            model = _sysfs(k, 'device', 'model')
        except OSError:
            model = ''
        label = table_kind(path, sector)
        types = {e[0]: e[1] for e in mbr_entries(read_at(path, 0, 512))} if label == 'mbr' else {}
        parts = []
        for name in sorted(os.listdir(os.path.join(SYS_BLOCK, k))):
            if not os.path.exists(os.path.join(SYS_BLOCK, k, name, 'partition')):
                continue
            pn = int(_sysfs(k, name, 'partition'))
            start = int(_sysfs(k, name, 'start')) * 512; psize = int(_sysfs(k, name, 'size')) * 512
            r = by.get(name, {}); ppath = os.path.realpath(r.get('path') or '/dev/' + name)
            parts.append(plan_part(dict(n=pn, kname=name, path=ppath, disk=path, start=start, size=psize, fs=r.get('fstype') or '',
                                        mbr_type=types.get(pn)), mounted(name) if name in by else [], pvs, segs))
        if not parts:     # a file system or LVM volume on the whole disk
            parts.append(plan_part(dict(n=0, kname=k, path=path, disk=path, start=0, size=size, fs=d.get('fstype') or '', mbr_type=None),
                                   mounted(k), pvs, segs))
            label = 'none'
        first = min([p['start'] for p in parts if p['start']] or [0])
        out.append(dict(n=n, name=k, path=path, size=size, sector=sector, label=label, model=model,
                        head=min(first, MAX_HEAD) if label != 'none' else 0,
                        ebr=ebr_sectors(path, sector) if label == 'mbr' else [], parts=parts))
    return out


def plan_part(p, mounts, pvs, segs):
    """Decide how one partition is read: p gets method, regions [(offset in partition, length, device, device offset,
    lv segment or None)], live, note."""
    rw = [m for m, w in mounts if w and m not in QUIET_MOUNTS]
    p.update(method='raw', live=bool(rw), mount=', '.join(sorted(m for m, _ in mounts))[:200], note='')
    if p['mbr_type'] in EXTENDED:
        p.update(method='skip', regions=[], live=False, note='extended partition (its boot records are in the disk head)')
        return p
    if p['fs'] == 'swap':
        p.update(method='swap', regions=[(0, min(SWAP_HEAD, p['size']), p['disk'], p['start'], None)], live=False)
        return p
    if p['fs'] == 'LVM2_member' and p['path'] in pvs:
        pe_start, vg = pvs[p['path']]
        regions = plan_pv(p, pe_start, [s for s in segs if s.get('vg_name') == vg])
        if regions is not None:
            # Read from the volume itself; logical volumes in use move to a snapshot in snapshots().
            p.update(method='pv', vg=vg, live=False, regions=[(o, n, p['disk'], p['start'] + o, s) for o, n, s in regions])
            return p
        p['note'] = 'holds thin, RAID or other non-linear logical volumes: read whole'
        p['live'] = True
    p['regions'] = [(0, p['size'], p['disk'], p['start'], None)]
    return p


# ---------------------------------------------------------------------------------------------- LVM snapshots
def snapshots(disks, run=subprocess.run):
    """Make an LVM snapshot of every logical volume in use that is read for a pv partition, when its volume group has
    room; regions then read the snapshot. Returns [(vg, snapshot name)] to remove afterwards."""
    made = []; free = {}; done = {}
    for d in disks:
        for p in d['parts']:
            if p['method'] != 'pv':
                continue
            new = []
            for o, n, src, so, s in p['regions']:
                if s is None:
                    new.append((o, n, src, so, s)); continue
                lv = (s['vg_name'], s['lv_name'])
                if lv not in done:
                    done[lv] = None
                    attr = s.get('lv_attr') or ''
                    if len(attr) > 5 and attr[4] == 'a' and attr[5] == 'o':          # active and open: in use
                        f = free.setdefault(s['vg_name'], int(s.get('vg_free') or 0))
                        want = min(f - 4 * int(s['vg_extent_size']), max(int(s['lv_size']) // 10, 1 << 30), 32 << 30)
                        if want >= SNAP_MIN:
                            name = 'hximg-' + os.urandom(3).hex()
                            r = run(['lvcreate', '-q', '-s', '-n', name, '-L', '%db' % (want // int(s['vg_extent_size']) * int(s['vg_extent_size'])),
                                     '%s/%s' % lv], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=300)
                            if r.returncode == 0:
                                made.append((s['vg_name'], name)); free[s['vg_name']] = f - want
                                done[lv] = '/dev/%s/%s' % (s['vg_name'], name)
                                say('Snapshot of %s/%s made (%s)' % (lv[0], lv[1], human(want)))
                            else:
                                say('No snapshot of %s/%s: %s' % (lv[0], lv[1], (r.stdout or '').strip()[-200:]))
                        else:
                            say('No snapshot of %s/%s: the volume group has too little free space' % lv)
                        if not done[lv]:
                            p['live'] = True
                new.append((o, n, done[lv], int(s['seg_start']), s) if done[lv] else (o, n, src, so, s))
            p['regions'] = new
    return made


def drop_snapshots(made, run=subprocess.run):
    for vg, name in made:
        r = run(['lvremove', '-q', '-f', '%s/%s' % (vg, name)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=300)
        if r.returncode:
            say('Could not remove the snapshot %s/%s: %s' % (vg, name, (r.stdout or '').strip()[-200:]))


# ---------------------------------------------------------------------------------------------- backup
def obj_key(base, disk, part=None):
    """Object names are fixed by the layout, so the manifest (which travels in the run's last 8 KB of output) has none."""
    return base + ('disk%d-head.hximg' % disk if part is None else 'disk%d-p%d.hximg' % (disk, part))


def _send(s3, key, passphrase, meta, regions, cache=None):
    """One image object from regions [(offset, length, device, device offset)]; returns (stored bytes, data bytes)."""
    sink = Sealed(s3, key, passphrase)
    fds = {}
    try:
        img = Image(sink, meta)
        for o, n, src, so in sorted(regions):
            if cache and (src, so, n) in cache:
                b = cache[(src, so, n)]
                for i in range(0, n, BLOCK):
                    img.block(o + i, b[i:i + BLOCK])
                continue
            if src not in fds:
                try:
                    fds[src] = os.open(src, os.O_RDONLY | os.O_CLOEXEC)
                except OSError as e:
                    raise Fail('Cannot open %s: %s' % (src, e.strerror or type(e).__name__))
                try:          # what logical volumes wrote is not in this device's cache: read it from the disk
                    os.posix_fadvise(fds[src], 0, 0, os.POSIX_FADV_DONTNEED)
                except (OSError, AttributeError):
                    pass
            copy_region(img, fds[src], so, n, o, src)
        img.close()
        return sink.close(), img.data
    except BaseException:
        sink.abort(); raise
    finally:
        for fd in fds.values():
            os.close(fd)


def backup(job, secret, passphrase, disks=None, run=subprocess.run, clock=time.time):
    need(passphrase, 'The encryption key from the vault is empty')
    need(job['target']['kind'] == 's3', 'Image backup stores images in S3 storage')
    s3 = S3(job['target'], secret, clock)
    base = job['base']
    disks = disks if disks is not None else discover(job.get('disks', 'system'), run)
    # LVM headers are read before snapshots change them, so a restored volume group has no leftover snapshot in it.
    cache = {}
    for d in disks:
        for p in d['parts']:
            if p['method'] == 'pv':
                o, n, src, so, _ = p['regions'][0]
                need(n <= MAX_HEAD, 'The LVM header of %s partition %d is larger than expected' % (d['name'], p['n']))
                cache[(src, so, n)] = read_at(src, so, n)
    os.sync()
    made = snapshots(disks, run) if any(p['method'] == 'pv' for d in disks for p in d['parts']) else []
    manifest = dict(v=1, host=job['host'], platform='linux', created=int(job['time']), disks=[])
    stored = data = 0; warnings = []
    try:
        for d in disks:
            say('Disk %s: %s %s, %s partition table' % (d['name'], human(d['size']), d['model'], d['label'].upper()))
            md = dict(n=d['n'], name=d['name'], model=d['model'], size=d['size'], sector=d['sector'], label=d['label'], parts=[])
            if d['head'] or d['ebr']:
                key = obj_key(base, d['n'])
                regions = ([(0, d['head'], d['path'], 0)] if d['head'] else []) + [(o, 512 * (d['sector'] // 512 or 1), d['path'], o) for o in d['ebr']]
                st, n = _send(s3, key, passphrase, dict(what='head', size=d['size']), regions)
                md['head'] = dict(stored=st, data=n); stored += st; data += n
            for p in d['parts']:
                mp = dict(n=p['n'], start=p['start'], size=p['size'], fs=p['fs'], mount=p['mount'][:60], method=p['method'], live=p['live'])
                if p['method'] != 'skip':
                    key = obj_key(base, d['n'], p['n'])
                    t0 = time.time()
                    st, n = _send(s3, key, passphrase, dict(what='partition', size=p['size'], fs=p['fs']),
                                  [r[:4] for r in p['regions']], cache)
                    mp.update(stored=st, data=n); stored += st; data += n
                    say('  partition %d (%s, %s%s): %s read, %s stored in %ds%s' % (
                        p['n'], p['fs'] or 'unknown', human(p['size']), ', ' + p['mount'] if p['mount'] else '', human(n), human(st),
                        time.time() - t0, '; read while in use' if p['live'] else ''))
                    if p['live']:
                        warnings.append('%s partition %d (%s) was read while in use' % (d['name'], p['n'], p['mount'] or p['fs']))
                md['parts'].append(mp)
            manifest['disks'].append(md)
        for vg, name in made:     # a snapshot that filled up cannot be read back correctly
            r = run(['lvs', '--noheadings', '-o', 'lv_attr', '%s/%s' % (vg, name)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    universal_newlines=True, timeout=120)
            need(r.returncode != 0 or (r.stdout.strip()[4:5] != 'I'), 'The LVM snapshot %s/%s filled up during the backup: the image is not usable. '
                                                                      'Free more space in the volume group or back up at a quieter time.' % (vg, name))
        sink = Sealed(s3, base + 'manifest.hxfb', passphrase, 'json.gz')
        try:
            sink.write(json.dumps(manifest, separators=(',', ':')).encode()); sink.close()
        except BaseException:
            sink.abort(); raise
    finally:
        drop_snapshots(made, run)
    deleted = []
    for old in job.get('delete') or []:
        ok = True
        for k in old.get('keys') or []:
            try:
                s3.delete(k)
            except Fail as e:
                ok = False; say('Could not delete %s of an expired image: %s' % (k, e))
        if ok:
            deleted.append(old['location'])
    for w in warnings:
        say('Warning: ' + w)
    say('Image stored at %s: %s read, %s stored' % (base, human(data), human(stored)))
    return dict(location=base, size=stored, bytes=data, files=sum(1 for d in manifest['disks'] for p in d['parts'] if p['method'] != 'skip'),
                manifest=manifest, warnings=warnings[:8], deleted=deleted)


def test(job, secret, passphrase, clock=time.time):
    """What would be imaged, and the storage: nothing is read from the disks."""
    need(passphrase, 'The encryption key from the vault is empty')
    disks = discover(job.get('disks', 'system'))
    for d in disks:
        say('Disk %s: %s %s, %s, %d partitions' % (d['name'], human(d['size']), d['model'], d['label'].upper(), len(d['parts'])))
        for p in d['parts']:
            say('  %d %s %s %s %s' % (p['n'], p['fs'] or '-', human(p['size']), p['method'], p['mount'] or ''))
    s3 = S3(job['target'], secret, clock)
    s3.put(job['base'] + '.hyperx-write-test', b'HyperX RMM image backup write test\n'); s3.delete(job['base'] + '.hyperx-write-test')
    return dict(disks=len(disks))


# ---------------------------------------------------------------------------------------------- reading an image back
class Parser:
    """Feeds the plain image stream; calls write(offset, bytes) and zeros(offset, n) within `limit`."""

    def __init__(self, limit, write, zeros):
        self.limit, self.write, self.zeros = limit, write, zeros
        self.buf = bytearray(); self.meta = None; self.done = False; self.data = 0

    def feed(self, b):
        need(not self.done or not b, 'The image has data after its end')
        self.buf += b
        while not self.done:
            if self.meta is None:
                if len(self.buf) < len(IMG) + 4:
                    return
                need(self.buf[:len(IMG)] == IMG, 'This is not a HyperX RMM image')
                n = int.from_bytes(self.buf[len(IMG):len(IMG) + 4], 'big')
                need(n <= 65536, 'The image header is damaged')
                if len(self.buf) < len(IMG) + 4 + n:
                    return
                self.meta = json.loads(bytes(self.buf[len(IMG) + 4:len(IMG) + 4 + n]))
                del self.buf[:len(IMG) + 4 + n]
                continue
            if len(self.buf) < REC.size:
                return
            off, n, kind = REC.unpack_from(self.buf)
            if kind == STOP:
                if len(self.buf) < REC.size + 8:
                    return
                need(off == END and int.from_bytes(self.buf[REC.size:REC.size + 8], 'big') == self.data, 'The image end record does not match')
                del self.buf[:REC.size + 8]; self.done = True
                need(not self.buf, 'The image has data after its end')
                return
            need(kind in (DATA, ZEROS) and off + n <= self.limit, 'The image has a record outside the disk')
            if kind == ZEROS:
                self.zeros(off, n); del self.buf[:REC.size]; continue
            need(n <= 64 * BLOCK, 'The image has a damaged record')
            if len(self.buf) < REC.size + n:
                return
            self.write(off, bytes(self.buf[REC.size:REC.size + n])); self.data += n
            del self.buf[:REC.size + n]


def fetch(s3, key, size, passphrase, sink, step=64 * BLOCK):
    """Download one sealed object in ranges, decrypt and gunzip it into sink(bytes); the seal is checked at the end
    (a Fail when it does not match). Nothing is kept on disk, so a live USB needs no room for the image."""
    need(size and size > 100, 'The image object %s is missing or empty' % key)
    first = io.BytesIO(); s3.call('GET', key, out=first, timeout=600, headers={'Range': 'bytes=0-%d' % (min(size, step) - 1)})
    head = first.getvalue()
    h, start = parse_box_header(head[:4106])
    mac = hmac.new(mac_key(passphrase, h['salt'], h['iter']), digestmod=hashlib.sha256)
    proc = subprocess.Popen(openssl_args(True, h['iter']), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env=openssl_env(passphrase))
    trailer = bytearray(); errors = []

    def feed():
        try:
            pos = 0; chunk = head
            while True:
                end = pos + len(chunk)
                body_end = size - 32
                use = chunk[:max(0, body_end - pos)]
                mac.update(use)
                trailer.extend(chunk[len(use):])
                lo = max(0, start - pos)
                if lo < len(use):
                    proc.stdin.write(use[lo:])
                pos = end
                if pos >= size:
                    break
                buf = io.BytesIO()
                s3.call('GET', key, out=buf, timeout=900, headers={'Range': 'bytes=%d-%d' % (pos, min(size, pos + step) - 1)})
                chunk = buf.getvalue()
                need(chunk, 'The image object %s is shorter than expected' % key)
        except BaseException as e:
            errors.append(e)
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
    th = threading.Thread(target=feed, daemon=True); th.start()
    z = zlib.decompressobj(31); late = []
    try:
        while True:
            b = proc.stdout.read(BLOCK)
            if not b:
                break
            if not errors and not late:
                try:
                    sink(z.decompress(b))
                except (zlib.error, Fail) as e:     # reported after the seal: a wrong key or a damaged object comes first
                    late.append(e)
        th.join(); rc = proc.wait()
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.stdout.close()
    if errors:
        raise errors[0]
    need(len(trailer) == 32 and hmac.compare_digest(mac.digest(), bytes(trailer)),
         'The seal of %s does not match: wrong encryption passphrase, or the image was changed or damaged' % key)
    if late:
        raise Fail('%s cannot be read: %s' % (key, late[0]))
    need(rc == 0, 'openssl could not decrypt %s (exit %d)' % (key, rc))
    sink(z.flush())
    need(z.eof, '%s is not complete' % key)


def load_manifest(s3, base, passphrase):
    size = dict(s3.keys(base + 'manifest.hxfb')).get(base + 'manifest.hxfb')
    need(size, 'There is no image at %s' % base)
    out = bytearray()
    fetch(s3, base + 'manifest.hxfb', size, passphrase, out.extend)
    m = json.loads(bytes(out))
    need(isinstance(m, dict) and m.get('v') == 1 and isinstance(m.get('disks'), list), 'The image manifest is not valid')
    return m


class Target:
    """A disk (block device) or a disk image file to restore onto."""

    def __init__(self, path, size_needed, sector, file_size=0):
        self.path = path
        st = os.stat(path) if os.path.exists(path) else None
        self.block = bool(st and stat.S_ISBLK(st.st_mode))
        self.fresh = st is None or (not self.block and st.st_size == 0)
        need(st is None or self.block or stat.S_ISREG(st.st_mode), '%s is neither a disk nor a file' % path)
        need(not self.block or os.geteuid() == 0, 'Run the recovery kit as root to write a disk (sudo python3 ...)')
        flags = os.O_RDWR | os.O_CLOEXEC | (0 if self.block else os.O_CREAT)
        self.fd = os.open(path, flags, 0o600)
        if self.block:
            self.size = os.lseek(self.fd, 0, os.SEEK_END)
            name = os.path.basename(os.path.realpath(path))
            try:
                with open('/sys/class/block/%s/queue/logical_block_size' % name) as f:
                    own = int(f.read())
                need(own == sector, '%s has %d-byte sectors; the image was made from a disk with %d-byte sectors' % (path, own, sector))
            except OSError:
                pass
        else:
            self.size = max(os.fstat(self.fd).st_size, size_needed, file_size)
            os.ftruncate(self.fd, self.size)
        need(self.size >= size_needed, '%s holds %s; this image needs at least %s' % (path, human(self.size), human(size_needed)))

    def write(self, off, b):
        os.pwrite(self.fd, b, off)

    def zeros(self, off, n):
        if self.fresh:
            return
        while n:
            k = min(n, BLOCK); os.pwrite(self.fd, ZERO[:k], off); off += k; n -= k

    def close(self):
        os.fsync(self.fd); os.close(self.fd)


def needed(md):
    """Bytes a disk must hold for this image."""
    end = max([p['start'] + p['size'] for p in md['parts']] + [0])
    return end + (34 * md['sector'] if md['label'] == 'gpt' else 0)


def restore_disk(s3, location, md, target_path, passphrase, verify_only=False, sizes=None):
    """Put one disk of an image on target_path (or only check it). Returns the warnings."""
    sizes = sizes or {}
    t = None if verify_only else Target(target_path, needed(md), md['sector'], md['size'])
    warnings = []
    try:
        objs = ([(md['head'], obj_key(location, md['n']), 0, md['size'])] if md.get('head') else []) + \
               [(p, obj_key(location, md['n'], p['n']), p['start'], p['size']) for p in md['parts'] if p['method'] != 'skip']
        for o, key, base, limit in objs:
            say('%s %s (%s)' % ('Checking' if verify_only else 'Writing', key.rsplit('/', 1)[-1], human(o.get('data') or 0)))
            if verify_only:
                p = Parser(limit, lambda off, b: None, lambda off, n: None)
            else:
                lim = min(limit, t.size - base)
                p = Parser(lim, lambda off, b, base=base: t.write(base + off, b), lambda off, n, base=base: t.zeros(base + off, n))
            try:
                fetch(s3, key, sizes.get(key) or o.get('stored'), passphrase, p.feed)
                need(p.done, '%s ends early' % key)
            except Fail:
                if t:     # never leave a half-written partition that looks usable
                    t.write(base, ZERO[:min(BLOCK, limit)])
                raise
        if t and md['label'] == 'gpt':
            fix_gpt(t.fd, t.size, md['sector'])
    finally:
        if t:
            t.close()
    if t and t.block:
        try:
            import fcntl
            fd = os.open(target_path, os.O_RDONLY | os.O_CLOEXEC)
            try:
                fcntl.ioctl(fd, 0x125f)            # BLKRRPART: read the new partition table
            finally:
                os.close(fd)
            time.sleep(2)
        except OSError:
            warnings.append('The kernel did not reread the partition table; restart before checking the disk')
        for p in md['parts']:
            if not p.get('live'):
                continue
            dev = partition_device(target_path, p['n'])
            if not p.get('fs', '').startswith(('ext', 'xfs')):
                warnings.append('Partition %d (%s) was read while in use: check its file systems before first use' % (p['n'], p.get('fs') or 'unknown'))
            else:
                tool = ['e2fsck', '-f', '-y', dev] if p['fs'].startswith('ext') else ['xfs_repair', dev]
                if dev:
                    say('Checking the file system of partition %d (it was read while in use): %s' % (p['n'], ' '.join(tool)))
                    try:
                        r = subprocess.run(tool, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=7200)
                        say('\n'.join((r.stdout or '').strip().splitlines()[-3:]))
                    except (OSError, subprocess.TimeoutExpired) as e:
                        warnings.append('Could not check partition %d: %s' % (p['n'], e))
                else:
                    warnings.append('Partition %d was read while in use: check it with %s' % (p['n'], tool[0]))
    elif t:
        for p in md['parts']:
            if p.get('live'):
                warnings.append('Partition %d was read while in use: check its file system before first use' % p['n'])
    return warnings


def partition_device(disk, n):
    name = os.path.basename(os.path.realpath(disk))
    try:
        for x in os.listdir('/sys/class/block/%s' % name):
            try:
                with open('/sys/class/block/%s/%s/partition' % (name, x)) as f:
                    if int(f.read()) == n and os.path.exists('/dev/' + x):
                        return '/dev/' + x
            except (OSError, ValueError):
                continue
    except OSError:
        pass
    return None


# ---------------------------------------------------------------------------------------------- the recovery kit
KIT_HELP = '''HyperX RMM recovery kit: puts a full-machine image back on a disk.

Run it as root on the computer to restore, started from a Linux live USB with python3 and openssl
(Ubuntu Desktop "Try Ubuntu", Debian live or SystemRescue), with network access to the storage:

  sudo python3 %(prog)s                     restore the image this kit was made for (asks which disk)
  sudo python3 %(prog)s --list              list every image of %(host)s in the storage
  sudo python3 %(prog)s --image LOCATION    restore another image (a location from --list)
  sudo python3 %(prog)s --verify            download and check every part of the image; nothing is written
  sudo python3 %(prog)s --disk 0=/dev/sda   choose the disk without being asked (repeat for more disks)
  sudo python3 %(prog)s --disk 0=vm.raw     restore into a disk image file instead (for a virtual machine)
  --yes                                     do not ask to type the confirmation (with --disk)

The storage secret and the encryption passphrase are asked for; HXIMG_S3_SECRET and HXIMG_PASSPHRASE in the
environment are used when set. Neither is stored anywhere.'''


def block_devices():
    out = []
    for name in sorted(os.listdir('/sys/block')):
        if re.match(r'(loop|ram|sr|zram|dm-|md|fd)', name):
            continue
        try:
            size = int(_sysfs(name, 'size')) * 512
        except (OSError, ValueError):
            continue
        try:
            model = _sysfs(name, 'device', 'model')
        except OSError:
            model = ''
        busy = any(os.listdir('/sys/block/%s/%s/holders' % (name, x)) for x in os.listdir('/sys/block/' + name)
                   if os.path.isdir('/sys/block/%s/%s/holders' % (name, x))) or bool(os.listdir('/sys/block/%s/holders' % name))
        with open('/proc/self/mounts') as f:
            busy = busy or any(re.match(r'/dev/%s(p?\d+)?$' % re.escape(name), line.split()[0]) for line in f)
        if size:
            out.append(dict(name=name, path='/dev/' + name, size=size, model=model, busy=busy))
    return out


def kit_main(kit, argv, env=os.environ, ask=input, secret_ask=getpass.getpass):
    import argparse
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument('--list', action='store_true'); ap.add_argument('--verify', action='store_true')
    ap.add_argument('--image'); ap.add_argument('--disk', action='append', default=[]); ap.add_argument('--yes', action='store_true')
    ap.add_argument('-h', '--help', action='store_true')
    a, rest = ap.parse_known_args(argv)
    if a.help or rest:
        print(KIT_HELP % {'prog': os.path.basename(sys.argv[0] or 'hx-recovery.py'), 'host': kit['host']}); return 0 if a.help else 2
    try:
        need(os.path.exists('/usr/bin/openssl'), 'openssl is not installed on this live system')
        t = kit['target']
        say('HyperX RMM recovery kit for %s · storage %s at %s' % (kit['host'], t['bucket'], t.get('endpoint') or 'Amazon S3'))
        secret = env.get('HXIMG_S3_SECRET') or secret_ask('S3 secret access key for %s: ' % t['access_key'])
        s3 = S3(t, secret)
        if a.list:
            found = [(k, n) for k, n in s3.keys(kit['images'], 1000) if k.endswith('/manifest.hxfb')]
            for k, _ in sorted(found, reverse=True):
                say(k[:-len('manifest.hxfb')])
            say('%d image(s)' % len(found)); return 0
        passphrase = env.get('HXIMG_PASSPHRASE') or secret_ask('Encryption passphrase: ')
        if a.image and a.image.rstrip('/') + '/' != kit['location']:
            base = a.image.rstrip('/') + '/'
            need(base.startswith(kit['images']), 'That image is not one of %s' % kit['host'])
            m = load_manifest(s3, base, passphrase)
        else:
            base, m = kit['location'], kit['manifest']
        sizes = dict(s3.keys(base))
        if not a.image or base == kit['location']:
            load_manifest(s3, base, passphrase)       # checks the passphrase on a small object before any disk is touched
        say('Image of %s made %s: %d disk(s)' % (m['host'], time.strftime('%Y-%m-%d %H:%M', time.localtime(m['created'])), len(m['disks'])))
        for d in m['disks']:
            say('  disk %d: %s %s, %s, %d partitions' % (d['n'], human(d['size']), d.get('model', ''), d['label'].upper(), len(d['parts'])))
        if a.verify:
            for d in m['disks']:
                restore_disk(s3, base, d, None, passphrase, verify_only=True, sizes=sizes)
            say('Every part of the image is complete and its seal matches.'); return 0
        chosen = dict(x.split('=', 1) for x in a.disk if '=' in x)
        plan = []
        devs = block_devices() if not all(str(d['n']) in chosen for d in m['disks']) else []
        for d in m['disks']:
            path = chosen.get(str(d['n']))
            if not path:
                for x in devs:
                    say('    %-10s %10s  %s%s' % (x['path'], human(x['size']), x['model'], '  (in use)' if x['busy'] else ''))
                path = ask('Restore disk %d (%s) onto which disk? ' % (d['n'], human(d['size']))).strip()
                if path and not path.startswith('/'):
                    path = '/dev/' + path
            need(path, 'No disk chosen')
            dev = next((x for x in block_devices() if x['path'] == os.path.realpath(path)), None) if path.startswith('/dev/') else None
            need(not (dev and dev['busy']), '%s is in use (mounted, or an LVM or RAID volume on it is active): unmount it, run '
                                            'vgchange -an for LVM, or choose another disk' % path)
            plan.append((d, path))
        need(len({p for _, p in plan}) == len(plan), 'Choose a different disk for each disk of the image')
        if not a.yes:
            for d, path in plan:
                word = 'ERASE ' + os.path.basename(path)
                if ask('Everything on %s is replaced by disk %d of the image. Type %s to go on: ' % (path, d['n'], word)).strip() != word:
                    say('Nothing was written.'); return 1
        warnings = []
        for d, path in plan:
            warnings += restore_disk(s3, base, d, path, passphrase, sizes=sizes)
        os.sync()
        for w in warnings:
            say('Note: ' + w)
        say('Restore finished. Remove the live USB and start the computer from %s.' % ', '.join(p for _, p in plan))
        return 0
    except Fail as e:
        say('Failed: %s' % e); return 2
    except KeyboardInterrupt:
        say('Stopped.'); return 130


# ---------------------------------------------------------------------------------------------- entry point (device)
def main(spec_b64, env=os.environ):
    started = time.time()
    try:
        job = json.loads(base64.b64decode(spec_b64))
        need(isinstance(job, dict) and job.get('v') == 1, 'The job from the server is not valid')
        need(os.geteuid() == 0, 'Image backup runs as root')
        os.environ['PATH'] = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'     # lsblk, lvs, lvcreate
        need(os.path.exists('/usr/bin/openssl'), 'openssl is not installed on this device')
        fn = {'image': backup, 'image_test': test}.get(job['op'])
        need(fn, 'Unknown operation')
        secret = env.get(job['secret_env'], ''); key = env.get(job['key_env'], '')
        need(secret, 'The storage secret from the vault is empty')
        out = fn(job, secret, key)
        out.update(ok=True, seconds=round(time.time() - started)); code = 0
    except Fail as e:
        out = dict(ok=False, error=str(e)[:500], seconds=round(time.time() - started)); code = 2
    except Exception as e:
        out = dict(ok=False, error='%s: %s' % (type(e).__name__, str(e)[:300]), seconds=round(time.time() - started)); code = 3
    if not out['ok']:
        say('Failed: ' + out['error'])
    print('HXFB-RESULT ' + json.dumps(out, separators=(',', ':')), flush=True)
    return code
