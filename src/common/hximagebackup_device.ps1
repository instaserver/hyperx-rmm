# HyperX RMM image backup: the program that runs on a Windows device (see src/common/hximagebackup_device.py for the
# image format, which is the same here, the Linux side and the recovery kit, and docs/IMAGE-BACKUP.md).
# The server fills in the job (Base64 JSON), two lines that name the vault secrets, and the file backup program's C#
# (its S3 client, multipart uploader and seal), all placeholders below. The Remote broker runs the result like any
# Script Library script: as NT AUTHORITY\SYSTEM, with the vault values in front of it for this run only.
# NTFS volumes are read from a shadow copy (VSS), only the clusters NTFS uses (FSCTL_GET_VOLUME_BITMAP) plus the
# partition's last megabyte (NTFS keeps a copy of its boot sector there). Every other partition (EFI, MSR, FAT) is read
# whole from the disk. Windows PowerShell 5.1 (.NET Framework 4.5 or later): the C# below sticks to C# 5.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
__HXIMG_SECRETS__
$started = Get-Date
$out = @{ ok = $false }
$shadows = @()
try {
    $job = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__HXIMG_JOB__')) | ConvertFrom-Json
    if ($job.v -ne 1) { throw 'The job from the server is not valid' }
    if ($job.target.kind -ne 's3') { throw 'Image backup stores images in S3 storage' }
    if (-not $hxSecret) { throw 'The storage secret from the vault is empty' }
    if (-not $hxKey) { throw 'The encryption key from the vault is empty' }
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
    $refs = if ($PSVersionTable.PSEdition -eq 'Core') { @() } else { @('System.Core') }
    Add-Type -ReferencedAssemblies $refs -TypeDefinition @'
__HXFB_CSHARP__
namespace HxImageBackup {
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using HxFileBackup;

public class Region {
    public long Dst, Len, Src; public string Path;
    public Region(long dst, long len, string path, long src) { Dst = dst; Len = len; Path = path; Src = src; }
}

public static class Native {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inLen, byte[] outBuf, int outLen, out int returned, IntPtr ov);
    public static SafeFileHandle Open(string path) {
        var h = CreateFile(path, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);   // GENERIC_READ, share read and write, OPEN_EXISTING
        if (h.IsInvalid) throw new Fail("Cannot open " + path + " (error " + Marshal.GetLastWin32Error() + ")");
        return h;
    }
    // (bytes per cluster, total clusters) of an NTFS volume, or null when it is not NTFS.
    public static long[] NtfsData(SafeFileHandle h) {
        var o = new byte[128]; int n;
        if (!DeviceIoControl(h, 0x00090064, null, 0, o, o.Length, out n, IntPtr.Zero) || n < 48) return null;
        return new long[] { BitConverter.ToUInt32(o, 44), BitConverter.ToInt64(o, 16) };
    }
    // The used clusters as regions (runs closer than `gap` bytes are read as one, which is quicker than many small reads).
    public static List<Region> Used(SafeFileHandle h, string path, long cluster, long total, long gap) {
        var list = new List<Region>(); var o = new byte[(1 << 20) + 16]; long lcn = 0, runStart = -1, runEnd = -1;
        while (lcn < total) {
            int n; bool ok = DeviceIoControl(h, 0x0009006F, BitConverter.GetBytes(lcn), 8, o, o.Length, out n, IntPtr.Zero);
            int err = ok ? 0 : Marshal.GetLastWin32Error();
            if (!ok && err != 234) throw new Fail("Cannot read the cluster map of " + path + " (error " + err + ")");
            long start = BitConverter.ToInt64(o, 0), count = BitConverter.ToInt64(o, 8);
            long bits = Math.Min(count, (long)(n - 16) * 8);
            if (bits <= 0) break;
            for (long i = 0; i < bits; i++) {
                if ((o[16 + (i >> 3)] & (1 << (int)(i & 7))) == 0) continue;
                long c = start + i;
                if (runStart >= 0 && (c - runEnd) * cluster <= gap) { runEnd = c + 1; continue; }
                if (runStart >= 0) list.Add(new Region(runStart * cluster, (runEnd - runStart) * cluster, path, runStart * cluster));
                runStart = c; runEnd = c + 1;
            }
            lcn = start + bits;
            if (ok) break;
        }
        if (runStart >= 0) list.Add(new Region(runStart * cluster, (Math.Min(runEnd, total) - runStart) * cluster, path, runStart * cluster));
        return list;
    }
}

// The plain image stream (see hximagebackup_device.py): records of data or runs of zeros.
public class Writer {
    Stream s; long zAt = -1, zN = 0; public long Data;
    public Writer(Stream s, string meta) {
        this.s = s; var m = Encoding.UTF8.GetBytes(meta); var head = Encoding.ASCII.GetBytes("HXIMG1\n");
        s.Write(head, 0, head.Length); s.Write(Be(m.Length, 4), 0, 4); s.Write(m, 0, m.Length);
    }
    static byte[] Be(long v, int n) { var b = new byte[n]; for (int i = n - 1; i >= 0; i--) { b[i] = (byte)v; v >>= 8; } return b; }
    void Rec(long off, long len, byte kind) { var r = new byte[13]; Buffer.BlockCopy(Be(off, 8), 0, r, 0, 8); Buffer.BlockCopy(Be(len, 4), 0, r, 8, 4); r[12] = kind; s.Write(r, 0, 13); }
    static bool Zero(byte[] b, int n) {
        int i = 0; for (; i + 8 <= n; i += 8) if (BitConverter.ToInt64(b, i) != 0) return false;
        for (; i < n; i++) if (b[i] != 0) return false;
        return true;
    }
    void FlushZeros() { if (zN > 0) Rec(zAt, zN, 1); zAt = -1; zN = 0; }
    public void Block(long off, byte[] b, int n) {
        if (Zero(b, n)) {
            if (zN > 0 && zAt + zN == off && zN + n < (1L << 30)) zN += n; else { FlushZeros(); zAt = off; zN = n; }
            return;
        }
        FlushZeros(); Rec(off, n, 0); s.Write(b, 0, n); Data += n;
    }
    public void Close() { FlushZeros(); var e = new byte[13]; for (int i = 0; i < 8; i++) e[i] = 0xff; e[12] = 0xff; s.Write(e, 0, 13); s.Write(Be(Data, 8), 0, 8); }
}

public static class Engine {
    static byte[] Header(byte[] salt, string format) {
        var h = Encoding.UTF8.GetBytes("{\"v\":1,\"format\":\"" + format + "\",\"iter\":" + Util.Iter + ",\"salt\":\"" + Convert.ToBase64String(salt) + "\"}");
        var o = new byte[Util.Magic.Length + 4 + h.Length];
        Buffer.BlockCopy(Util.Magic, 0, o, 0, Util.Magic.Length);
        o[6] = (byte)(h.Length >> 24); o[7] = (byte)(h.Length >> 16); o[8] = (byte)(h.Length >> 8); o[9] = (byte)h.Length;
        Buffer.BlockCopy(h, 0, o, 10, h.Length);
        return o;
    }
    public delegate void Fill(Stream plain);
    // One sealed object: plain bytes from fill, gzip, AES-256-CBC (openssl's format), the HMAC seal, S3 multipart upload.
    public static long Send(S3 s3, string key, string pass, string format, Fill fill) {
        var salt = new byte[16]; var salt8 = new byte[8];
        using (var rng = RandomNumberGenerator.Create()) { rng.GetBytes(salt); rng.GetBytes(salt8); }
        var up = new Uploader(s3, key, Util.MacKey(pass, salt, Util.Iter));
        try {
            var head = Header(salt, format); up.Write(head, 0, head.Length);
            var salted = new byte[16]; Buffer.BlockCopy(Encoding.ASCII.GetBytes("Salted__"), 0, salted, 0, 8); Buffer.BlockCopy(salt8, 0, salted, 8, 8);
            up.Write(salted, 0, 16);
            using (var aes = Util.Aes(pass, salt8, Util.Iter)) {
                var cs = new CryptoStream(up, aes.CreateEncryptor(), CryptoStreamMode.Write);
                using (var gz = new GZipStream(cs, CompressionLevel.Fastest, true)) { fill(gz); }
                cs.FlushFinalBlock(); cs.Dispose();
            }
            return up.Finish();
        } catch (Exception) { up.Abort(); throw; }
    }
    // An image object from regions; returns { stored, data }.
    public static long[] Image(S3 s3, string key, string pass, string meta, List<Region> regions) {
        var files = new Dictionary<string, FileStream>(); long data = 0;
        try {
            long stored = Send(s3, key, pass, "hximg.gz", delegate(Stream plain) {
                var w = new Writer(plain, meta); var buf = new byte[1 << 20];
                regions.Sort(delegate(Region a, Region b) { return a.Dst.CompareTo(b.Dst); });
                foreach (var r in regions) {
                    FileStream f;
                    if (!files.TryGetValue(r.Path, out f)) {
                        // (Not on Windows only in the tests, which read plain files with PowerShell 7.)
                        f = Environment.OSVersion.Platform == PlatformID.Win32NT ? new FileStream(Native.Open(r.Path), FileAccess.Read, 4096)
                                                                               : new FileStream(r.Path, FileMode.Open, FileAccess.Read);
                        files[r.Path] = f;
                    }
                    long done = 0;
                    while (done < r.Len) {
                        int n = (int)Math.Min(buf.Length - ((r.Dst + done) % buf.Length), r.Len - done);
                        f.Seek(r.Src + done, SeekOrigin.Begin);
                        int got = 0;
                        while (got < n) { int k = f.Read(buf, got, n - got); if (k <= 0) throw new Fail(r.Path + " ended before the expected size"); got += k; }
                        w.Block(r.Dst + done, buf, n); done += n;
                    }
                }
                w.Close(); data = w.Data;
            });
            return new long[] { stored, data };
        } finally { foreach (var f in files.Values) f.Dispose(); }
    }
    public static long Json(S3 s3, string key, string pass, string json) {
        var b = Encoding.UTF8.GetBytes(json);
        return Send(s3, key, pass, "json.gz", delegate(Stream plain) { plain.Write(b, 0, b.Length); });
    }
}
}
'@
    $t = $job.target
    $s3 = New-Object HxFileBackup.S3 -ArgumentList ([string]$t.endpoint), ([string]$t.region), ([string]$t.bucket), ([string]$t.access_key), $hxSecret
    function Say($m) { [Console]::Out.WriteLine($m) }
    function Human($n) { return [HxFileBackup.Util]::Human([long]$n) }
    $skipBus = @('USB', 'SD', 'MMC', 'File Backed Virtual', '7', '12', '13', '15')
    $disks = @(Get-Disk | Where-Object { $_.PartitionStyle -ne 'RAW' -and $skipBus -notcontains [string]$_.BusType } | Sort-Object Number)
    if ($job.disks -ne 'all') { $disks = @($disks | Where-Object { $_.IsBoot -or $_.IsSystem }) }
    if ($disks.Count -eq 0) { throw 'No disk to image was found (USB and removable disks are left out)' }
    $bitlocker = @{}
    try { Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop |
          Where-Object { $_.ConversionStatus -ne 0 } | ForEach-Object { $bitlocker[[string]$_.DeviceID] = $true } } catch { }
    $plan = @()
    foreach ($d in $disks) {
        $parts = @(Get-Partition -DiskNumber $d.Number -ErrorAction SilentlyContinue | Sort-Object Offset)
        foreach ($p in $parts) {
            if ([string]$p.GptType -eq '{5808c8aa-7e8f-42e0-85d2-e1e90434cfb3}' -or [int]$p.MbrType -eq 0x42) { throw ('Disk ' + $d.Number + ' is a dynamic disk: image backup supports basic disks') }
            if ([int]$p.MbrType -in 5, 15) { throw ('Disk ' + $d.Number + ' has logical partitions: image backup supports primary partitions on MBR disks') }
        }
        $plan += @{ disk = $d; parts = $parts }
    }
    if ($job.op -eq 'image_test') {
        foreach ($x in $plan) {
            Say ('Disk ' + $x.disk.Number + ': ' + (Human $x.disk.Size) + ' ' + $x.disk.FriendlyName + ', ' + $x.disk.PartitionStyle + ', ' + $x.parts.Count + ' partitions')
            foreach ($p in $x.parts) { Say ('  ' + $p.PartitionNumber + ' ' + $p.Type + ' ' + (Human $p.Size) + ' ' + $p.DriveLetter) }
        }
        $s3.Put($job.base + '.hyperx-write-test', [Text.Encoding]::UTF8.GetBytes("HyperX RMM image backup write test`n")); $s3.Delete($job.base + '.hyperx-write-test')
        $r = @{ ok = $true; disks = $plan.Count }
    } elseif ($job.op -eq 'image') {
        $manifest = @{ v = 1; host = [string]$job.host; platform = 'windows'; created = [long]$job.time; disks = @() }
        $stored = 0L; $data = 0L; $warnings = @(); $n = 0
        foreach ($x in $plan) {
            $d = $x.disk; $phys = '\\.\PhysicalDrive' + $d.Number; $sector = [long]$d.LogicalSectorSize
            $label = ([string]$d.PartitionStyle).ToLowerInvariant()
            Say ('Disk ' + $d.Number + ': ' + (Human $d.Size) + ' ' + $d.FriendlyName + ', ' + $d.PartitionStyle + ' partition table')
            $md = @{ n = $n; name = 'disk' + $d.Number; model = [string]$d.FriendlyName; size = [long]$d.Size; sector = $sector; label = $label; parts = @() }
            $first = @($x.parts | Where-Object { $_.Offset -gt 0 } | ForEach-Object { [long]$_.Offset }) + @(16MB) | Measure-Object -Minimum
            $headLen = [long][Math]::Min([long]$first.Minimum, 16MB)
            $res = [HxImageBackup.Engine]::Image($s3, $job.base + ('disk{0}-head.hximg' -f $n), $hxKey, ('{"what":"head","size":' + [long]$d.Size + '}'),
                   [Collections.Generic.List[HxImageBackup.Region]]@((New-Object HxImageBackup.Region -ArgumentList 0L, $headLen, $phys, 0L)))
            $md.head = @{ stored = $res[0]; data = $res[1] }; $stored += $res[0]; $data += $res[1]
            foreach ($p in $x.parts) {
                $off = [long]$p.Offset; $size = [long]$p.Size; $vol = $null; $fs = ''
                $vp = @($p.AccessPaths | Where-Object { $_ -like '\\?\Volume*' }) | Select-Object -First 1
                if ($vp) { try { $vol = Get-Volume -Partition $p -ErrorAction Stop; $fs = [string]$vol.FileSystem } catch { } }
                $letter = if ($p.DriveLetter -and [int][char]$p.DriveLetter -ne 0) { [string]$p.DriveLetter + ':' } else { '' }
                $mp = @{ n = [int]$p.PartitionNumber; start = $off; size = $size; fs = $fs.ToLowerInvariant(); mount = $letter; method = 'raw'; live = $false; type = [string]$p.Type }
                $regions = New-Object 'Collections.Generic.List[HxImageBackup.Region]'
                if ($fs -eq 'NTFS' -and $vp) {
                    $mp.method = 'used'; $dev = $null
                    if ($bitlocker[[string]$vp]) { $warnings += ('Partition ' + $p.PartitionNumber + ' ' + $letter + ' uses BitLocker: it is imaged decrypted and comes back without BitLocker') }
                    try {
                        $cr = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = [string]$vp; Context = 'ClientAccessible' }
                        if ($cr.ReturnValue -ne 0) { throw ('code ' + $cr.ReturnValue) }
                        $sc = Get-CimInstance -ClassName Win32_ShadowCopy | Where-Object { $_.ID -eq $cr.ShadowID }
                        $shadows += $cr.ShadowID; $dev = [string]$sc.DeviceObject
                    } catch {
                        # Without a drive letter (recovery partitions) nothing writes to it: reading it directly is safe.
                        $dev = ([string]$vp).TrimEnd('\'); $mp.live = [bool]$letter
                        if ($letter) { Say ('No shadow copy of ' + $letter + ' (' + $_.Exception.Message + '): reading it while in use') }
                    }
                    $h = [HxImageBackup.Native]::Open($dev)
                    try {
                        $nd = [HxImageBackup.Native]::NtfsData($h)
                        if ($nd) { foreach ($r in [HxImageBackup.Native]::Used($h, $dev, $nd[0], $nd[1], 256KB)) { $regions.Add($r) } }
                    } finally { $h.Dispose() }
                    if ($regions.Count -eq 0) { $mp.method = 'raw'; $regions.Add((New-Object HxImageBackup.Region -ArgumentList 0L, $size, $phys, $off)) }
                    else {
                        $tail = [long][Math]::Min(1MB, $size)            # NTFS's copy of its boot sector is in the last sector
                        $last = $regions[$regions.Count - 1]
                        if ($last.Dst + $last.Len -gt $size - $tail) { $last.Len = [Math]::Max(0L, $size - $tail - $last.Dst) }
                        $regions.Add((New-Object HxImageBackup.Region -ArgumentList ($size - $tail), $tail, $phys, ($off + $size - $tail)))
                    }
                } else {
                    $regions.Add((New-Object HxImageBackup.Region -ArgumentList 0L, $size, $phys, $off))
                    if ($letter -and $vol -and $vol.FileSystem) { $mp.live = $true }
                }
                $t0 = Get-Date
                $res = [HxImageBackup.Engine]::Image($s3, $job.base + ('disk{0}-p{1}.hximg' -f $n, $p.PartitionNumber), $hxKey,
                       ('{"what":"partition","size":' + $size + ',"fs":"' + $mp.fs + '"}'), $regions)
                $mp.stored = $res[0]; $mp.data = $res[1]; $stored += $res[0]; $data += $res[1]
                Say ('  partition ' + $p.PartitionNumber + ' (' + $p.Type + ' ' + $fs + ' ' + $letter + ', ' + (Human $size) + '): ' + (Human $res[1]) + ' read, ' +
                     (Human $res[0]) + ' stored in ' + [int]((Get-Date) - $t0).TotalSeconds + 's' + $(if ($mp.method -eq 'used') { ' (used clusters only)' } else { '' }))
                if ($mp.live) { $warnings += ('Partition ' + $p.PartitionNumber + ' ' + $letter + ' was read while in use') }
                $md.parts += $mp
            }
            $manifest.disks += $md; $n++
        }
        $null = [HxImageBackup.Engine]::Json($s3, $job.base + 'manifest.hxfb', $hxKey, ($manifest | ConvertTo-Json -Compress -Depth 8))
        $deleted = @()
        foreach ($old in @($job.delete)) {
            if (-not $old) { continue }
            $ok = $true
            foreach ($k in @($old.keys)) { try { $s3.Delete([string]$k) } catch { $ok = $false; Say ('Could not delete ' + $k + ' of an expired image: ' + $_.Exception.Message) } }
            if ($ok) { $deleted += [string]$old.location }
        }
        foreach ($w in $warnings) { Say ('Warning: ' + $w) }
        Say ('Image stored at ' + $job.base + ': ' + (Human $data) + ' read, ' + (Human $stored) + ' stored')
        $count = 0; foreach ($md in $manifest.disks) { $count += @($md.parts).Count }
        $r = @{ ok = $true; location = [string]$job.base; size = $stored; bytes = $data; files = $count; manifest = $manifest; warnings = @($warnings | Select-Object -First 8); deleted = $deleted }
    } else { throw 'Unknown operation' }
    $out = $r
} catch {
    $msg = $_.Exception.Message
    if ($_.Exception.InnerException) { $msg = $_.Exception.InnerException.Message }
    $out = @{ ok = $false; error = ([string]$msg).Substring(0, [Math]::Min(500, ([string]$msg).Length)) }
    [Console]::Out.WriteLine('Failed: ' + $out.error)
} finally {
    foreach ($id in $shadows) {
        try { Get-CimInstance -ClassName Win32_ShadowCopy | Where-Object { $_.ID -eq $id } | Remove-CimInstance } catch { }
    }
}
$out.seconds = [int]((Get-Date) - $started).TotalSeconds
[Console]::Out.WriteLine('HXFB-RESULT ' + ($out | ConvertTo-Json -Compress -Depth 8))
if (-not $out.ok) { exit 2 }
