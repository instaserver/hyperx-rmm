# HX RMM endpoint file backup: the program that runs on a Windows device (see src/common/hxfilebackup_device.py
# for the Linux side and the archive format, which is the same here, and docs/FILE-BACKUP.md).
# The server fills in the job (Base64 JSON) and two lines that name the vault secrets (placeholders below),
# and the Remote broker runs the result like any Script Library script: as NT AUTHORITY\SYSTEM in the agent's
# PowerShell session, with the vault values in front of it for this run only. Nothing is installed or left behind.
# Windows PowerShell 5.1 (.NET Framework 4.5 or later): the C# below sticks to C# 5.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# The agent's folder for shadow-copy links and restore work: HXAgent, or HyperXAgent on an agent not moved from HyperX RMM 1.x yet.
$hxAgentDir = if ($env:ProgramData -and (Test-Path -LiteralPath (Join-Path $env:ProgramData 'HXAgent'))) { 'HXAgent' } else { 'HyperXAgent' }
__HXFB_SECRETS__
$started = Get-Date
$out = @{ ok = $false }
$shadows = @()
try {
    $job = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__HXFB_JOB__')) | ConvertFrom-Json
    if ($job.v -ne 1) { throw 'The job from the server is not valid' }
    if ($job.target.kind -ne 's3') { throw 'Windows devices back up to S3 storage only (Proxmox Backup Server has no Windows client)' }
    if (-not $hxfbSecret) { throw 'The storage secret from the vault is empty' }
    if (-not $hxfbKey) { throw 'The encryption key from the vault is empty' }
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
    # Aes lives in System.Core on the .NET Framework (Windows PowerShell 5.1); PowerShell 7 finds it by itself.
    $refs = if ($PSVersionTable.PSEdition -eq 'Core') { @() } else { @('System.Core') }
    Add-Type -ReferencedAssemblies $refs -TypeDefinition @'
#pragma warning disable
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace HxFileBackup {

public class Fail : Exception { public Fail(string m) : base(m) { } }

public static class Util {
    public static readonly byte[] Magic = Encoding.ASCII.GetBytes("HXFB1\n");
    public const int Iter = 200000;
    public static void Say(string m) { Console.Out.WriteLine(m); Console.Out.Flush(); }
    public static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant(); }
    public static byte[] Sha256(byte[] b, int n) { using (var h = SHA256.Create()) { return h.ComputeHash(b, 0, n); } }
    public static byte[] Hmac(byte[] k, string s) { using (var h = new HMACSHA256(k)) { return h.ComputeHash(Encoding.UTF8.GetBytes(s)); } }
    public static byte[] Pbkdf2(byte[] pass, byte[] salt, int iter, int len) {
        var result = new byte[len];
        using (var h = new HMACSHA256(pass)) {
            int blocks = (len + 31) / 32;
            for (int b = 1; b <= blocks; b++) {
                var s = new byte[salt.Length + 4];
                Buffer.BlockCopy(salt, 0, s, 0, salt.Length);
                s[salt.Length] = (byte)(b >> 24); s[salt.Length + 1] = (byte)(b >> 16); s[salt.Length + 2] = (byte)(b >> 8); s[salt.Length + 3] = (byte)b;
                var u = h.ComputeHash(s); var t = (byte[])u.Clone();
                for (int i = 1; i < iter; i++) { u = h.ComputeHash(u); for (int j = 0; j < 32; j++) t[j] ^= u[j]; }
                Buffer.BlockCopy(t, 0, result, (b - 1) * 32, Math.Min(32, len - (b - 1) * 32));
            }
        }
        return result;
    }
    public static byte[] MacKey(string pass, byte[] salt, int iter) {
        var s = new byte[8 + salt.Length]; Buffer.BlockCopy(Encoding.ASCII.GetBytes("hxfb-mac"), 0, s, 0, 8); Buffer.BlockCopy(salt, 0, s, 8, salt.Length);
        return Pbkdf2(Encoding.UTF8.GetBytes(pass), s, iter, 32);
    }
    public static SymmetricAlgorithm Aes(string pass, byte[] salt8, int iter) {
        // What openssl enc -aes-256-cbc -pbkdf2 -iter N -md sha256 does: key and IV from PBKDF2-HMAC-SHA256 (48 bytes).
        var kiv = Pbkdf2(Encoding.UTF8.GetBytes(pass), salt8, iter, 48);
        var a = System.Security.Cryptography.Aes.Create();
        a.KeySize = 256; a.Mode = CipherMode.CBC; a.Padding = PaddingMode.PKCS7;
        var k = new byte[32]; var iv = new byte[16]; Buffer.BlockCopy(kiv, 0, k, 0, 32); Buffer.BlockCopy(kiv, 32, iv, 0, 16);
        a.Key = k; a.IV = iv;
        return a;
    }
    public static byte[] Header(byte[] salt, int iter) {
        var h = Encoding.UTF8.GetBytes("{\"v\":1,\"format\":\"tar.gz\",\"iter\":" + iter + ",\"salt\":\"" + Convert.ToBase64String(salt) + "\"}");
        var o = new byte[Magic.Length + 4 + h.Length];
        Buffer.BlockCopy(Magic, 0, o, 0, Magic.Length);
        o[6] = (byte)(h.Length >> 24); o[7] = (byte)(h.Length >> 16); o[8] = (byte)(h.Length >> 8); o[9] = (byte)h.Length;
        Buffer.BlockCopy(h, 0, o, 10, h.Length);
        return o;
    }
    public static string Human(long n) {
        string[] u = { "bytes", "KB", "MB", "GB", "TB" }; double v = n; int i = 0;
        while (v >= 1024 && i < 4) { v /= 1024; i++; }
        return i == 0 ? n + " bytes" : v.ToString("0.0") + " " + u[i];
    }
}

public class S3 {
    string host, baseUrl, bucket, region, access, secret; bool virtualHost;
    public S3(string endpoint, string region, string bucket, string access, string secret) {
        this.region = string.IsNullOrEmpty(region) ? "us-east-1" : region; this.bucket = bucket; this.access = access; this.secret = secret;
        string ep = string.IsNullOrEmpty(endpoint) ? "https://s3." + this.region + ".amazonaws.com" : endpoint;
        var u = new Uri(ep);
        if (u.Scheme != "https" && u.Scheme != "http") throw new Fail("The S3 endpoint is not valid");
        string netloc = u.IsDefaultPort && ep.IndexOf(":" + u.Port, StringComparison.Ordinal) < 0 ? u.Host : u.Host + ":" + u.Port;
        virtualHost = string.IsNullOrEmpty(endpoint) && bucket.IndexOf('.') < 0;
        host = virtualHost ? bucket + "." + netloc : netloc;
        baseUrl = u.Scheme + "://" + host;
    }
    public string Bucket { get { return bucket; } }
    static string Q(string s) { return Uri.EscapeDataString(s); }
    static string QPath(string s) {
        var sb = new StringBuilder();
        foreach (var part in s.Split('/')) { if (sb.Length > 0 || s.StartsWith("/")) sb.Append('/'); sb.Append(Uri.EscapeDataString(part)); }
        return sb.ToString();
    }
    string PathFor(string key) {
        string k = QPath(key);
        if (virtualHost) return "/" + k;
        return string.IsNullOrEmpty(key) ? "/" + bucket : "/" + bucket + "/" + k;
    }
    public string Sign(string method, string path, SortedDictionary<string, string> query, string payload, string amzDate, out string cq) {
        var parts = new List<string>();
        foreach (var kv in query) parts.Add(Q(kv.Key) + "=" + Q(kv.Value));
        cq = string.Join("&", parts.ToArray());
        string canonical = method + "\n" + path + "\n" + cq + "\nhost:" + host + "\nx-amz-content-sha256:" + payload + "\nx-amz-date:" + amzDate +
                           "\n\nhost;x-amz-content-sha256;x-amz-date\n" + payload;
        string date = amzDate.Substring(0, 8), scope = date + "/" + region + "/s3/aws4_request";
        string toSign = "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + Util.Hex(Util.Sha256(Encoding.UTF8.GetBytes(canonical), Encoding.UTF8.GetByteCount(canonical)));
        byte[] k = Encoding.UTF8.GetBytes("AWS4" + secret);
        foreach (var p in new[] { date, region, "s3", "aws4_request" }) k = Util.Hmac(k, p);
        string sig = Util.Hex(Util.Hmac(k, toSign));
        return "AWS4-HMAC-SHA256 Credential=" + access + "/" + scope + ",SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature=" + sig;
    }
    public string Call(string method, string key, SortedDictionary<string, string> query, byte[] body, int length, Stream sink, out string etag) {
        etag = null;
        if (query == null) query = new SortedDictionary<string, string>(StringComparer.Ordinal);
        if (body == null) { body = new byte[0]; length = 0; }
        Exception last = null;
        for (int attempt = 0; attempt < 4; attempt++) {
            if (attempt > 0) System.Threading.Thread.Sleep(Math.Min(30000, 1000 << attempt));
            string amz = DateTime.UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'"), payload = Util.Hex(Util.Sha256(body, length)), path = PathFor(key), cq;
            string auth = Sign(method, path, query, payload, amz, out cq);
            var req = (HttpWebRequest)WebRequest.Create(baseUrl + path + (cq.Length > 0 ? "?" + cq : ""));
            req.Method = method; req.Timeout = 900000; req.ReadWriteTimeout = 900000; req.UserAgent = "HX-RMM-FileBackup";
            req.ServicePoint.Expect100Continue = false; req.AllowWriteStreamBuffering = false; req.Proxy = null;
            req.Headers["x-amz-date"] = amz; req.Headers["x-amz-content-sha256"] = payload; req.Headers["Authorization"] = auth;
            try {
                if (method == "PUT" || method == "POST") {
                    req.ContentLength = length;
                    using (var rs = req.GetRequestStream()) { rs.Write(body, 0, length); }
                }
                using (var resp = (HttpWebResponse)req.GetResponse()) {
                    etag = resp.Headers["ETag"];
                    using (var s = resp.GetResponseStream()) {
                        if (sink != null) { sink.SetLength(0); s.CopyTo(sink, 1 << 20); return ""; }
                        using (var r = new StreamReader(s, Encoding.UTF8)) { return r.ReadToEnd(); }
                    }
                }
            } catch (WebException e) {
                var resp = e.Response as HttpWebResponse;
                if (resp == null) { last = new Fail("The S3 service did not answer (" + e.Message + ")"); continue; }
                string text; using (var r = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) { text = r.ReadToEnd(); }
                int status = (int)resp.StatusCode; resp.Close();
                string code = Tag(text, "Code"), msg = Tag(text, "Message");
                var f = new Fail(("S3 " + method + " failed: HTTP " + status + " " + code + " " + (msg.Length > 150 ? msg.Substring(0, 150) : msg)).Trim() + Hint(code));
                if (status < 500 && status != 429) throw f;
                last = f;
            } catch (IOException e) { last = new Fail("The S3 service did not answer (" + e.Message + ")"); }
        }
        throw last;
    }
    static string Hint(string code) {
        switch (code) {
            case "AccessDenied": return " The access key may not write, list or delete in this bucket.";
            case "NoSuchBucket": return " Check the bucket name and region.";
            case "SignatureDoesNotMatch": return " Check the secret key in the vault.";
            case "InvalidAccessKeyId": return " Check the access key ID.";
            case "AuthorizationHeaderMalformed": return " Check the region.";
            case "NoSuchKey": return " The archive is no longer in the bucket.";
            default: return "";
        }
    }
    public static string Tag(string xml, string tag) {
        var m = Regex.Match(xml ?? "", "<" + tag + ">([^<]*)</" + tag + ">");
        return m.Success ? WebUtility.HtmlDecode(m.Groups[1].Value) : "";
    }
    SortedDictionary<string, string> Query(params string[] kv) {
        var d = new SortedDictionary<string, string>(StringComparer.Ordinal);
        for (int i = 0; i + 1 < kv.Length; i += 2) d[kv[i]] = kv[i + 1];
        return d;
    }
    public void Put(string key, byte[] data) { string e; Call("PUT", key, null, data, data.Length, null, out e); }
    public void Delete(string key) { string e; Call("DELETE", key, null, null, 0, null, out e); }
    public void Get(string key, Stream sink) { string e; Call("GET", key, null, null, 0, sink, out e); }
    public List<string> Keys(string prefix) {
        string e; var xml = Call("GET", "", Query("list-type", "2", "prefix", prefix, "max-keys", "1000"), null, 0, null, out e);
        var o = new List<string>();
        foreach (Match m in Regex.Matches(xml, "<Key>([^<]*)</Key>")) o.Add(WebUtility.HtmlDecode(m.Groups[1].Value));
        return o;
    }
    public string Start(string key) {
        string e; var id = Tag(Call("POST", key, Query("uploads", ""), null, 0, null, out e), "UploadId");
        if (id.Length == 0) throw new Fail("The S3 service did not start the upload");
        return id;
    }
    public string Part(string key, string id, int n, byte[] data, int len) {
        string etag; Call("PUT", key, Query("partNumber", n.ToString(), "uploadId", id), data, len, null, out etag);
        if (string.IsNullOrEmpty(etag)) throw new Fail("The S3 service did not confirm part " + n);
        return etag;
    }
    public void Finish(string key, string id, List<string> etags) {
        var sb = new StringBuilder("<CompleteMultipartUpload>");
        for (int i = 0; i < etags.Count; i++) sb.Append("<Part><PartNumber>" + (i + 1) + "</PartNumber><ETag>" + WebUtility.HtmlEncode(etags[i]) + "</ETag></Part>");
        sb.Append("</CompleteMultipartUpload>");
        var b = Encoding.UTF8.GetBytes(sb.ToString()); string e;
        var answer = Call("POST", key, Query("uploadId", id), b, b.Length, null, out e);
        if (answer.Contains("<Error>")) throw new Fail("The S3 service refused to finish the upload: " + Tag(answer, "Message"));
    }
    public void Abort(string key, string id) { try { string e; Call("DELETE", key, Query("uploadId", id), null, 0, null, out e); } catch (Exception) { } }
}

// The end of the chain: keeps the seal (HMAC) and sends 64 MB parts of a multipart upload.
public class Uploader : Stream {
    S3 s3; string key, id; HMACSHA256 mac; byte[] buf = new byte[64 * 1024 * 1024]; int used; List<string> etags = new List<string>();
    public long Size;
    public Uploader(S3 s3, string key, byte[] macKey) { this.s3 = s3; this.key = key; mac = new HMACSHA256(macKey); id = s3.Start(key); }
    public override void Write(byte[] b, int off, int n) {
        mac.TransformBlock(b, off, n, null, 0); Size += n;
        while (n > 0) {
            int k = Math.Min(n, buf.Length - used); Buffer.BlockCopy(b, off, buf, used, k); used += k; off += k; n -= k;
            if (used == buf.Length) Send();
        }
    }
    void Send() {
        if (etags.Count >= 10000) throw new Fail("The archive is larger than one S3 upload can hold (640 GB)");
        etags.Add(s3.Part(key, id, etags.Count + 1, buf, used)); used = 0;
    }
    public long Finish() {
        mac.TransformFinalBlock(new byte[0], 0, 0); var seal = mac.Hash;
        Buffer.BlockCopy(seal, 0, buf, used, 32); used += 32; Size += 32;   // the buffer is never full here: Write sends full parts
        Send(); s3.Finish(key, id, etags); return Size;
    }
    public void Abort() { s3.Abort(key, id); }
    public override bool CanRead { get { return false; } }
    public override bool CanSeek { get { return false; } }
    public override bool CanWrite { get { return true; } }
    public override long Length { get { return Size; } }
    public override long Position { get { return Size; } set { throw new NotSupportedException(); } }
    public override void Flush() { }
    public override int Read(byte[] b, int o, int n) { throw new NotSupportedException(); }
    public override long Seek(long o, SeekOrigin s) { throw new NotSupportedException(); }
    public override void SetLength(long v) { throw new NotSupportedException(); }
    protected override void Dispose(bool disposing) { }   // CryptoStream closes its sink; the seal still has to be written
}

public class TarWriter {
    const long MaxOctal = 8589934591L;   // 8^11 - 1, the largest size a ustar header holds
    Stream s; byte[] zero = new byte[512];
    public TarWriter(Stream s) { this.s = s; }
    static void Put(byte[] h, int off, int len, string v) { var b = Encoding.UTF8.GetBytes(v); Buffer.BlockCopy(b, 0, h, off, Math.Min(b.Length, len)); }
    static void Oct(byte[] h, int off, int len, long v) { Put(h, off, len, Convert.ToString(v, 8).PadLeft(len - 1, '0')); }
    static string Record(string k, string v) {
        string body = " " + k + "=" + v + "\n"; int n = Encoding.UTF8.GetByteCount(body), len = n + 1;
        while ((len.ToString().Length + n) != len) len = len.ToString().Length + n;
        return len + body;
    }
    void Raw(string name, char type, long size, long mtime, int mode) {
        var h = new byte[512];
        Put(h, 0, 100, name); Oct(h, 100, 8, mode); Oct(h, 108, 8, 0); Oct(h, 116, 8, 0);
        Oct(h, 124, 12, size <= MaxOctal ? size : 0); Oct(h, 136, 12, Math.Max(0, mtime));
        for (int i = 148; i < 156; i++) h[i] = 32;
        h[156] = (byte)type; Put(h, 257, 6, "ustar"); h[262] = 0; Put(h, 263, 2, "00");
        long sum = 0; foreach (var b in h) sum += b;
        Put(h, 148, 7, Convert.ToString(sum, 8).PadLeft(6, '0') + "\0"); h[155] = 32;
        s.Write(h, 0, 512);
    }
    public void Header(string name, bool dir, long size, DateTime mtime) {
        long t = (long)(mtime.ToUniversalTime() - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
        bool ascii = Regex.IsMatch(name, "^[\\x20-\\x7e]*$");
        if (!ascii || Encoding.UTF8.GetByteCount(name) > 99 || size > MaxOctal) {
            var pax = Encoding.UTF8.GetBytes(Record("path", name) + (size > MaxOctal ? Record("size", size.ToString()) : ""));
            Raw("PaxHeader", 'x', pax.Length, t, 420); s.Write(pax, 0, pax.Length); Pad(pax.Length);
            name = Regex.Replace(name, "[^\\x20-\\x7e]", "_"); if (name.Length > 99) name = name.Substring(0, 99);
        }
        Raw(name, dir ? '5' : '0', dir ? 0 : size, t, dir ? 493 : 420);
    }
    public void Pad(long size) { int r = (int)(size % 512); if (r != 0) s.Write(zero, 0, 512 - r); }
    public void Close() { s.Write(zero, 0, 512); s.Write(zero, 0, 512); }
}

public class Engine {
    public static Regex Pattern(string[] excludes) {
        var parts = new List<string>();
        foreach (var e in excludes ?? new string[0]) if (!string.IsNullOrEmpty(e)) parts.Add("^" + Regex.Escape(e).Replace("\\*", ".*").Replace("\\?", ".") + "$");
        if (parts.Count == 0) return null;
        return new Regex(string.Join("|", parts.ToArray()), RegexOptions.IgnoreCase);
    }
    // C:\Users\Public -> C/Users/Public (archive names never start with / or a drive letter and colon).
    public static string ArcName(string path) {
        var p = path.Replace('\\', '/').TrimEnd('/');
        if (p.Length >= 2 && p[1] == ':') p = p.Substring(0, 1).ToUpperInvariant() + p.Substring(2);
        return p.TrimStart('/');
    }
    static void Add(TarWriter tar, Stream sink, string read, string name, Regex ex, Hashtable stats, List<string> skipped) {
        var todo = new Stack<KeyValuePair<string, string>>(); todo.Push(new KeyValuePair<string, string>(read, name));
        byte[] buf = new byte[1 << 20];
        while (todo.Count > 0) {
            var it = todo.Pop(); string src = it.Key, arc = it.Value;
            string shown = arc.Length > 1 && arc[1] == '/' ? arc.Substring(0, 1) + ":" + arc.Substring(1).Replace('/', '\\') : arc;
            if (ex != null && (ex.IsMatch(shown) || ex.IsMatch(Path.GetFileName(shown)))) continue;
            try {
                if (Directory.Exists(src)) {
                    var di = new DirectoryInfo(src);
                    if ((di.Attributes & FileAttributes.ReparsePoint) != 0 && src != read) continue;  // junctions and links below a chosen path are not followed
                    tar.Header(arc + "/", true, 0, di.LastWriteTimeUtc);
                    var kids = new List<string>(Directory.GetFileSystemEntries(src)); kids.Sort(StringComparer.OrdinalIgnoreCase); kids.Reverse();
                    foreach (var k in kids) todo.Push(new KeyValuePair<string, string>(k, arc + "/" + Path.GetFileName(k)));
                } else if (File.Exists(src)) {
                    var fi = new FileInfo(src);
                    if ((fi.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    using (var f = new FileStream(src, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16)) {
                        long size = f.Length, left = size;
                        tar.Header(arc, false, size, fi.LastWriteTimeUtc);
                        while (left > 0) {
                            int n = f.Read(buf, 0, (int)Math.Min(buf.Length, left));
                            if (n <= 0) { Array.Clear(buf, 0, buf.Length); n = (int)Math.Min(buf.Length, left); }   // file shrank: keep the tar valid
                            sink.Write(buf, 0, n); left -= n;
                        }
                        tar.Pad(size);
                        stats["files"] = (long)stats["files"] + 1; stats["bytes"] = (long)stats["bytes"] + size;
                    }
                } else skipped.Add(shown + ": does not exist");
            } catch (UnauthorizedAccessException e) { skipped.Add(shown + ": " + e.Message); }
            catch (IOException e) { skipped.Add(shown + ": " + e.Message); }
        }
    }

    // paths: what the administrator chose; reads: where to read each one (a shadow copy, or the same path).
    public static Hashtable Backup(S3 s3, string key, string[] paths, string[] reads, string[] excludes, string pass, string[] delete) {
        var salt = new byte[16]; var salt8 = new byte[8];
        using (var rng = RandomNumberGenerator.Create()) { rng.GetBytes(salt); rng.GetBytes(salt8); }
        var up = new Uploader(s3, key, Util.MacKey(pass, salt, Util.Iter));
        var stats = new Hashtable(); stats["files"] = 0L; stats["bytes"] = 0L; var skipped = new List<string>();
        try {
            var head = Util.Header(salt, Util.Iter); up.Write(head, 0, head.Length);
            var salted = new byte[16]; Buffer.BlockCopy(Encoding.ASCII.GetBytes("Salted__"), 0, salted, 0, 8); Buffer.BlockCopy(salt8, 0, salted, 8, 8);
            up.Write(salted, 0, 16);
            using (var aes = Util.Aes(pass, salt8, Util.Iter)) {
                var cs = new CryptoStream(up, aes.CreateEncryptor(), CryptoStreamMode.Write);
                using (var gz = new GZipStream(cs, CompressionLevel.Optimal, true)) {
                    var tar = new TarWriter(gz); var ex = Pattern(excludes);
                    for (int i = 0; i < paths.Length; i++) Add(tar, gz, reads[i], ArcName(paths[i]), ex, stats, skipped);
                    tar.Close();
                }
                cs.FlushFinalBlock(); cs.Dispose();
            }
            if ((long)stats["files"] == 0 && skipped.Count > 0) throw new Fail("Nothing could be read from the chosen paths");
            up.Finish();
        } catch (Exception) { up.Abort(); throw; }
        var deleted = new ArrayList();
        foreach (var k in delete ?? new string[0]) {
            if (string.IsNullOrEmpty(k)) continue;
            try { s3.Delete(k); deleted.Add(k); } catch (Exception e) { Util.Say("Could not delete the expired archive " + k + ": " + e.Message); }
        }
        for (int i = 0; i < Math.Min(20, skipped.Count); i++) Util.Say("Skipped " + skipped[i]);
        if (skipped.Count > 20) Util.Say("... and " + (skipped.Count - 20) + " more skipped");
        Util.Say("Sent " + Util.Human(up.Size) + " (" + stats["files"] + " files, " + Util.Human((long)stats["bytes"]) + " before compression) to " + key);
        var r = new Hashtable(); r["location"] = key; r["size"] = up.Size; r["files"] = stats["files"]; r["bytes"] = stats["bytes"];
        r["skipped"] = skipped.Count; r["deleted"] = deleted; return r;
    }

    static string Field(byte[] h, int off, int len) { int n = 0; while (n < len && h[off + n] != 0) n++; return Encoding.UTF8.GetString(h, off, n); }
    static long Num(byte[] h, int off, int len) {
        if ((h[off] & 0x80) != 0) { long v = 0; for (int i = 1; i < len; i++) v = (v << 8) | h[off + i]; return v; }
        var t = Field(h, off, len).Trim(' ', '\0'); return t.Length == 0 ? 0 : Convert.ToInt64(t, 8);
    }
    static bool ReadFull(Stream s, byte[] b, int n) { int got = 0; while (got < n) { int r = s.Read(b, got, n - got); if (r <= 0) return false; got += r; } return true; }
    // HX SECURITY REVIEW 1.5.0: a restore runs as SYSTEM, so it never goes through a junction or link that is in the way
    // (one a person could have put in their own folder to send the files elsewhere). Backups never follow them either.
    static bool Linked(string path) {
        try { return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0; } catch (Exception) { return false; }
    }
    static bool Clear(string root, string target) {
        string p = Path.GetFullPath(target);
        string top = (string.IsNullOrEmpty(root) ? Path.GetPathRoot(p) : Path.GetFullPath(root)).TrimEnd('\\');
        if (Linked(top + "\\")) return false;
        for (string d = Path.GetDirectoryName(p); d != null && d.TrimEnd('\\').Length > top.Length; d = Path.GetDirectoryName(d))
            if (Linked(d)) return false;
        return true;
    }
    static void Skip(Stream s, long n, byte[] buf) { while (n > 0) { int r = s.Read(buf, 0, (int)Math.Min(buf.Length, n)); if (r <= 0) throw new Fail("The archive ends too early"); n -= r; } }

    // dest: a new folder (entries keep their drive letter as the first folder) or "" for the original locations.
    public static Hashtable Restore(S3 s3, string location, string dest, string[] only, string pass, string work) {
        Directory.CreateDirectory(work);
        string tmp = Path.Combine(work, "archive.hxfb"); long files = 0, folders = 0, refused = 0, failed = 0;
        try {
            using (var f = new FileStream(tmp, FileMode.Create, FileAccess.ReadWrite, FileShare.None, 1 << 16, FileOptions.DeleteOnClose)) {
                Util.Say("Downloading " + location);
                s3.Get(location, f);
                long size = f.Length; if (size < 100) throw new Fail("The archive is empty or damaged");
                f.Position = 0; var head = new byte[10];
                if (!ReadFull(f, head, 10) || Encoding.ASCII.GetString(head, 0, 6) != "HXFB1\n") throw new Fail("This is not an HX RMM file backup archive");
                int hl = (head[6] << 24) | (head[7] << 16) | (head[8] << 8) | head[9];
                if (hl <= 0 || hl > 4096) throw new Fail("The archive header is damaged");
                var hb = new byte[hl]; ReadFull(f, hb, hl); string hj = Encoding.UTF8.GetString(hb);
                var mi = Regex.Match(hj, "\"iter\":(\\d+)"); var ms = Regex.Match(hj, "\"salt\":\"([A-Za-z0-9+/=]+)\"");
                if (!mi.Success || !ms.Success || !hj.Contains("\"format\":\"tar.gz\"")) throw new Fail("The archive header is not supported");
                int iter = int.Parse(mi.Groups[1].Value); var salt = Convert.FromBase64String(ms.Groups[1].Value);
                if (iter < 1000 || iter > 10000000 || salt.Length != 16) throw new Fail("The archive header is not supported");
                long start = 10 + hl;
                f.Position = 0;
                using (var mac = new HMACSHA256(Util.MacKey(pass, salt, iter))) {
                    var buf = new byte[1 << 20]; long left = size - 32;
                    while (left > 0) { int n = f.Read(buf, 0, (int)Math.Min(buf.Length, left)); if (n <= 0) throw new Fail("The archive is shorter than expected"); mac.TransformBlock(buf, 0, n, null, 0); left -= n; }
                    mac.TransformFinalBlock(new byte[0], 0, 0);
                    var seal = new byte[32]; ReadFull(f, seal, 32);
                    int diff = 0; for (int i = 0; i < 32; i++) diff |= seal[i] ^ mac.Hash[i];
                    if (diff != 0) throw new Fail("The archive seal does not match: wrong encryption key, or the archive was changed or damaged. Nothing was restored.");
                }
                Util.Say("Seal checked (" + Util.Human(size) + "); unpacking into " + (dest.Length > 0 ? dest : "the original locations"));
                f.Position = start; var salted = new byte[16]; ReadFull(f, salted, 16);
                if (Encoding.ASCII.GetString(salted, 0, 8) != "Salted__") throw new Fail("The archive body is not valid");
                var salt8 = new byte[8]; Buffer.BlockCopy(salted, 8, salt8, 0, 8);
                var body = new Bounded(f, size - 32 - start - 16);
                using (var aes = Util.Aes(pass, salt8, iter))
                using (var cs = new CryptoStream(body, aes.CreateDecryptor(), CryptoStreamMode.Read))
                using (var gz = new GZipStream(cs, CompressionMode.Decompress)) {
                    var h = new byte[512]; var buf = new byte[1 << 20]; string nextName = null; long nextSize = -1;
                    while (ReadFull(gz, h, 512)) {
                        bool empty = true; foreach (var b in h) if (b != 0) { empty = false; break; }
                        if (empty) break;
                        char type = (char)h[156]; string name = Field(h, 0, 100); string prefix = Field(h, 345, 155);
                        if (prefix.Length > 0 && Field(h, 257, 5) == "ustar") name = prefix + "/" + name;
                        long sz = Num(h, 124, 12);
                        if (type == 'x' || type == 'g' || type == 'L') {
                            var data = new byte[sz]; if (!ReadFull(gz, data, (int)sz)) throw new Fail("The archive ends too early");
                            Skip(gz, (512 - sz % 512) % 512, buf);
                            if (type == 'L') nextName = Encoding.UTF8.GetString(data).TrimEnd('\0');
                            if (type == 'x') {
                                string text = Encoding.UTF8.GetString(data); int p = 0;
                                while (p < text.Length) {
                                    int sp = text.IndexOf(' ', p), nl = text.IndexOf('\n', p); if (sp < 0 || nl < sp) break;
                                    string rec = text.Substring(sp + 1, nl - sp - 1); p = nl + 1;
                                    int eq = rec.IndexOf('=');
                                    if (eq > 0 && rec.Substring(0, eq) == "path") nextName = rec.Substring(eq + 1);
                                    if (eq > 0 && rec.Substring(0, eq) == "size") nextSize = long.Parse(rec.Substring(eq + 1));
                                }
                            }
                            continue;
                        }
                        if (nextName != null) { name = nextName; nextName = null; }
                        if (nextSize >= 0) { sz = nextSize; nextSize = -1; }
                        long pad = (512 - sz % 512) % 512;
                        bool dir = type == '5'; bool reg = type == '0' || type == '\0' || type == '7';
                        string rel = name.Replace('\\', '/').Trim('/');
                        bool safe = (dir || reg) && rel.Length > 0 && Array.IndexOf(rel.Split('/'), "..") < 0 && rel.IndexOf(':') < 0;
                        var picks = new List<string>(); foreach (var o in only ?? new string[0]) if (!string.IsNullOrEmpty(o) && o.Trim('/', '\\').Length > 0) picks.Add(o);
                        bool wanted = picks.Count == 0;
                        if (!wanted) foreach (var o in picks) { var x = o.Replace('\\', '/').Trim('/'); if (rel == x || rel.StartsWith(x + "/") || x.StartsWith(rel + "/")) { wanted = true; break; } }
                        string target = null;
                        if (safe && wanted) {
                            if (dest.Length > 0) target = Path.Combine(dest, rel.Replace('/', '\\'));
                            else if (rel.Length >= 2 && rel[1] == '/' && char.IsLetter(rel[0])) target = rel.Substring(0, 1) + ":\\" + rel.Substring(2).Replace('/', '\\');
                            else if (rel.Length == 1 && char.IsLetter(rel[0])) target = rel + ":\\";
                            else safe = false;
                        }
                        if (!safe) { refused++; Skip(gz, sz + pad, buf); continue; }
                        if (target == null) { Skip(gz, sz + pad, buf); continue; }
                        if (!Clear(dest, target) || Linked(target)) { refused++; Skip(gz, sz + pad, buf); continue; }
                        if (dir) { Directory.CreateDirectory(target); folders++; Skip(gz, sz + pad, buf); continue; }
                        string part = target + ".hx-restore-tmp";
                        try {
                            Directory.CreateDirectory(Path.GetDirectoryName(target));
                            if (!Clear(dest, target)) { refused++; Skip(gz, sz + pad, buf); continue; }
                            if (File.Exists(part) || Directory.Exists(part)) File.Delete(part);   // a leftover or planted name: the link itself goes
                            using (var o = new FileStream(part, FileMode.CreateNew, FileAccess.Write)) {
                                long left = sz; while (left > 0) { int n = gz.Read(buf, 0, (int)Math.Min(buf.Length, left)); if (n <= 0) throw new Fail("The archive ends too early"); o.Write(buf, 0, n); left -= n; }
                            }
                            Skip(gz, pad, buf);
                            long mt = Num(h, 136, 12);
                            File.SetLastWriteTimeUtc(part, new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(mt));
                            if (File.Exists(target)) File.Delete(target);
                            File.Move(part, target); files++;
                        } catch (Fail) { throw; }
                        catch (Exception e) {
                            failed++; if (failed <= 20) Util.Say("Could not restore " + target + ": " + e.Message);
                            try { File.Delete(part); } catch (Exception) { }
                        }
                    }
                }
            }
        } finally { try { Directory.Delete(work, true); } catch (Exception) { } }
        Util.Say("Restored " + files + " files and " + folders + " folders" + (refused > 0 ? "; " + refused + " entries refused (unsafe)" : "") + (failed > 0 ? "; " + failed + " files could not be written (in use or no access)" : ""));
        var r = new Hashtable(); r["files"] = files; r["folders"] = folders; r["refused"] = refused; r["failed"] = failed; r["dest"] = dest.Length > 0 ? dest : "original locations";
        return r;
    }
}

// A read-only view of the next n bytes of a stream (the encrypted body, without the seal).
public class Bounded : Stream {
    Stream s; long left;
    public Bounded(Stream s, long n) { this.s = s; left = n; }
    public override int Read(byte[] b, int o, int n) { if (left <= 0) return 0; int r = s.Read(b, o, (int)Math.Min(n, left)); left -= r; return r; }
    public override bool CanRead { get { return true; } }
    public override bool CanSeek { get { return false; } }
    public override bool CanWrite { get { return false; } }
    public override long Length { get { throw new NotSupportedException(); } }
    public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
    public override void Flush() { }
    public override long Seek(long o, SeekOrigin so) { throw new NotSupportedException(); }
    public override void SetLength(long v) { throw new NotSupportedException(); }
    public override void Write(byte[] b, int o, int n) { throw new NotSupportedException(); }
    protected override void Dispose(bool disposing) { }
}
}
'@
    $t = $job.target
    $s3 = New-Object HxFileBackup.S3 -ArgumentList ([string]$t.endpoint), ([string]$t.region), ([string]$t.bucket), ([string]$t.access_key), $hxfbSecret
    if ($job.op -eq 'test') {
        $s3.Put($job.key, [Text.Encoding]::UTF8.GetBytes("HX RMM file backup write test`n"))
        $found = $s3.Keys($job.key)
        $s3.Delete($job.key)
        if (-not ($found -contains $job.key)) { throw 'The test object did not appear in the bucket listing' }
        [Console]::Out.WriteLine('Connected to ' + $s3.Bucket + ': writing, listing and deleting work')
        $r = @{ ok = $true }
    } elseif ($job.op -eq 'backup') {
        $paths = @($job.paths); $reads = @($job.paths)
        if ($job.vss) {
            # A shadow copy of each volume, so open files (Outlook data, databases) are read as they were at one moment.
            $volumes = @($paths | ForEach-Object { ([IO.Path]::GetPathRoot($_)).ToUpperInvariant() } | Sort-Object -Unique)
            foreach ($v in $volumes) {
                try {
                    $res = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = $v; Context = 'ClientAccessible' }
                    if ($res.ReturnValue -ne 0) { throw ('code ' + $res.ReturnValue) }
                    $sc = Get-CimInstance -ClassName Win32_ShadowCopy | Where-Object { $_.ID -eq $res.ShadowID }
                    $link = Join-Path $env:ProgramData ($hxAgentDir + '\hxfb-' + [guid]::NewGuid().ToString('N').Substring(0, 12))
                    $null = New-Item -ItemType Directory -Force -Path (Split-Path $link)
                    cmd.exe /c mklink /d "$link" ($sc.DeviceObject + '\') | Out-Null
                    if (-not (Test-Path -LiteralPath $link)) { throw 'could not open the shadow copy' }
                    $shadows += @{ id = $res.ShadowID; link = $link; volume = $v }
                    for ($i = 0; $i -lt $paths.Count; $i++) {
                        if (([IO.Path]::GetPathRoot($paths[$i])).ToUpperInvariant() -eq $v) { $reads[$i] = Join-Path $link $paths[$i].Substring($v.Length) }
                    }
                    [Console]::Out.WriteLine('Shadow copy of ' + $v + ' made')
                } catch { [Console]::Out.WriteLine('No shadow copy of ' + $v + ' (' + $_.Exception.Message + '): reading live files; open files may be skipped') }
            }
        }
        $r = [HxFileBackup.Engine]::Backup($s3, $job.key, [string[]]$paths, [string[]]$reads, [string[]]@($job.excludes), $hxfbKey, [string[]]@($job.delete))
        $r.ok = $true
    } elseif ($job.op -eq 'restore') {
        $dest = [string]$job.dest
        if ($dest) { $null = New-Item -ItemType Directory -Force -Path $dest; $work = Join-Path $dest ('.hx-restore-' + [guid]::NewGuid().ToString('N').Substring(0, 8)) }
        else { $work = Join-Path $env:ProgramData ($hxAgentDir + '\hx-restore-' + [guid]::NewGuid().ToString('N').Substring(0, 8)) }
        $r = [HxFileBackup.Engine]::Restore($s3, $job.location, $dest, [string[]]@($job.only), $hxfbKey, $work)
        $r.ok = $true
    } else { throw 'Unknown operation' }
    $out = $r
} catch {
    $msg = $_.Exception.Message
    if ($_.Exception.InnerException) { $msg = $_.Exception.InnerException.Message }
    $out = @{ ok = $false; error = ([string]$msg).Substring(0, [Math]::Min(500, ([string]$msg).Length)) }
    [Console]::Out.WriteLine('Failed: ' + $out.error)
} finally {
    foreach ($s in $shadows) {
        try { cmd.exe /c rmdir "$($s.link)" | Out-Null } catch { }
        try { Get-CimInstance -ClassName Win32_ShadowCopy | Where-Object { $_.ID -eq $s.id } | Remove-CimInstance } catch { }
    }
}
$out.seconds = [int]((Get-Date) - $started).TotalSeconds
[Console]::Out.WriteLine('HXFB-RESULT ' + ($out | ConvertTo-Json -Compress -Depth 4))
if (-not $out.ok) { exit 2 }
