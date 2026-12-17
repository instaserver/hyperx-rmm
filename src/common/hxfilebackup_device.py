#!/usr/bin/env python3
"""HyperX RMM endpoint file backup: the program that runs on a Linux device.

The server never copies this file to a device. hxfilebackup.py puts its text inside a generated Bash script, with the
job (what to back up, where to) as JSON, and the Remote broker runs that script the way it runs every Script Library
script: as root over the managed SSH trust, with a time limit, recorded in the run history and the session audit. The
storage secret and the encryption key come from the secrets vault: the script names them as HX_SECRET_<NAME>, so the
broker reads them (audited, one record per secret per run), puts them in front of the script as variables for that run
only and masks them in the output it keeps. Nothing is installed on the device and nothing stays behind.

Operations (job "op")
  backup    S3: the paths as one tar.gz, encrypted on the device, sent as an S3 multipart upload while it is being made
                (no temporary copy on the device's disk), then the server's list of expired archives is deleted.
            PBS: proxmox-backup-client (Proxmox's pbs-client package must be installed on the device), one .pxar archive
                per path, client-side encrypted with the key file from the vault, then prune --keep-last.
  restore   S3: download to a temporary file next to the destination, check the seal of the whole file, then decrypt
                and unpack (into a new folder, or over the original location when the administrator chose that).
            PBS: proxmox-backup-client restore of the chosen archives.
  test      S3: write, list and delete a small probe object. PBS: list the backup groups.

Archive format (.hxfb, the same on Linux and Windows)
  "HXFB1\\n"  4-byte big-endian header length  JSON header {"v":1,"format":"tar.gz","iter":N,"salt":<base64 16 bytes>}
  body       exactly what `openssl enc -aes-256-cbc -pbkdf2 -iter N -md sha256` writes for the tar.gz ("Salted__", an
             8-byte salt, AES-256-CBC): readable by hand with openssl and the passphrase, without HyperX RMM
  trailer    32 bytes HMAC-SHA256 over everything before it, keyed with PBKDF2-HMAC-SHA256(passphrase, "hxfb-mac" + salt, N)
A restore checks the trailer over the whole file before anything is decrypted or written.

The last line of output is "HXFB-RESULT {json}", which the server reads.
"""
import base64, datetime, hashlib, hmac, http.client, json, os, re, shutil, ssl, subprocess, sys, tarfile, tempfile
import threading, time, urllib.parse
import xml.etree.ElementTree as ET

MAGIC = b'HXFB1\n'
ITER = 200000
PART = 64 * 1024 * 1024          # S3 multipart part size: up to 10,000 parts, 640 GB per archive
OPENSSL = '/usr/bin/openssl'
PBS_CLIENT = '/usr/bin/proxmox-backup-client'
NEVER = ('/proc', '/sys', '/dev', '/run')     # never archived, whatever the paths say
SKIP_SHOWN = 20


class Fail(Exception):
    """A failure with a message for the administrator."""


def need(ok, msg):
    if not ok:
        raise Fail(msg)


def say(msg):
    print(msg, flush=True)


def human(n):
    for unit in ('bytes', 'KB', 'MB', 'GB', 'TB'):
        if n < 1024 or unit == 'TB':
            return ('%d %s' % (n, unit)) if unit == 'bytes' else '%.1f %s' % (n, unit)
        n /= 1024.0


# ---------------------------------------------------------------------------------------------- keys and the seal
def mac_key(passphrase, salt, iterations=ITER):
    return hashlib.pbkdf2_hmac('sha256', passphrase.encode(), b'hxfb-mac' + salt, iterations)


def header(salt, iterations=ITER):
    h = json.dumps({'v': 1, 'format': 'tar.gz', 'iter': iterations, 'salt': base64.b64encode(salt).decode()},
                   separators=(',', ':')).encode()
    return MAGIC + len(h).to_bytes(4, 'big') + h


def read_header(f):
    """(header dict, bytes read) from an open archive."""
    need(f.read(len(MAGIC)) == MAGIC, 'This is not a HyperX RMM file backup archive')
    n = int.from_bytes(f.read(4), 'big')
    need(0 < n <= 4096, 'The archive header is damaged')
    h = json.loads(f.read(n))
    need(isinstance(h, dict) and h.get('v') == 1 and h.get('format') == 'tar.gz' and type(h.get('iter')) is int
         and 1000 <= h['iter'] <= 10000000, 'The archive header is not supported')
    h['salt'] = base64.b64decode(h['salt'])
    need(len(h['salt']) == 16, 'The archive header is damaged')
    return h, len(MAGIC) + 4 + n


def openssl_env(passphrase):
    env = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'HXFB_PASS': passphrase}
    return env


def openssl_args(decrypt, iterations):
    return [OPENSSL, 'enc', '-aes-256-cbc', '-pbkdf2', '-iter', str(iterations), '-md', 'sha256', '-pass', 'env:HXFB_PASS'] + (
        ['-d'] if decrypt else [])


# ---------------------------------------------------------------------------------------------- S3
def _q(s, safe='-_.~'):
    return urllib.parse.quote(s, safe=safe)


class S3:
    """Signature Version 4 client for the calls a file backup needs (the same signing as the server's self-backup)."""

    def __init__(self, t, secret, clock=time.time, connect=None):
        self.t = t; self.secret = secret; self.clock = clock
        self.region = t.get('region') or 'us-east-1'
        self.bucket = t['bucket']
        ep = t.get('endpoint') or 'https://s3.%s.amazonaws.com' % self.region
        u = urllib.parse.urlsplit(ep)
        need(u.scheme in ('https', 'http') and u.netloc, 'The S3 endpoint is not valid')
        self.scheme = u.scheme
        # Amazon: virtual-hosted style (bucket.s3.region.amazonaws.com). Others: path style (endpoint/bucket/key).
        self.virtual = not t.get('endpoint') and '.' not in self.bucket
        self.host = ('%s.%s' % (self.bucket, u.netloc)) if self.virtual else u.netloc
        self.connect = connect or self._connect

    def _connect(self, timeout):
        if self.scheme == 'http':
            return http.client.HTTPConnection(self.host, timeout=timeout)
        return http.client.HTTPSConnection(self.host, timeout=timeout, context=ssl.create_default_context())

    def path(self, key=''):
        k = _q(key, safe='/-_.~')
        return ('/' + k) if self.virtual else ('/%s/%s' % (self.bucket, k) if key else '/%s' % self.bucket)

    def sign(self, method, path, query, payload_hash, amz_date):
        cq = '&'.join('%s=%s' % (_q(k), _q(v)) for k, v in sorted(query.items()))
        headers = {'host': self.host, 'x-amz-content-sha256': payload_hash, 'x-amz-date': amz_date}
        signed = ';'.join(sorted(headers))
        canonical = '\n'.join([method, path, cq, ''.join('%s:%s\n' % (k, headers[k]) for k in sorted(headers)), signed, payload_hash])
        date = amz_date[:8]; scope = '%s/%s/s3/aws4_request' % (date, self.region)
        to_sign = '\n'.join(['AWS4-HMAC-SHA256', amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
        k = ('AWS4' + self.secret).encode()
        for part in (date, self.region, 's3', 'aws4_request'):
            k = hmac.new(k, part.encode(), hashlib.sha256).digest()
        sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
        return ('AWS4-HMAC-SHA256 Credential=%s/%s,SignedHeaders=%s,Signature=%s' % (self.t['access_key'], scope, signed, sig)), cq

    def call(self, method, key='', query=None, body=b'', out=None, timeout=300, tries=4, headers=None):
        """One request; retried on network errors and 5xx. out: a file to stream a GET body into. headers: extra
        unsigned headers (Range, for the image recovery kit)."""
        query = query or {}
        last = None
        for attempt in range(tries):
            if attempt:
                time.sleep(min(30, 2 ** attempt))
            amz_date = datetime.datetime.fromtimestamp(self.clock(), datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
            payload = hashlib.sha256(body).hexdigest()
            path = self.path(key)
            auth, cq = self.sign(method, path, query, payload, amz_date)
            c = self.connect(timeout)
            try:
                h = {'Host': self.host, 'X-Amz-Date': amz_date, 'X-Amz-Content-Sha256': payload, 'Authorization': auth,
                     'User-Agent': 'HyperX-RMM-FileBackup', 'Content-Length': str(len(body))}
                h.update(headers or {})
                c.request(method, path + ('?' + cq if cq else ''), body=body if body or method in ('PUT', 'POST') else None, headers=h)
                r = c.getresponse()
                if 200 <= r.status < 300 and out is not None:
                    if hasattr(out, 'seek'):
                        out.seek(0); out.truncate()
                    while True:
                        b = r.read(1024 * 1024)
                        if not b:
                            break
                        out.write(b)
                    return r, b''
                raw = r.read(16 * 1024 * 1024)
            except (OSError, http.client.HTTPException) as e:
                last = Fail('The S3 service did not answer (%s)' % (type(e).__name__ if not str(e) else str(e)[:120]))
                continue
            finally:
                c.close()
            if 200 <= r.status < 300:
                return r, raw
            last = s3_error(method, r.status, raw)
            if r.status < 500 and r.status != 429:
                raise last
        raise last

    def put(self, key, data):
        self.call('PUT', key, body=data)

    def delete(self, key):
        self.call('DELETE', key)

    def get(self, key, out):
        self.call('GET', key, out=out, timeout=600)

    def keys(self, prefix, limit=1000):
        _, raw = self.call('GET', '', {'list-type': '2', 'prefix': prefix, 'max-keys': str(limit)})
        x = ET.fromstring(raw)
        ns = x.tag[1:].split('}')[0] if x.tag.startswith('{') else ''
        p = '{%s}' % ns if ns else ''
        return [(c.findtext(p + 'Key', ''), int(c.findtext(p + 'Size', '0') or 0)) for c in x.findall(p + 'Contents')]

    def start(self, key):
        _, raw = self.call('POST', key, {'uploads': ''})
        x = ET.fromstring(raw)
        uid = next((e.text for e in x.iter() if e.tag.endswith('UploadId')), None)
        need(uid, 'The S3 service did not start the upload')
        return uid

    def part(self, key, uid, n, data):
        r, _ = self.call('PUT', key, {'partNumber': str(n), 'uploadId': uid}, body=data, timeout=900)
        etag = r.getheader('ETag')
        need(etag, 'The S3 service did not confirm part %d' % n)
        return etag

    def finish(self, key, uid, etags):
        body = ('<CompleteMultipartUpload>' + ''.join('<Part><PartNumber>%d</PartNumber><ETag>%s</ETag></Part>' % (i + 1, e.replace('&', '&amp;').replace('<', '&lt;'))
                                                    for i, e in enumerate(etags)) + '</CompleteMultipartUpload>').encode()
        _, raw = self.call('POST', key, {'uploadId': uid}, body=body, timeout=900)
        need(b'<Error>' not in raw, 'The S3 service refused to finish the upload: ' + raw[:200].decode('utf-8', 'replace'))

    def abort(self, key, uid):
        try:
            self.call('DELETE', key, {'uploadId': uid}, tries=2)
        except Fail:
            pass


def s3_error(method, status, raw):
    code = msg = ''
    try:
        x = ET.fromstring(raw); code = x.findtext('Code') or ''; msg = x.findtext('Message') or ''
    except ET.ParseError:
        pass
    hint = {'AccessDenied': ' The access key may not write, list or delete in this bucket.',
            'NoSuchBucket': ' Check the bucket name and region.', 'SignatureDoesNotMatch': ' Check the secret key in the vault.',
            'InvalidAccessKeyId': ' Check the access key ID.', 'AuthorizationHeaderMalformed': ' Check the region.',
            'NoSuchKey': ' The archive is no longer in the bucket.', 'PermanentRedirect': ' The bucket is in another region.'}.get(code, '')
    return Fail(('S3 %s failed: HTTP %d %s %s' % (method, status, code, msg[:150])).strip() + hint)


class Uploader:
    """A write-only file: buffers PART bytes and sends each as one part of a multipart upload; keeps the seal."""

    def __init__(self, s3, key, mac):
        self.s3, self.key, self.mac = s3, key, mac
        self.buf = bytearray(); self.etags = []; self.size = 0
        self.uid = s3.start(key)

    def write(self, b):
        self.mac.update(b); self.buf += b; self.size += len(b)
        while len(self.buf) >= PART:
            self._send(bytes(self.buf[:PART])); del self.buf[:PART]

    def _send(self, data):
        need(len(self.etags) < 10000, 'The archive is larger than one S3 upload can hold (640 GB)')
        self.etags.append(self.s3.part(self.key, self.uid, len(self.etags) + 1, data))

    def close(self):
        seal = self.mac.digest()
        self.buf += seal; self.size += len(seal)
        self._send(bytes(self.buf)); self.buf = bytearray()
        self.s3.finish(self.key, self.uid, self.etags)
        return self.size

    def abort(self):
        self.s3.abort(self.key, self.uid)


# ---------------------------------------------------------------------------------------------- what to back up
def excluded(path, patterns):
    import fnmatch
    base = os.path.basename(path)
    return any(fnmatch.fnmatchcase(path, p) or fnmatch.fnmatchcase(base, p) for p in patterns)


def walk(paths, patterns, skipped):
    """Yield (absolute path, stat) for every entry to archive, parents first; records what could not be read."""
    seen = set()
    for top in paths:
        top = os.path.normpath(top)
        if not os.path.lexists(top):
            skipped.append((top, 'does not exist')); continue
        stack = [top]
        while stack:
            p = stack.pop()
            if p in seen or any(p == n or p.startswith(n + '/') for n in NEVER) or excluded(p, patterns):
                continue
            seen.add(p)
            try:
                st = os.lstat(p)
            except OSError as e:
                skipped.append((p, e.strerror or type(e).__name__)); continue
            yield p, st
            if os.path.isdir(p) and not os.path.islink(p):
                try:
                    names = sorted(os.listdir(p), reverse=True)
                except OSError as e:
                    skipped.append((p, e.strerror or type(e).__name__)); continue
                stack.extend(os.path.join(p, n) for n in names)


def write_tar(paths, patterns, sink, stats):
    """tar.gz of paths into sink (a binary file object). Members keep their absolute path without the leading /."""
    skipped = stats['skipped_list']
    with tarfile.open(fileobj=sink, mode='w|gz', format=tarfile.PAX_FORMAT, compresslevel=6) as tar:
        for p, st in walk(paths, patterns, skipped):
            import stat as S
            if not (S.S_ISREG(st.st_mode) or S.S_ISDIR(st.st_mode) or S.S_ISLNK(st.st_mode)):
                continue      # sockets, fifos and devices are never archived
            try:
                info = tar.gettarinfo(p, arcname=p.lstrip('/') or '.')
                if info.isreg():
                    with open(p, 'rb') as f:
                        tar.addfile(info, f)
                    stats['files'] += 1; stats['bytes'] += info.size
                else:
                    tar.addfile(info)
            except OSError as e:
                skipped.append((p, e.strerror or type(e).__name__))


# ---------------------------------------------------------------------------------------------- S3 backup and restore
def s3_backup(job, secret, passphrase, clock=time.time):
    need(passphrase, 'The encryption key from the vault is empty')
    s3 = S3(job['target'], secret, clock)
    salt = os.urandom(16); key = job['key']
    mac = hmac.new(mac_key(passphrase, salt), digestmod=hashlib.sha256)
    stats = {'files': 0, 'bytes': 0, 'skipped_list': []}
    up = Uploader(s3, key, mac)
    proc = None
    try:
        up.write(header(salt))
        proc = subprocess.Popen(openssl_args(False, ITER), stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=openssl_env(passphrase))
        errors = []

        def feed():
            try:
                write_tar(job['paths'], job.get('excludes') or [], proc.stdin, stats)
            except BaseException as e:            # reported after openssl has finished
                errors.append(e)
            finally:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
        th = threading.Thread(target=feed, daemon=True); th.start()
        while True:
            b = proc.stdout.read(1024 * 1024)
            if not b:
                break
            up.write(b)
        th.join(); rc = proc.wait(); proc.stdout.close()
        if errors:
            raise errors[0]
        need(rc == 0, 'openssl could not encrypt the archive (exit %d)' % rc)
        need(stats['files'] or stats['bytes'] or not stats['skipped_list'], 'Nothing could be read from the chosen paths')
        size = up.close()
    except BaseException:
        if proc and proc.poll() is None:
            proc.kill()
        up.abort()
        raise
    deleted = []
    for k in job.get('delete') or []:
        try:
            s3.delete(k); deleted.append(k)
        except Fail as e:
            say('Could not delete the expired archive %s: %s' % (k, e))
    skipped = stats.pop('skipped_list')
    for p, why in skipped[:SKIP_SHOWN]:
        say('Skipped %s: %s' % (p, why))
    if len(skipped) > SKIP_SHOWN:
        say('... and %d more skipped' % (len(skipped) - SKIP_SHOWN))
    say('Sent %s (%d files, %s before compression) to %s' % (human(size), stats['files'], human(stats['bytes']), key))
    return dict(location=key, size=size, files=stats['files'], bytes=stats['bytes'], skipped=len(skipped), deleted=deleted)


def safe_member(m, only):
    """True when a tar member may be written: relative, no '..', regular file, folder or a link that stays inside."""
    name = m.name
    if name.startswith('/') or '..' in name.split('/') or not (m.isreg() or m.isdir() or m.issym()):
        return False
    if m.issym() and (m.linkname.startswith('/') or '..' in m.linkname.split('/')):
        return False
    if only:
        return any(name == o or name.startswith(o + '/') or o.startswith(name + '/') for o in only)
    return True


def _step(fd, name, create):
    """The folder NAME inside the open folder fd, opened without following a link that another account could have
    put there (HX SECURITY REVIEW 1.5.0): a restore runs as root, so a link planted in a person's own folder must not
    send the files somewhere else. A link is followed only when root owns it and the folder holding it is root's
    and not writable by others (for example /bin -> usr/bin). Returns a new fd, or raises Fail."""
    import stat as S
    for _ in range(2):
        try:
            return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        except FileNotFoundError:
            if not create:
                raise Fail('%s does not exist' % name)
            try:
                os.mkdir(name, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
        except (OSError, NotADirectoryError) as e:
            try:
                st = os.lstat(name, dir_fd=fd); parent = os.fstat(fd)
            except OSError:
                raise Fail('%s cannot be opened (%s)' % (name, type(e).__name__))
            if not S.S_ISLNK(st.st_mode):
                raise Fail('%s is in the way (not a folder)' % name)
            if st.st_uid != 0 or parent.st_uid != 0 or (parent.st_mode & 0o022 and not parent.st_mode & S.S_ISVTX):
                raise Fail('%s is a link that another account controls; not followed' % name)
            return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=fd)
    raise Fail('%s cannot be created' % name)


def open_folder(path, create=True, base=None):
    """An fd for the folder path (absolute, or relative to the open folder base), walked one name at a time."""
    parts = [p for p in path.split('/') if p and p != '.']
    need('..' not in parts, 'Unsafe path')
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC) if base is None else os.dup(base)
    try:
        for p in parts:
            nfd = _step(fd, p, create)
            os.close(fd); fd = nfd
        return fd
    except BaseException:
        os.close(fd); raise


def write_member(root, m, src):
    """Write one regular file or link of the archive below the open folder root, never through a link and never
    over a link or a non-file. Returns True when written, False when refused (in the way)."""
    import stat as S
    folder, _, name = m.name.rpartition('/')
    try:
        fd = open_folder(folder, True, root)
    except Fail:
        return False
    try:
        try:
            st = os.lstat(name, dir_fd=fd)
            if not S.S_ISREG(st.st_mode):
                return False
        except FileNotFoundError:
            st = None
        if m.issym():
            if st is None:
                os.symlink(m.linkname, name, dir_fd=fd)
            return True
        tmp = name + '.hx-restore-tmp'
        try:
            os.unlink(tmp, dir_fd=fd)
        except FileNotFoundError:
            pass
        out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
        try:
            with os.fdopen(out, 'wb') as f:
                shutil.copyfileobj(src, f, 1024 * 1024)
                f.flush()
                try:
                    os.fchown(f.fileno(), m.uid, m.gid)
                except OSError:
                    pass
                os.fchmod(f.fileno(), m.mode & 0o7777)
                os.utime(f.fileno(), (m.mtime, m.mtime))
            os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
        except BaseException:
            try:
                os.unlink(tmp, dir_fd=fd)
            except OSError:
                pass
            raise
        return True
    finally:
        os.close(fd)


def destination(job):
    dest = job['dest']
    need(isinstance(dest, str) and dest.startswith('/') and '..' not in dest.split('/'), 'The restore destination is not valid')
    if dest != '/':
        os.close(open_folder(dest, True))      # made without following another account's links
    return dest


def s3_restore(job, secret, passphrase, clock=time.time):
    need(passphrase, 'The encryption key from the vault is empty')
    s3 = S3(job['target'], secret, clock)
    dest = destination(job)
    only = [o.strip('/') for o in job.get('only') or [] if o.strip('/')]
    work = tempfile.mkdtemp(prefix='.hx-restore-', dir=dest if dest != '/' else '/var/tmp')
    try:
        path = os.path.join(work, 'archive.hxfb')
        with open(path, 'w+b') as f:
            say('Downloading %s' % job['location'])
            s3.get(job['location'], f)
            size = f.tell(); need(size > 100, 'The archive is empty or damaged')
            f.seek(0); h, start = read_header(f)
            f.seek(0); mac = hmac.new(mac_key(passphrase, h['salt'], h['iter']), digestmod=hashlib.sha256); left = size - 32
            while left:
                b = f.read(min(left, 1024 * 1024)); need(b, 'The archive is shorter than expected'); mac.update(b); left -= len(b)
            need(hmac.compare_digest(mac.digest(), f.read(32)),
                 'The archive seal does not match: wrong encryption key, or the archive was changed or damaged. Nothing was restored.')
            say('Seal checked (%s); unpacking into %s' % (human(size), dest))
            f.seek(start)
            proc = subprocess.Popen(openssl_args(True, h['iter']), stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=openssl_env(passphrase))

            def feed():
                try:
                    n = size - 32 - start
                    while n:
                        b = f.read(min(n, 1024 * 1024))
                        if not b:
                            break
                        proc.stdin.write(b); n -= len(b)
                except OSError:
                    pass
                finally:
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass
            th = threading.Thread(target=feed, daemon=True); th.start()
            files = folders = refused = 0
            root = open_folder(dest, True)
            try:
                with tarfile.open(fileobj=proc.stdout, mode='r|gz') as tar:
                    for m in tar:
                        if not safe_member(m, None):
                            refused += 1; continue
                        if only and not safe_member(m, only):
                            continue
                        if m.isdir():
                            try:
                                os.close(open_folder(m.name, True, root)); folders += 1
                            except Fail:
                                refused += 1
                            continue
                        if write_member(root, m, tar.extractfile(m) if m.isreg() else None):
                            files += 0 if m.issym() else 1
                        else:
                            refused += 1
            finally:
                os.close(root)
                th.join(); rc = proc.wait(); proc.stdout.close()
            need(rc == 0, 'openssl could not decrypt the archive (exit %d)' % rc)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    say('Restored %d files and %d folders into %s%s' % (files, folders, dest, '; %d entries refused (unsafe or in the way)' % refused if refused else ''))
    return dict(files=files, folders=folders, refused=refused, dest=dest)


def s3_test(job, secret, passphrase, clock=time.time):
    need(passphrase, 'The encryption key from the vault is empty')
    s3 = S3(job['target'], secret, clock)
    probe = job['key']
    s3.put(probe, b'HyperX RMM file backup write test\n')
    found = s3.keys(probe)
    s3.delete(probe)
    need(any(k == probe for k, _ in found), 'The test object did not appear in the bucket listing')
    say('Connected to %s: writing, listing and deleting work' % s3.bucket)
    return dict(ok=True)


# ---------------------------------------------------------------------------------------------- Proxmox Backup Server
def label(path):
    """The .pxar archive name for a path: / -> root, /etc/nginx -> etc_nginx."""
    s = re.sub(r'[^A-Za-z0-9_-]+', '_', path.strip('/')) or 'root'
    return s[:60]


class PBS:
    def __init__(self, t, secret, keyfile_text, run=subprocess.run):
        self.t, self.secret, self.run = t, secret, run
        need(os.path.exists(PBS_CLIENT), 'proxmox-backup-client is not installed on this device. Install the proxmox-backup-client '
                                         'package from Proxmox\'s pbs-client repository, then try again.')
        need(keyfile_text and keyfile_text.lstrip().startswith('{'), 'The encryption key from the vault is not a PBS key file '
                                                                     '(see docs/FILE-BACKUP.md)')
        self.home = tempfile.mkdtemp(prefix='.hx-pbs-')
        self.keyfile = os.path.join(self.home, 'key.json')
        fd = os.open(self.keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write(keyfile_text)

    def close(self):
        shutil.rmtree(self.home, ignore_errors=True)

    def cmd(self, args, timeout):
        t = self.t
        env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': self.home, 'LANG': 'C.UTF-8', 'PBS_PASSWORD': self.secret,
               'PBS_REPOSITORY': '%s@%s:%s:%s' % (t['auth_id'], t['server'], t['port'], t['datastore'])}
        if t.get('fingerprint'):
            env['PBS_FINGERPRINT'] = t['fingerprint']
        ns = ['--ns', t['namespace']] if t.get('namespace') else []
        r = self.run([PBS_CLIENT] + args + ns, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=timeout)
        out = r.stdout or ''
        if r.returncode:
            lines = [x for x in out.strip().splitlines() if x.strip()]
            msg = lines[-1][:300] if lines else 'exit %d' % r.returncode
            if 'fingerprint' in msg.lower():
                msg += '. Copy the fingerprint from the PBS dashboard (Show Fingerprint) into the storage settings.'
            raise Fail('Proxmox Backup Server: ' + msg)
        return out


def pbs_snapshot(host, when):
    return 'host/%s/%s' % (host, datetime.datetime.fromtimestamp(when, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))


def pbs_backup(job, secret, keyfile, run=subprocess.run):
    p = PBS(job['target'], secret, keyfile, run)
    try:
        archives, args = [], []
        for path in job['paths']:
            need(os.path.isdir(path), 'Proxmox Backup Server backs up folders; %s is not a folder on this device' % path)
            name = label(path)
            while name in archives:
                name += '_'
            archives.append(name); args.append('%s.pxar:%s' % (name, path))
        for e in job.get('excludes') or []:
            args += ['--exclude', e]
        when = int(job['time'])
        out = p.cmd(['backup'] + args + ['--backup-type', 'host', '--backup-id', job['host'], '--backup-time', str(when),
                                         '--keyfile', p.keyfile, '--crypt-mode', 'encrypt'], timeout=12 * 3600)
        for line in out.strip().splitlines()[-6:]:
            say(line[:200])
        size = 0
        m = re.findall(r'(?:Uploaded|had to backup)[^\n]*?([0-9.]+) ?(B|KiB|MiB|GiB|TiB)\b', out)
        if m:
            n, u = m[-1]; size = int(float(n) * {'B': 1, 'KiB': 1024, 'MiB': 1024 ** 2, 'GiB': 1024 ** 3, 'TiB': 1024 ** 4}[u])
        pruned = False
        if job.get('keep'):
            try:
                p.cmd(['prune', 'host/' + job['host'], '--keep-last', str(int(job['keep'])), '--quiet', '1'], timeout=1800)
                pruned = True
            except Fail as e:
                say('Prune failed: %s' % e)
        snap = pbs_snapshot(job['host'], when)
        say('Backed up %d folder(s) to %s as %s' % (len(archives), job['target']['datastore'], snap))
        return dict(location=snap, archives=archives, size=size, pruned=pruned)
    finally:
        p.close()


def pbs_restore(job, secret, keyfile, run=subprocess.run):
    """Each chosen .pxar archive into its own new folder below the destination (PBS never restores over live files)."""
    p = PBS(job['target'], secret, keyfile, run)
    try:
        dest = destination(job)
        need(dest != '/', 'Proxmox Backup Server archives are restored into a new folder')
        archives = job.get('archives') or []
        need(archives and all(isinstance(a, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,64}', a) for a in archives), 'Choose what to restore')
        for a in archives:
            target = os.path.join(dest, a)
            need(not os.path.exists(target) or not os.listdir(target), target + ' already exists and is not empty')
            p.cmd(['restore', job['location'], a + '.pxar', target, '--keyfile', p.keyfile], timeout=12 * 3600)
            say('Restored %s.pxar into %s' % (a, target))
        return dict(dest=dest, archives=archives)
    finally:
        p.close()


def pbs_test(job, secret, keyfile, run=subprocess.run):
    p = PBS(job['target'], secret, keyfile, run)
    try:
        out = p.cmd(['list', '--output-format', 'json'], timeout=120)
        try:
            groups = json.loads(out or '[]')
        except ValueError:
            groups = []
        say('Connected to %s on %s (%d backup groups there)' % (job['target']['datastore'], job['target']['server'], len(groups)))
        return dict(ok=True)
    finally:
        p.close()


# ---------------------------------------------------------------------------------------------- entry point
OPS = {('s3', 'backup'): s3_backup, ('s3', 'restore'): s3_restore, ('s3', 'test'): s3_test,
       ('pbs', 'backup'): pbs_backup, ('pbs', 'restore'): pbs_restore, ('pbs', 'test'): pbs_test}


def main(spec_b64, env=os.environ):
    started = time.time()
    try:
        job = json.loads(base64.b64decode(spec_b64))
        need(isinstance(job, dict) and job.get('v') == 1, 'The job from the server is not valid')
        need(os.geteuid() == 0, 'File backup runs as root')
        need(os.path.exists(OPENSSL) or job['target']['kind'] == 'pbs', 'openssl is not installed on this device')
        fn = OPS.get((job['target']['kind'], job['op']))
        need(fn, 'Unknown operation')
        secret = env.get(job['secret_env'], ''); key = env.get(job['key_env'], '')
        need(secret, 'The storage secret from the vault is empty')
        out = fn(job, secret, key)
        out.update(ok=True, seconds=round(time.time() - started))
        code = 0
    except Fail as e:
        out = dict(ok=False, error=str(e)[:500], seconds=round(time.time() - started)); code = 2
    except Exception as e:
        out = dict(ok=False, error='%s: %s' % (type(e).__name__, str(e)[:300]), seconds=round(time.time() - started)); code = 3
    if not out['ok']:
        say('Failed: ' + out['error'])
    print('HXFB-RESULT ' + json.dumps(out, separators=(',', ':')), flush=True)
    return code


if __name__ == '__main__':
    sys.exit(main(os.environ.get('HXFB_JOB', '')))
