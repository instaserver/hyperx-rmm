"""Optional copy targets for HX RMM self-backups: S3 (any S3-compatible storage), Synology, Proxmox Backup Server.

Each archive is already encrypted with the backup key (hxbackup), so a target only ever stores ciphertext. Every
target keeps its newest `keep` archives (default: the local number) and removes older HX RMM archives it made.

  s3        Amazon S3 or an S3-compatible service (MinIO, Wasabi, Backblaze B2, Synology C2, ...). Signature V4,
            one PUT per archive (up to 5 GB). The access key needs PutObject, ListBucket and DeleteObject on the prefix.
  synology  A shared folder on a Synology NAS through DSM File Station. Use a dedicated DSM account without
            two-factor sign-in that may use File Station and write only to that folder.
  pbs       Proxmox Backup Server, with proxmox-backup-client (from Proxmox's pbs-client repository) and an API token
            with the DatastoreBackup role. Each archive is one host backup "host/<backup id>".

Settings live in /etc/hxrmm/backup/backup.json under "targets" (root, 0600). Secrets never leave that file.
"""
import datetime, hashlib, hmac, http.client, json, os, pathlib, re, shutil, subprocess, tempfile, time, urllib.parse
import xml.etree.ElementTree as ET
import hxhttp
from hxhttp import Problem, need

KINDS = ('s3', 'synology', 'pbs')
LABELS = {'s3': 'S3 storage', 'synology': 'Synology', 'pbs': 'Proxmox Backup Server'}
ARCHIVE = re.compile(r'(?:hyperx-rmm|hxrmm)-\d{8}-\d{6}\.hxbak\Z')
def stamp(name):
    """Sort key for self-backup archives: the time in the name (hyperx-rmm-... from 1.x and hxrmm-... sort together)."""
    m = re.search(r'(\d{8}-\d{6})\.hxbak\Z', str(name))
    return m.group(1) if m else str(name)

# (field, label, secret)
FIELDS = {
    's3': (('endpoint', 'Endpoint (blank for Amazon S3), e.g. https://s3.example.com', False),
           ('region', 'Region, e.g. us-east-1', False), ('bucket', 'Bucket', False),
           ('prefix', 'Folder inside the bucket, e.g. hyperx-rmm/', False),
           ('access_key', 'Access key ID', False), ('secret_key', 'Secret access key', True),
           ('keep', 'Backups to keep there (blank: same as on the server)', False)),
    'synology': (('url', 'DSM address, e.g. https://nas01.example.com:5001', False), ('username', 'DSM user', False),
                 ('password', 'Password', True), ('folder', 'Folder, e.g. /backup/hyperx-rmm', False),
                 ('keep', 'Backups to keep there (blank: same as on the server)', False)),
    'pbs': (('server', 'Server, e.g. pbs.example.com', False), ('port', 'Port (blank: 8007)', False),
            ('datastore', 'Datastore', False), ('namespace', 'Namespace (blank: root)', False),
            ('auth_id', 'API token ID, e.g. backup@pbs!hyperx-rmm', False), ('secret', 'API token secret', True),
            ('fingerprint', 'Server certificate fingerprint (blank if publicly trusted)', False),
            ('backup_id', 'Backup ID (blank: hyperx-rmm)', False),
            ('keep', 'Backups to keep there (blank: same as on the server)', False)),
}
SECRETS = {k: tuple(f for f, _, s in v if s) for k, v in FIELDS.items()}
# The fields each target's secret is bound to (HX SECURITY REVIEW 1.2.0).
BOUND = {'s3': ('endpoint', 'access_key'), 'synology': ('url', 'username'), 'pbs': ('server', 'port', 'auth_id')}
PBS_CLIENT = os.environ.get('HX_PBS_CLIENT', '/usr/bin/proxmox-backup-client')


class CertificateProblem(Problem):
    """The server's certificate is not publicly trusted; .certificate describes it so an administrator can trust it."""
    def __init__(self, msg, certificate):
        super().__init__(msg, certificate=certificate); self.certificate = certificate


def friendly(e):
    if isinstance(e, Problem):
        return str(e)
    if isinstance(e, subprocess.TimeoutExpired):
        return 'timed out'
    if isinstance(e, OSError):
        return hxhttp.friendly(e)
    return type(e).__name__ + (f': {e}' if str(e) else '')


def _keep(v):
    if v in (None, ''):
        return None
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise Problem('Backups to keep must be a number')
    need(1 <= n <= 365, 'Keep between 1 and 365 backups')
    return n


def _text(v, label, pattern=None, required=True, limit=200):
    v = '' if v is None else str(v).strip()
    if not v:
        need(not required, label + ' is required')
        return ''
    need(len(v) <= limit and not any(ord(c) < 32 for c in v), label + ' is not valid')
    if pattern:
        need(re.fullmatch(pattern, v) is not None, label + ' is not valid')
    return v


def public(kind, t):
    """What the page and the status file may show: no passwords, keys or tokens."""
    t = t if isinstance(t, dict) else {}
    if kind == 's3':
        where = f'{t.get("bucket", "")}/{t.get("prefix", "")}'.rstrip('/') + (f' at {t["endpoint"]}' if t.get('endpoint') else ' (Amazon S3)')
        fields = {k: t.get(k, '') for k in ('endpoint', 'region', 'bucket', 'prefix', 'access_key')}
    elif kind == 'synology':
        where = f'{t.get("folder", "")} on {t.get("url", "")}'
        fields = {k: t.get(k, '') for k in ('url', 'username', 'folder')}
    else:
        where = f'{t.get("datastore", "")} on {t.get("server", "")}' + (f' (namespace {t["namespace"]})' if t.get('namespace') else '')
        fields = {k: t.get(k, '') for k in ('server', 'port', 'datastore', 'namespace', 'auth_id', 'fingerprint', 'backup_id')}
    return dict(fields, kind=kind, label=LABELS[kind], where=where, keep=t.get('keep'), pinned=bool(t.get('pin')),
                enabled=t.get('enabled') is not False)


def validate(kind, d, old=None):
    """Clean a target's settings; a blank secret keeps the stored one."""
    need(kind in KINDS, 'Unknown target')
    old = old if isinstance(old, dict) else {}
    d = d if isinstance(d, dict) else {}
    out = {'keep': _keep(d.get('keep'))}
    pin = d.get('pin', old.get('pin'))
    if kind == 's3':
        ep = _text(d.get('endpoint'), 'Endpoint', required=False)
        out['endpoint'] = hxhttp.clean_url(ep, 'https://s3.example.com', schemes=('https',)) if ep else ''
        out['region'] = _text(d.get('region'), 'Region', r'[a-z0-9-]{2,40}', required=False) or 'us-east-1'
        out['bucket'] = _text(d.get('bucket'), 'Bucket', r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]')
        prefix = _text(d.get('prefix'), 'Folder', r'[A-Za-z0-9!_.*()/-]{0,200}', required=False).strip('/')
        out['prefix'] = prefix + '/' if prefix else ''
        out['access_key'] = _text(d.get('access_key'), 'Access key ID', r'[A-Za-z0-9+/=_.-]{3,128}')
    elif kind == 'synology':
        out['url'] = hxhttp.clean_url(_text(d.get('url'), 'DSM address'), 'https://nas01.example.com:5001')
        out['username'] = _text(d.get('username'), 'DSM user', r'[^\s/\\:*?"<>|]{1,64}')
        folder = _text(d.get('folder'), 'Folder', r'/[^\\:*?"<>|]{1,200}')
        need('..' not in folder.split('/'), 'Folder is not valid')
        out['folder'] = folder.rstrip('/')
        need(out['folder'].count('/') >= 1 and len(out['folder']) > 1, 'Folder must be a shared folder path such as /backup/hyperx-rmm')
    else:
        out['server'] = _text(d.get('server'), 'Server', r'[A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:]+\]')
        port = _text(d.get('port'), 'Port', r'\d{1,5}', required=False)
        out['port'] = int(port) if port else 8007
        need(1 <= out['port'] <= 65535, 'Port is not valid')
        out['datastore'] = _text(d.get('datastore'), 'Datastore', r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}')
        out['namespace'] = _text(d.get('namespace'), 'Namespace', r'[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+){0,7}', required=False)
        out['auth_id'] = _text(d.get('auth_id'), 'API token ID', r'[^\s@:!]{1,64}@[A-Za-z0-9_.-]{1,32}![A-Za-z0-9_.-]{1,64}')
        fp = _text(d.get('fingerprint'), 'Fingerprint', r'([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{64}', required=False)
        out['fingerprint'] = ':'.join(re.findall('..', fp.replace(':', '').lower())) if fp else ''
        out['backup_id'] = _text(d.get('backup_id'), 'Backup ID', r'[A-Za-z0-9_.-]{1,64}', required=False) or 'hyperx-rmm'
        pin = None
    # HX SECURITY REVIEW 1.2.0: a stored secret is kept only while it goes to the same server as the same account;
    # pointing the target somewhere else needs the secret again.
    same = all(str(out.get(f) or '').lower() == str(old.get(f) or '').lower() for f in BOUND[kind])
    for s in SECRETS[kind]:
        out[s] = d.get(s) if isinstance(d.get(s), str) and d.get(s) else old.get(s, '') if same else ''
        need(out[s] and len(out[s]) <= 512, LABELS[kind] + ': the ' + s.replace('_', ' ') + ' is required' + ('' if same or not old.get(s) else ' again, because the address or account changed'))
    if pin:
        need(re.fullmatch(r'[0-9a-f]{64}', str(pin)) is not None, 'Invalid certificate fingerprint')
        out['pin'] = pin
    out['enabled'] = d.get('enabled', old.get('enabled', True)) is not False
    return out


def check(kind, d, old=None):
    """Validate and test before saving (the wizard's Save). Returns the settings to store."""
    t = validate(kind, d, old)
    test(kind, t)
    return t


def test(kind, t):
    return {'s3': lambda: S3(t).test(), 'synology': lambda: Synology(t).test(), 'pbs': lambda: PBS(t).test()}[kind]()


def copy(kind, t, path, keep):
    keep = t.get('keep') or keep
    return {'s3': lambda: S3(t).copy(path, keep), 'synology': lambda: Synology(t).copy(path, keep),
            'pbs': lambda: PBS(t).copy(path, keep)}[kind]()


def _connect(base, pin, label, timeout):
    """HTTPS connection with hxhttp's rules; an untrusted certificate becomes a CertificateProblem."""
    client = hxhttp.Client(base, pin, label, timeout)
    try:
        return client._connect(timeout)
    except Problem as e:
        if e.detail.get('certificate') and not e.detail.get('changed'):
            raise CertificateProblem(str(e), e.detail['certificate'])
        raise


# ---------------------------------------------------------------------------------------------- S3
def _quote(s, safe='-_.~'):
    return urllib.parse.quote(s, safe=safe)


class S3:
    """Signature Version 4 client for the few calls a backup needs."""
    def __init__(self, t, now=None):
        self.t = t; self.now = now
        self.region = t.get('region') or 'us-east-1'
        self.bucket = t['bucket']; self.prefix = t.get('prefix', '')
        ep = t.get('endpoint') or f'https://s3.{self.region}.amazonaws.com'
        u = urllib.parse.urlsplit(ep)
        # Amazon: virtual-hosted style (bucket.s3.region.amazonaws.com). Others: path style (endpoint/bucket/key).
        self.virtual = not t.get('endpoint') and '.' not in self.bucket
        self.host = f'{self.bucket}.{u.netloc}' if self.virtual else u.netloc
        self.base = f'https://{self.host}'

    def path(self, key=''):
        k = _quote(key, safe='/-_.~')
        return ('/' + k) if self.virtual else (f'/{self.bucket}/{k}' if key else f'/{self.bucket}')

    def sign(self, method, path, query, payload_hash, amz_date):
        cq = '&'.join(f'{_quote(k)}={_quote(v)}' for k, v in sorted(query.items()))
        headers = {'host': self.host, 'x-amz-content-sha256': payload_hash, 'x-amz-date': amz_date}
        signed = ';'.join(sorted(headers))
        canonical = '\n'.join([method, path, cq, ''.join(f'{k}:{headers[k]}\n' for k in sorted(headers)), signed, payload_hash])
        date = amz_date[:8]; scope = f'{date}/{self.region}/s3/aws4_request'
        to_sign = '\n'.join(['AWS4-HMAC-SHA256', amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
        k = ('AWS4' + self.t['secret_key']).encode()
        for part in (date, self.region, 's3', 'aws4_request'):
            k = hmac.new(k, part.encode(), hashlib.sha256).digest()
        sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
        return (f'AWS4-HMAC-SHA256 Credential={self.t["access_key"]}/{scope},SignedHeaders={signed},Signature={sig}',
                headers, cq)

    def call(self, method, key='', query=None, body=None, length=0, timeout=60):
        query = query or {}
        amz_date = datetime.datetime.fromtimestamp(self.now or time.time(), datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        payload = 'UNSIGNED-PAYLOAD' if body is not None else hashlib.sha256(b'').hexdigest()
        path = self.path(key)
        auth, headers, cq = self.sign(method, path, query, payload, amz_date)
        c = _connect(self.base, self.t.get('pin'), 'The S3 service', timeout)
        try:
            h = {'Host': self.host, 'X-Amz-Date': amz_date, 'X-Amz-Content-Sha256': payload, 'Authorization': auth,
                 'User-Agent': 'HX-RMM'}
            if body is not None:
                h['Content-Length'] = str(length); h['Content-Type'] = 'application/octet-stream'
            c.request(method, path + ('?' + cq if cq else ''), body=body, headers=h)
            r = c.getresponse(); raw = r.read(8 * 1024 * 1024)
        except (OSError, http.client.HTTPException) as e:
            raise Problem(f'The S3 service did not answer ({hxhttp.friendly(e)})')
        finally:
            c.close()
        if not 200 <= r.status < 300:
            code = msg = ''
            try:
                x = ET.fromstring(raw); code = x.findtext('Code') or ''; msg = x.findtext('Message') or ''
            except ET.ParseError:
                pass
            hint = {'AccessDenied': ' The access key may not write, list or delete in this bucket.',
                    'NoSuchBucket': ' Check the bucket name and region.', 'SignatureDoesNotMatch': ' Check the secret key.',
                    'InvalidAccessKeyId': ' Check the access key ID.', 'AuthorizationHeaderMalformed': ' Check the region.',
                    'PermanentRedirect': ' The bucket is in another region.'}.get(code, '')
            raise Problem(f'S3 {method} failed: HTTP {r.status} {code} {msg[:150]}'.strip() + hint)
        return raw

    def list(self):
        """Our archives under the prefix: [(key, size)], oldest first (names sort by time)."""
        out = []
        for start in ('hyperx-rmm-', 'hxrmm-'):   # archives from HyperX RMM 1.x and from HX RMM 2.0
            token = None
            for _ in range(100):
                q = {'list-type': '2', 'prefix': self.prefix + start, 'max-keys': '1000'}
                if token:
                    q['continuation-token'] = token
                x = ET.fromstring(self.call('GET', query=q))
                ns = {'s': x.tag[1:].split('}')[0]} if x.tag.startswith('{') else {}
                p = 's:' if ns else ''
                for c in x.findall(f'{p}Contents', ns):
                    k = c.findtext(f'{p}Key', '', ns)
                    if ARCHIVE.fullmatch(k[len(self.prefix):]):
                        out.append((k, int(c.findtext(f'{p}Size', '0', ns) or 0)))
                if (x.findtext(f'{p}IsTruncated', 'false', ns) or '').lower() != 'true':
                    break
                token = x.findtext(f'{p}NextContinuationToken', None, ns)
        return sorted(out, key=lambda r: stamp(r[0]))

    def test(self):
        probe = self.prefix + '.hxrmm-write-test'
        self.call('PUT', probe, body=b'HX RMM write test\n', length=22)
        found = self.list()
        self.call('DELETE', probe)
        return f'Connected to {self.bucket}: writing, listing and deleting work ({len(found)} HX RMM backups there).'

    def copy(self, path, keep):
        name = os.path.basename(path); size = os.path.getsize(path)
        need(size < 5 * 1024 ** 3, 'Archives over 5 GB cannot be sent in one S3 upload')
        with open(path, 'rb') as f:
            self.call('PUT', self.prefix + name, body=f, length=size, timeout=600)
        have = self.list()
        need(any(k == self.prefix + name and s == size for k, s in have), 'The upload did not appear in the bucket listing')
        removed = 0
        for k, _ in have[:-keep] if len(have) > keep else []:
            if k != self.prefix + name:
                self.call('DELETE', k); removed += 1
        return f'{name} uploaded to {self.bucket}' + (f'; {removed} older removed' if removed else '')


# ---------------------------------------------------------------------------------------------- Synology
class Synology:
    APIS = 'SYNO.API.Auth,SYNO.Core.System,SYNO.FileStation.Upload,SYNO.FileStation.List,SYNO.FileStation.Delete,SYNO.FileStation.CreateFolder'

    def __init__(self, t):
        import hxsynology
        self.t = t
        self.dsm = hxsynology.DSM(t['url'], t['username'], t['password'], pin=t.get('pin'), timeout=60)

    def session(self):
        try:
            _connect(self.dsm.url, self.t.get('pin'), 'DSM', 15).close()
        except CertificateProblem:
            raise
        return self.dsm.session()

    def _apis(self):
        q = urllib.parse.urlencode(dict(api='SYNO.API.Info', version=1, method='query', query=self.APIS))
        d = self.dsm.http.json('/webapi/query.cgi?' + q)
        need(isinstance(d, dict) and isinstance(d.get('data'), dict), 'DSM did not list its APIs')
        for api in ('SYNO.FileStation.Upload', 'SYNO.FileStation.List', 'SYNO.FileStation.Delete', 'SYNO.FileStation.CreateFolder'):
            need(api in d['data'], 'This DSM does not offer File Station ' + api.rsplit('.', 1)[1] + '. Is File Station enabled?')
        self.dsm.info.update(d['data'])

    def _ensure_folder(self):
        parent, _, leaf = self.t['folder'].rpartition('/')
        if not parent:
            return                                     # the shared folder itself
        try:     # an existing folder is fine; a real problem shows in the upload that follows
            self.dsm._post('SYNO.FileStation.CreateFolder', 'create', dict(folder_path=json.dumps([parent]), name=json.dumps([leaf]),
                                                                           force_parent='true'), version=2)
        except Problem:
            pass

    def _list(self):
        d = self.dsm._post('SYNO.FileStation.List', 'list', dict(folder_path=self.t['folder'], additional=json.dumps(['size']),
                                                                 limit=5000), version=2)
        rows = [(f.get('name', ''), int((f.get('additional') or {}).get('size') or 0)) for f in d.get('files') or []
                if isinstance(f, dict) and not f.get('isdir')]
        return sorted((r for r in rows if ARCHIVE.fullmatch(r[0])), key=lambda r: stamp(r[0]))

    def _delete(self, names):
        if names:
            self.dsm._post('SYNO.FileStation.Delete', 'delete', dict(path=json.dumps([self.t['folder'] + '/' + n for n in names]),
                                                                     recursive='false'), version=2)

    def _upload(self, name, f, size):
        info = self.dsm.info['SYNO.FileStation.Upload']; cgi = info.get('path', 'entry.cgi')
        need(re.fullmatch(r'[A-Za-z0-9_.-]+\.cgi', cgi) is not None, 'Unexpected DSM API path')
        boundary = 'HyperXRMM' + os.urandom(12).hex()
        fields = dict(api='SYNO.FileStation.Upload', version='2', method='upload', path=self.t['folder'],
                      create_parents='true', overwrite='true')
        head = b''.join(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode() for k, v in fields.items())
        head += (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
                 f'Content-Type: application/octet-stream\r\n\r\n').encode()
        tail = f'\r\n--{boundary}--\r\n'.encode()

        def body():
            yield head
            for chunk in iter(lambda: f.read(1 << 20), b''):
                yield chunk
            yield tail
        c = _connect(self.dsm.url, self.t.get('pin'), 'DSM', 600)
        try:
            c.request('POST', f'/webapi/{cgi}?_sid={urllib.parse.quote(self.dsm.sid)}', body=body(),
                      headers={'Content-Type': f'multipart/form-data; boundary={boundary}', 'User-Agent': 'HX-RMM',
                               'Content-Length': str(len(head) + size + len(tail))})
            r = c.getresponse(); raw = r.read(1 << 20)
        except (OSError, http.client.HTTPException) as e:
            raise Problem(f'DSM did not accept the upload ({hxhttp.friendly(e)})')
        finally:
            c.close()
        try:
            d = json.loads(raw)
        except ValueError:
            raise Problem(f'DSM answered the upload with HTTP {r.status}')
        if not (isinstance(d, dict) and d.get('success') is True):
            code = (d.get('error') or {}).get('code') if isinstance(d, dict) and isinstance(d.get('error'), dict) else None
            raise Problem({407: 'DSM: this account may not write to the folder.', 408: 'DSM: the folder does not exist.',
                           414: 'DSM: a file with this name exists and could not be replaced.',
                           416: 'DSM: the volume is full.'}.get(code, f'DSM refused the upload (error {code})'))

    def test(self):
        with self.session():
            self._apis(); self._ensure_folder()
            import io
            data = b'HX RMM write test\n'
            self._upload('.hxrmm-write-test', io.BytesIO(data), len(data))
            found = self._list()
            self.dsm._post('SYNO.FileStation.Delete', 'delete', dict(path=json.dumps([self.t['folder'] + '/.hxrmm-write-test'])), version=2)
        return f'Connected to {self.t["url"]}: writing to {self.t["folder"]} works ({len(found)} HX RMM backups there).'

    def copy(self, path, keep):
        name = os.path.basename(path); size = os.path.getsize(path)
        with self.session():
            self._apis(); self._ensure_folder()
            with open(path, 'rb') as f:
                self._upload(name, f, size)
            have = self._list()
            need(any(n == name and s == size for n, s in have), 'The upload did not appear in the folder listing')
            old = [n for n, _ in have[:-keep]] if len(have) > keep else []
            self._delete([n for n in old if n != name])
        return f'{name} uploaded to {self.t["folder"]}' + (f'; {len(old)} older removed' if old else '')


# ---------------------------------------------------------------------------------------------- Proxmox Backup Server
class PBS:
    def __init__(self, t, run=None):
        self.t = t; self.run = run or subprocess.run

    def repository(self):
        return f'{self.t["auth_id"]}@{self.t["server"]}:{self.t["port"]}:{self.t["datastore"]}'

    def cmd(self, *args, timeout=120):
        need(os.path.exists(PBS_CLIENT), 'proxmox-backup-client is not installed on this server. Install it from Proxmox\'s '
                                         'pbs-client repository (see docs/BACKUP.md), then try again.')
        # The backup unit sees a read-only file system outside the HX RMM folders: the client's home is ours.
        home = pathlib.Path(os.environ.get('HX_BACKUP_STATE', '/var/lib/hxrmm/self-backup')) / 'pbs-client'
        home.mkdir(mode=0o700, parents=True, exist_ok=True)
        env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': str(home), 'PBS_REPOSITORY': self.repository(),
               'PBS_PASSWORD': self.t['secret'], 'LANG': 'C.UTF-8'}
        if self.t.get('fingerprint'):
            env['PBS_FINGERPRINT'] = self.t['fingerprint']
        ns = ['--ns', self.t['namespace']] if self.t.get('namespace') else []
        r = self.run([PBS_CLIENT, *args, *ns], env=env, capture_output=True, text=True, timeout=timeout)
        if r.returncode:
            err = (r.stderr or r.stdout or '').strip().splitlines()
            msg = err[-1][:300] if err else f'exit {r.returncode}'
            if 'fingerprint' in msg.lower():
                msg += '. Copy the fingerprint from the PBS dashboard (Show Fingerprint) into the settings.'
            raise Problem('Proxmox Backup Server: ' + msg)
        return r.stdout

    def test(self):
        out = self.cmd('list', '--output-format', 'json')
        try:
            groups = json.loads(out or '[]')
        except ValueError:
            groups = []
        mine = [g for g in groups if isinstance(g, dict) and g.get('backup-id') == self.t['backup_id']]
        return (f'Connected to {self.t["datastore"]} on {self.t["server"]}' +
                (f' ({mine[0].get("backup-count", 0)} HX RMM backups there).' if mine else '.'))

    def copy(self, path, keep):
        name = os.path.basename(path)
        with tempfile.TemporaryDirectory(prefix='.pbs-', dir=os.path.dirname(path)) as d:
            try:
                os.link(path, os.path.join(d, name))
            except OSError:
                shutil.copy2(path, os.path.join(d, name))
            self.cmd('backup', f'hyperx-rmm.pxar:{d}', '--backup-type', 'host', '--backup-id', self.t['backup_id'],
                     timeout=3 * 3600)
        self.cmd('prune', f'host/{self.t["backup_id"]}', '--keep-last', str(keep), '--quiet', '1')
        return f'{name} backed up to {self.t["datastore"]} as host/{self.t["backup_id"]}'
