"""A small in-memory S3 service for tests: path-style requests, Signature V4 checked against the one secret it knows,
plain PUT/GET/DELETE, ListObjectsV2 and multipart uploads. Serves on 127.0.0.1 over plain HTTP."""
import hashlib, hmac, http.server, re, threading, urllib.parse


class S3Fake:
    def __init__(self, access='AKTEST', secret='s3cr3t/key+value', region='us-east-1', bucket='backups'):
        self.access, self.secret, self.region, self.bucket = access, secret, region, bucket
        self.objects = {}; self.uploads = {}; self.log = []; self.fail_next = []
        fake = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self): fake.handle(self, 'GET')
            def do_PUT(self): fake.handle(self, 'PUT')
            def do_POST(self): fake.handle(self, 'POST')
            def do_DELETE(self): fake.handle(self, 'DELETE')

        self.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
        self.endpoint = 'http://127.0.0.1:%d' % self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown(); self.httpd.server_close()

    def target(self, prefix='hx/'):
        return {'kind': 's3', 'endpoint': self.endpoint, 'region': self.region, 'bucket': self.bucket, 'prefix': prefix,
                'access_key': self.access}

    def check(self, h, method, body):
        auth = h.headers.get('Authorization', '')
        m = re.fullmatch(r'AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/s3/aws4_request,SignedHeaders=([^,]+),Signature=([0-9a-f]{64})', auth)
        if not m or m[1] != self.access or m[3] != self.region:
            return 'InvalidAccessKeyId'
        payload = h.headers.get('x-amz-content-sha256', '')
        if payload != hashlib.sha256(body).hexdigest():
            return 'XAmzContentSHA256Mismatch'
        u = urllib.parse.urlsplit(h.path)
        q = urllib.parse.parse_qsl(u.query, keep_blank_values=True)
        cq = '&'.join('%s=%s' % (urllib.parse.quote(k, safe='-_.~'), urllib.parse.quote(v, safe='-_.~')) for k, v in sorted(q))
        names = m[4].split(';')
        canonical = '\n'.join([method, u.path, cq, ''.join('%s:%s\n' % (n, h.headers.get(n, '').strip()) for n in names), m[4], payload])
        amz = h.headers.get('x-amz-date', '')
        scope = '%s/%s/s3/aws4_request' % (m[2], self.region)
        to_sign = '\n'.join(['AWS4-HMAC-SHA256', amz, scope, hashlib.sha256(canonical.encode()).hexdigest()])
        k = ('AWS4' + self.secret).encode()
        for part in (m[2], self.region, 's3', 'aws4_request'):
            k = hmac.new(k, part.encode(), hashlib.sha256).digest()
        if hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest() != m[5]:
            return 'SignatureDoesNotMatch'
        return None

    def reply(self, h, status, body=b'', headers=None):
        h.send_response(status)
        for k, v in (headers or {}).items():
            h.send_header(k, v)
        h.send_header('Content-Length', str(len(body))); h.end_headers(); h.wfile.write(body)

    def error(self, h, status, code):
        self.reply(h, status, ('<?xml version="1.0"?><Error><Code>%s</Code><Message>%s</Message></Error>' % (code, code)).encode())

    def handle(self, h, method):
        n = int(h.headers.get('Content-Length') or 0)
        body = h.rfile.read(n) if n else b''
        u = urllib.parse.urlsplit(h.path); q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
        path = urllib.parse.unquote(u.path)
        self.log.append((method, path, dict(q), len(body)))
        if self.fail_next:
            status = self.fail_next.pop(0); self.error(h, status, 'InternalError'); return
        why = self.check(h, method, body)
        if why:
            self.error(h, 403, why); return
        if not path.startswith('/' + self.bucket):
            self.error(h, 404, 'NoSuchBucket'); return
        key = path[len(self.bucket) + 2:]
        if method == 'GET' and not key:
            prefix = q.get('prefix', '')
            items = ''.join('<Contents><Key>%s</Key><Size>%d</Size></Contents>' % (k, len(v)) for k, v in sorted(self.objects.items()) if k.startswith(prefix))
            self.reply(h, 200, ('<?xml version="1.0"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">%s'
                                '<IsTruncated>false</IsTruncated></ListBucketResult>' % items).encode()); return
        if method == 'POST' and 'uploads' in q:
            uid = 'up%d+x/y=' % (len(self.uploads) + 1); self.uploads[uid] = {'key': key, 'parts': {}}
            self.reply(h, 200, ('<InitiateMultipartUploadResult><UploadId>%s</UploadId></InitiateMultipartUploadResult>' % uid).encode()); return
        if method == 'PUT' and 'uploadId' in q:
            up = self.uploads.get(q['uploadId'])
            if not up:
                self.error(h, 404, 'NoSuchUpload'); return
            etag = '"%s"' % hashlib.md5(body).hexdigest(); up['parts'][int(q['partNumber'])] = (etag, body)
            self.reply(h, 200, headers={'ETag': etag}); return
        if method == 'POST' and 'uploadId' in q:
            up = self.uploads.pop(q['uploadId'], None)
            if not up:
                self.error(h, 404, 'NoSuchUpload'); return
            listed = re.findall(r'<PartNumber>(\d+)</PartNumber><ETag>([^<]+)</ETag>', body.decode())
            parts = up['parts']
            if [int(x) for x, _ in listed] != sorted(parts) or any(parts[int(x)][0] != e.replace('&quot;', '"') for x, e in listed):
                self.error(h, 400, 'InvalidPart'); return
            self.objects[up['key']] = b''.join(parts[i][1] for i in sorted(parts))
            self.reply(h, 200, b'<CompleteMultipartUploadResult/>'); return
        if method == 'DELETE' and 'uploadId' in q:
            self.uploads.pop(q['uploadId'], None); self.reply(h, 204); return
        if method == 'PUT':
            self.objects[key] = body; self.reply(h, 200, headers={'ETag': '"x"'}); return
        if method == 'GET':
            if key not in self.objects:
                self.error(h, 404, 'NoSuchKey'); return
            data = self.objects[key]
            m = re.fullmatch(r'bytes=(\d+)-(\d+)', h.headers.get('Range', ''))
            if m:
                a, b = int(m[1]), int(m[2])
                if a >= len(data):
                    self.error(h, 416, 'InvalidRange'); return
                self.reply(h, 206, data[a:b + 1]); return
            self.reply(h, 200, data); return
        if method == 'DELETE':
            self.objects.pop(key, None); self.reply(h, 204); return
        self.error(h, 400, 'NotImplemented')
