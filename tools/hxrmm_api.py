#!/usr/bin/env python3
"""A small read-only client for the HyperX RMM REST API (docs/API.md), standard library only.

    export HXRMM_URL=https://ops.example.com HXRMM_TOKEN=hxr_...
    python3 hxrmm_api.py devices                     every device (all pages), as JSON lines
    python3 hxrmm_api.py devices FS01                one device
    python3 hxrmm_api.py alerts --level critical     any list endpoint, with its filters as --name value
    python3 hxrmm_api.py vulnerabilities --host FS01

As a module:

    import hxrmm_api
    api = hxrmm_api.Client('https://ops.example.com', 'hxr_...')
    for d in api.each('devices'): print(d['name'], d['online'])

It only reads. Asking for an action (POST /api/v1/requests) is left to your own code on purpose: such a request waits
for a person's approval in HyperX RMM anyway.
"""
import json, os, ssl, sys, urllib.error, urllib.parse, urllib.request

LISTS = ('devices', 'requests')   # answered as {"total", "offset", "limit", "items"}


class Error(Exception):
    pass


class Client:
    def __init__(self, url, token, timeout=30, context=None):
        u = urllib.parse.urlsplit(url)
        if u.scheme != 'https' or not u.hostname:
            raise Error('The server address must start with https://')
        self.base = url.rstrip('/') + '/api/v1/'
        self.token, self.timeout, self.context = token, timeout, context or ssl.create_default_context()

    def get(self, path, **params):
        q = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        req = urllib.request.Request(self.base + path.lstrip('/') + ('?' + q if q else ''),
                                     headers={'Authorization': 'Bearer ' + self.token, 'Accept': 'application/json',
                                              'User-Agent': 'hxrmm_api/1.0'})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.context) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            try:
                why = json.load(e).get('error')
            except ValueError:
                why = None
            raise Error('%s: HTTP %d %s' % (path, e.code, why or e.reason)) from None

    def each(self, path, page=500, **params):
        """Every item of a list endpoint, page by page."""
        offset = 0
        while True:
            d = self.get(path, limit=page, offset=offset, **params)
            items = d.get('items', [])
            yield from items
            offset += len(items)
            if not items or offset >= d.get('total', 0):
                return


def main(argv):
    if not argv or argv[0] in ('-h', '--help'):
        print(__doc__); return 0
    url, token = os.environ.get('HXRMM_URL'), os.environ.get('HXRMM_TOKEN')
    if not url or not token:
        print('Set HXRMM_URL and HXRMM_TOKEN', file=sys.stderr); return 2
    path, rest = argv[0], argv[1:]
    params = {}
    while rest and rest[0].startswith('--') and len(rest) > 1:
        params[rest[0][2:]] = rest[1]; rest = rest[2:]
    if rest:
        path = path + '/' + '/'.join(urllib.parse.quote(x, safe='') for x in rest)
    api = Client(url, token)
    try:
        if path in LISTS:
            for item in api.each(path, **params):
                print(json.dumps(item))
        else:
            print(json.dumps(api.get(path, **params), indent=1))
    except Error as e:
        print(e, file=sys.stderr); return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
