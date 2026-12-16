"""Read-only browser session validation, independent of agent transport."""
import hashlib,json,pathlib,re,time
from http.cookies import SimpleCookie
STATE=pathlib.Path('/var/lib/hyperx-rmm/identity/sessions.json')
COOKIE='__Host-hxops'
TOKEN=re.compile(r'[A-Za-z0-9_-]{43}\Z')
USER=re.compile(r'[a-z][a-z0-9_.-]{1,31}\Z')
ROLES=('admin','viewer') # admin: everything; viewer: Read-only (sessions from before roles are admin)
def token(headers):
    try:
        raw=headers.get('Cookie','')
        if len(raw)>8192 or raw.count(COOKIE+'=')!=1:return None
        c=SimpleCookie();c.load(raw);v=c[COOKIE].value
        return v if TOKEN.fullmatch(v) else None
    except Exception:return None
def identity(headers):
    t=token(headers)
    if not t:return None
    try:
        with STATE.open('rb') as f:raw=f.read(1024*1024+1)
        if len(raw)>1024*1024:return None
        s=json.loads(raw).get(hashlib.sha256(t.encode()).hexdigest())
        if not isinstance(s,dict) or type(s.get('expires')) not in (float,int) or not time.time()<s['expires'] or not USER.fullmatch(s.get('user','')) or s.get('role','admin') not in ROLES:return None
        return s
    except (OSError,ValueError,TypeError,AttributeError):return None
def read_only(s):
    """True for a Read-only session: it may look at every page but change nothing."""
    return not isinstance(s,dict) or s.get('role','admin')!='admin'
