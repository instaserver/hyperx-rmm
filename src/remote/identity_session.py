"""Read-only browser session validation, independent of agent transport."""
import hashlib,json,pathlib,re,time
from http.cookies import SimpleCookie
STATE=pathlib.Path('/var/lib/hyperx-rmm/identity/sessions.json')
COOKIE='__Host-hxops'
TOKEN=re.compile(r'[A-Za-z0-9_-]{43}\Z')
USER=re.compile(r'[a-z][a-z0-9_.-]{1,31}\Z')
ROLES=('admin','viewer','custom') # admin: everything; viewer: Read-only; custom: a role from Users > Roles (hxrbac). Sessions from before roles are admin
ROLE_ID=re.compile(r'c[0-9a-f]{8}\Z')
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
        if not isinstance(s,dict) or type(s.get('expires')) not in (float,int) or not time.time()<s['expires'] or not USER.fullmatch(s.get('user','')) or s.get('role','admin') not in ROLES or s.get('role')=='custom' and not ROLE_ID.fullmatch(str(s.get('role_id',''))):return None
        return s
    except (OSError,ValueError,TypeError,AttributeError):return None
def read_only(s):
    """True for a session that may change nothing (Read-only, or a custom role without permissions). Which changes a
    custom role may make is decided per request by hxrbac.gate()."""
    if not isinstance(s,dict):return True
    if s.get('role','admin')=='admin':return False
    if s.get('role')!='custom':return True
    try:
        import hxrbac
        return hxrbac.read_only(s)
    except Exception:return True
