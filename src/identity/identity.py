#!/usr/bin/env python3
"""Central Ops identity; administrators only, no unauthenticated enrollment."""
import asyncio,hashlib,hmac,html,ipaddress,json,logging,os,pathlib,re,secrets,tempfile,time,urllib.parse
from aiohttp import web
import identity_session as shared
import hx_totp # HX OPS SECURITY 3.1.0
import hx_webauthn as WA # HX PASSKEYS 1.0: passkeys as the second factor
import hxsettings as HXS
import hxtunnel # HX CLOUDFLARE TUNNEL 1.0: Cloudflare Access visitors, checked on every request
import hxdirectory as DIR, hxldap # HX RMM DIRECTORY 1.0.0: Active Directory and Entra ID sign-in, roles
import hxaudit # HX RMM AUDIT 1.0.0: tamper-evident audit log
import hxoidc as OIDC # HX RMM OIDC 1.0.0: generic OpenID Connect sign-in (authentik, Keycloak, Okta, Entra ID, ...)
import hxrbac, hxapprovals # HX RMM ROLES 1.0.0: custom roles, device scope, four-eyes approval
P=pathlib.Path('/var/lib/hxrmm/identity'); APP=pathlib.Path(__file__).resolve().parent
PRIVATE=pathlib.Path('/etc/hxrmm/identity/private-console.json'); HOST=HXS.OPS_HOST; ORIGIN=HXS.OPS_URL; PROXY=HXS.PROXY; PREFIX='/auth/'; TTL=8*3600
CODE_LIMIT=5; CODE_LOCK=15*60
STEPUP=5*60; FRESH=10*60 # HX RMM PUSH 1.0.0: a confirmed step-up lasts 5 minutes; a single sign-on account counts as confirmed for 10 minutes after signing in
MAX_USERS=500; MAX_LOCAL=64; MAX_PASSKEYS=10; PASSKEY_TTL=180; MAX_APPS=5; APP_TTL=600; SSO_COOKIE='__Host-hxsso'
CF=('CF-Connecting-IP','CF-Connecting-IPv6','CF-Ray','CF-Visitor','CF-Worker','True-Client-IP','CF-Access-Jwt-Assertion')
LOG=logging.getLogger('hxrmm-identity')
def audit(r,action,actor='',target='',result='ok',**detail):
    """HX RMM AUDIT 1.0.0: one record in the audit log (sign-ins, accounts, directory settings)."""
    hxaudit.record('identity',action,actor,r.headers.get('X-HX-Client','') if r is not None else '',target,result,detail)
def tried(name,known=()):
    """The name someone tried to sign in with: an existing account or a directory-style name (DOMAIN\\user, user@domain).
    Anything else is not kept, because a password typed into the wrong box must never reach the audit log."""
    ok=isinstance(name,str) and (name in known or re.fullmatch(r'[A-Za-z0-9._-]{1,64}[@\\][A-Za-z0-9._-]{1,64}',name))
    return name if ok else '(unknown account)'
def atomic(p,d,mode):
    fd,n=tempfile.mkstemp(dir=p.parent,prefix='.identity-')
    try:
        with os.fdopen(fd,'w') as f:json.dump(d,f);f.flush();os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
        os.replace(n,p);fd=os.open(p.parent,os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if os.path.exists(n):os.unlink(n)
def read(p):return json.loads(p.read_text())
def private(peer,h):
    if hxtunnel.edge_client(peer,h,PROXY,HOST):return True
    try:
        a=ipaddress.IPv4Address(h.get('X-HX-Client',''));b=ipaddress.IPv4Address(h.get('X-HX-Transport',''))
        return peer==PROXY and h.get('Host')==HOST and a==b and any(a in ipaddress.IPv4Network(n, strict=True) for n in read(PRIVATE)['admin_ipv4']) and HXS.admin_network(a) and not any(h.get(x) for x in CF)
    except (OSError,ValueError,KeyError,TypeError):return False
def hash_password(p,salt):return hashlib.pbkdf2_hmac('sha256',p.encode(),bytes.fromhex(salt),600000).hex()
def password_record(p):
    if not isinstance(p,str) or not 16<=len(p)<=256:raise ValueError('Password must contain 16–256 characters')
    salt=secrets.token_hex(32);return {'salt':salt,'hash':hash_password(p,salt),'enabled':True}
def verify(p,row):
    if not isinstance(p,str) or not 1<=len(p)<=256 or 'salt' not in row:return False
    return hmac.compare_digest(hash_password(p,row['salt']),row['hash']) and row.get('enabled') is True
def source(row):return row.get('source','local')
def role(row):
    """admin, viewer or a custom role id (HX RMM ROLES 1.0.0). A role that no longer exists is Read-only."""
    v=row.get('role','admin');return v if hxrbac.known(v) else 'viewer'
def session_role(v):return {'role':v} if v in hxrbac.BUILTIN else {'role':'custom','role_id':v}
def binding(row):return row.get('salt') if source(row)=='local' else source(row)+':'+row.get('external','')
def local_admins(u,skip=None):return sum(1 for n,v in u.items() if n!=skip and source(v)=='local' and v.get('enabled') is True and role(v)=='admin')
# HX ACCOUNT SECURITY 1.0: an account can keep several authenticator apps (a phone, a second phone, a password manager or a
# hardware TOTP token). The first is row['totp'], which also holds the recovery codes; the others are in row['totp_more'].
def authenticators(row):
    t=row.get('totp')
    return [t]+[x for x in row.get('totp_more') or [] if isinstance(x,dict)] if isinstance(t,dict) else []
def app_id(a):return a.get('id') or 'primary'
def match_any(row,code):
    """(authenticator, time step) for a current code from any of the account's apps, else (None, None). Each app refuses
    its own replayed codes."""
    for a in authenticators(row):
        step=hx_totp.match(a['secret'],code,a.get('last',-1))
        if step is not None:return a,step
    return None,None
def drop_second_factors(row):
    for k in ('totp','totp_more','passkeys'):row.pop(k,None)
def directory_name(u,info,src):
    """Account name for a directory user: the existing one for this person, else a free name from the directory."""
    for n,v in u.items():
        if source(v)==src and v.get('external')==info['external']:return n
    base=DIR.local_name(info['sam'])
    for n in (base,(base[:28]+'-'+src)[:32]):
        if n not in u and shared.USER.fullmatch(n):return n
    raise DIR.Denied('The account name %s is already used in HX RMM. Ask an administrator.'%base)
class Store:
    def __init__(self):self.lock=asyncio.Lock();self.fail_until=0;self.pending={};self.code_fail={};self.sso={};self.pk={}
    def users(self):return read(P/'users.json')
    def sessions(self):return {k:v for k,v in read(P/'sessions.json').items() if v['expires']>time.time()}
    def save_sessions(self,s):atomic(P/'sessions.json',s,0o640)
    def current(self,r):return shared.identity(r.headers)
    def require(self,r,admin=True):
        s=self.current(r)
        if not s:raise web.HTTPUnauthorized(text='Sign in to HX RMM')
        if admin and not hxrbac.is_admin(s):raise web.HTTPForbidden(text=hxrbac.ADMIN_ONLY if not shared.read_only(s) else 'Read-only access: ask an HX RMM administrator to make this change')
        return s['user']
    async def data(self,r):
        if r.content_type!='application/json':raise web.HTTPBadRequest(text='JSON required')
        try:d=await r.json()
        except Exception:raise web.HTTPBadRequest(text='Invalid JSON')
        if not isinstance(d,dict):raise web.HTTPBadRequest(text='Invalid request')
        return d
    # HX OPS SECURITY 3.1.0: two-step sign-in. Password first, then a code from the authenticator app.
    # No session exists until both factors pass, so Command, Update Center and Remote need no change.
    def issue(self,r,name,row):
        s=self.sessions();old=shared.token(r.headers)
        if old:s.pop(hashlib.sha256(old.encode()).hexdigest(),None)
        if len(s)>=128:raise web.HTTPTooManyRequests(text='Session limit reached')
        t=secrets.token_urlsafe(32);s[hashlib.sha256(t.encode()).hexdigest()]={'user':name,'expires':time.time()+TTL,'mfa':True,**session_role(role(row)),'source':source(row),'issued':time.time()};self.save_sessions(s);return t
    def revoke_external(self,src,external):
        for n,v in self.users().items():
            if external and source(v)==src and v.get('external')==external:self.revoke(n);LOG.info('Sessions ended user=%s reason=no longer in an HX RMM group',n);audit(None,'sessions.end','system',n,reason='no longer in an HX RMM group')
    def revoke(self,name):
        s=self.sessions();self.save_sessions({k:v for k,v in s.items() if v['user']!=name})
    async def directory_login(self,r,name,p):
        """HX RMM DIRECTORY 1.0.0: password checked by Active Directory; account kept in step with the directory."""
        cfg=DIR.load()['ad']
        if not cfg['enabled']:return None,None
        try:info=await asyncio.to_thread(DIR.ad_login,cfg,name,p)
        except DIR.BadCredentials:return None,None
        except DIR.Denied as e:
            self.fail_until=time.monotonic()+3;LOG.warning('Directory sign-in refused client=%s reason=%s',r.headers.get('X-HX-Client'),e);audit(r,'sign-in',name,result='refused',source='ad',reason=str(e))
            # Someone removed from every HX RMM group loses their open sessions as well.
            self.revoke_external('ad',getattr(e,'external',None));raise web.HTTPForbidden(text=str(e))
        except hxldap.Error as e:
            LOG.warning('Active Directory unavailable: %s',e);raise web.HTTPServiceUnavailable(text='Active Directory cannot be reached right now. Local accounts still work.')
        return self.upsert(info,'ad')
    def upsert(self,info,src):
        """Create or refresh a directory account (caller holds the lock or runs before the second factor)."""
        u=self.users();n=directory_name(u,info,src);row=u.get(n)
        if row is None:
            if len(u)>=MAX_USERS:raise DIR.Denied('Account limit reached')
            row=u[n]={'source':src,'external':info['external'],'enabled':True,'created':int(time.time())}
        if row.get('enabled') is not True:raise DIR.Denied('Your HX RMM account is disabled. Ask an administrator.')
        changed=row.get('role')!=info['role']
        row.update({'role':info['role'],'display':info.get('display',''),'email':info.get('email',''),'upn':info.get('upn',''),'groups':info.get('groups',[])[:20],'last_login':int(time.time())})
        atomic(P/'users.json',u,0o600)
        if changed:self.revoke(n) # a role change ends sessions that carry the old role
        return n,row
    def cookie(self,a,t):
        a.set_cookie(shared.COOKIE,t,max_age=TTL,secure=True,httponly=True,samesite='Strict',path='/');return a
    def code_failed(self,name):
        n=self.code_fail.get(name,(0,0))[0]+1
        self.code_fail[name]=(0,time.monotonic()+CODE_LOCK) if n>=CODE_LIMIT else (n,0)
        self.fail_until=time.monotonic()+3
    async def login(self,r):
        d=await self.data(r);name=d.get('username','');p=d.get('password');code=d.get('code');used='totp'
        if not isinstance(name,str) or len(name)>256:raise web.HTTPBadRequest(text='Invalid request')
        async with self.lock:
            if time.monotonic()<self.fail_until:raise web.HTTPTooManyRequests(text='Retry shortly')
            u=self.users();row=u.get(name)
            if row is not None and source(row)=='local' or row is None and not DIR.load()['ad']['enabled']:
                fallback={'salt':'00'*32,'hash':'00'*32,'enabled':False}
                ok=await asyncio.to_thread(verify,p,row or fallback)
            else: # HX RMM DIRECTORY 1.0.0: not a local account, so Active Directory checks the password
                try:name,row=await self.directory_login(r,name,p)
                except DIR.Denied as e:self.fail_until=time.monotonic()+3;raise web.HTTPForbidden(text=str(e))
                ok=row is not None;u=self.users()
            if not ok:self.fail_until=time.monotonic()+3;LOG.warning('Failed login');audit(r,'sign-in',tried(name,u),result='failed',reason='wrong user name or password');raise web.HTTPUnauthorized(text='Invalid username or password')
            mfa=row.get('totp')
            if not isinstance(mfa,dict):
                # First sign-in since 3.1.0, or after a two-factor reset: set up the authenticator app first.
                now=time.monotonic();self.pending={k:v for k,v in self.pending.items() if v['expires']>now}
                if len(self.pending)>=16:raise web.HTTPTooManyRequests(text='Retry shortly')
                secret=hx_totp.new_secret();ticket=secrets.token_urlsafe(32)
                self.pending[hashlib.sha256(ticket.encode()).hexdigest()]={'user':name,'secret':secret,'bind':binding(row),'expires':now+600,'tries':0}
                LOG.info('Two-factor setup started user=%s client=%s',name,r.headers.get('X-HX-Client'));audit(r,'two-factor.setup-start',name,name)
                return web.json_response({'need':'enroll','ticket':ticket,'secret':secret,'uri':hx_totp.uri(secret,name)})
            keys=row.get('passkeys') or [];pk=d.get('passkey')
            if (code is None or code=='') and not isinstance(pk,dict):
                out={'need':'code'}
                if keys: # HX PASSKEYS 1.0: the page may answer with a passkey instead of the code
                    chal=WA.challenge();self.pk_put('login:'+name,chal);out['passkey']=WA.request_options(chal,HOST,keys)
                return web.json_response(out)
            if time.monotonic()<self.code_fail.get(name,(0,0))[1]:raise web.HTTPTooManyRequests(text='Too many wrong codes. Wait 15 minutes, then try again.')
            if isinstance(pk,dict):
                chal=self.pk_take('login:'+name);cred=next((c for c in keys if c['id']==pk.get('id')),None)
                try:
                    if not chal or not cred:raise WA.Invalid('This passkey is not registered for this account, or the request expired; sign in again')
                    cred['sign_count']=await asyncio.to_thread(WA.authenticate,pk,chal,HOST,ORIGIN,cred)
                except (WA.Invalid,ImportError) as e:
                    self.code_failed(name);LOG.warning('Failed passkey user=%s client=%s',name,r.headers.get('X-HX-Client'));audit(r,'sign-in',name,result='failed',reason='passkey: '+str(e)[:120])
                    raise web.HTTPUnauthorized(text=str(e) if isinstance(e,WA.Invalid) else 'Passkeys need python3-cryptography on the server')
                cred['last_used']=int(time.time());u[name]['passkeys']=keys;used='passkey'
                atomic(P/'users.json',u,0o600);self.code_fail.pop(name,None);t=self.issue(r,name,u[name])
                LOG.info('Login user=%s source=%s role=%s client=%s second_factor=passkey',name,source(row),role(row),r.headers.get('X-HX-Client'));audit(r,'sign-in',name,source=source(row),role=role(row),second_factor='passkey',passkey=cred.get('name',''))
                return self.cookie(web.json_response({'user':name,'recovery_left':None}),t)
            hit,step=match_any(row,code)
            if hit is None:
                rest=hx_totp.use_recovery(mfa.get('recovery',[]),code)
                if rest is None:
                    self.code_failed(name);LOG.warning('Failed two-factor code user=%s client=%s',name,r.headers.get('X-HX-Client'));audit(r,'sign-in',name,result='failed',reason='wrong two-factor code')
                    raise web.HTTPUnauthorized(text='That code did not work. Enter the newest 6-digit code from your authenticator app.')
                mfa['recovery']=rest;used='recovery code'
            else:hit['last']=step;hit['last_used']=int(time.time())
            u[name]['totp']=mfa;atomic(P/'users.json',u,0o600);self.code_fail.pop(name,None)
            t=self.issue(r,name,u[name])
        LOG.info('Login user=%s source=%s role=%s client=%s second_factor=%s',name,source(row),role(row),r.headers.get('X-HX-Client'),used);audit(r,'sign-in',name,source=source(row),role=role(row),second_factor=used)
        return self.cookie(web.json_response({'user':name,'recovery_left':len(mfa['recovery']) if used!='totp' else None}),t)
    async def enroll(self,r):
        d=await self.data(r);ticket=d.get('ticket');code=d.get('code')
        if not isinstance(ticket,str) or not 20<=len(ticket)<=64:raise web.HTTPBadRequest(text='Invalid request')
        async with self.lock:
            if time.monotonic()<self.fail_until:raise web.HTTPTooManyRequests(text='Retry shortly')
            k=hashlib.sha256(ticket.encode()).hexdigest();pend=self.pending.get(k)
            if not pend or pend['expires']<=time.monotonic():self.pending.pop(k,None);raise web.HTTPUnauthorized(text='Setup timed out. Sign in again to restart it.')
            name=pend['user'];u=self.users();row=u.get(name)
            if not row or row.get('enabled') is not True or binding(row)!=pend['bind'] or isinstance(row.get('totp'),dict):
                self.pending.pop(k,None);raise web.HTTPUnauthorized(text='Setup is no longer valid. Sign in again.')
            step=hx_totp.match(pend['secret'],code)
            if step is None:
                pend['tries']+=1;self.fail_until=time.monotonic()+3
                if pend['tries']>=CODE_LIMIT:self.pending.pop(k,None);raise web.HTTPUnauthorized(text='Too many wrong codes. Sign in again to restart setup.')
                raise web.HTTPBadRequest(text='That code did not match. Check that the phone clock is set automatically and enter the newest code.')
            codes,hashes=hx_totp.new_recovery()
            row['totp']={'secret':pend['secret'],'last':step,'recovery':hashes,'created':int(time.time())};atomic(P/'users.json',u,0o600)
            self.pending.pop(k,None);t=self.issue(r,name,row)
        LOG.info('Two-factor enabled user=%s client=%s',name,r.headers.get('X-HX-Client'));audit(r,'two-factor.enable',name,name)
        return self.cookie(web.json_response({'user':name,'recovery':codes}),t)
    # ---- HX PASSKEYS 1.0: passkeys as the second factor (hx_webauthn) ----------------------------------------------
    def pk_put(self,key,chal,ttl=PASSKEY_TTL):
        now=time.monotonic();self.pk={k:v for k,v in self.pk.items() if v[1]>now}
        if len(self.pk)>=256:raise web.HTTPTooManyRequests(text='Retry shortly')
        self.pk[key]=(chal,now+ttl)
    def pk_take(self,key):
        v=self.pk.pop(key,None);return v[0] if v and v[1]>time.monotonic() else None
    async def passkey_begin(self,r):
        """Start adding a passkey to your own account: a current authenticator code (or recovery code) first."""
        d=await self.data(r)
        async with self.lock:
            s=self.current(r)
            if not s:raise web.HTTPUnauthorized(text='Sign in to HX RMM')
            name=s['user'];u=self.users();row=u.get(name)
            if not row or row.get('enabled') is not True:raise web.HTTPUnauthorized(text='Sign in to HX RMM')
            if source(row) not in ('local','ad'):raise web.HTTPBadRequest(text='Accounts that sign in with Microsoft or single sign-on use their provider\'s passkeys')
            mfa=row.get('totp')
            if not isinstance(mfa,dict):raise web.HTTPBadRequest(text='Set up two-factor sign-in first')
            keys=row.get('passkeys') or []
            if len(keys)>=MAX_PASSKEYS:raise web.HTTPBadRequest(text=f'Up to {MAX_PASSKEYS} passkeys per account; remove one first')
            self.confirm(r,name,row,d.get('code'),'passkey.add');atomic(P/'users.json',u,0o600)
            kind=d.get('kind') if d.get('kind') in ('device','key') else 'any' # HX ACCOUNT SECURITY 1.0: this device or phone, or a security key
            chal=WA.challenge();self.pk_put('add:'+name,(chal,kind))
        return web.json_response({'options':WA.creation_options(chal,HOST,name,keys,kind)})
    async def passkey_finish(self,r):
        d=await self.data(r);label=' '.join(str(d.get('name') or '').split())[:40] or 'Passkey'
        async with self.lock:
            s=self.current(r)
            if not s:raise web.HTTPUnauthorized(text='Sign in to HX RMM')
            name=s['user'];u=self.users();row=u.get(name);chal,kind=self.pk_take('add:'+name) or (None,None)
            if not row or not chal:raise web.HTTPBadRequest(text='The request expired; start again')
            try:cred=await asyncio.to_thread(WA.register,d.get('credential'),chal,HOST,ORIGIN)
            except ImportError:raise web.HTTPServiceUnavailable(text='Passkeys need python3-cryptography on the server: sudo apt install python3-cryptography')
            except WA.Invalid as e:audit(r,'passkey.add',name,name,'failed',reason=str(e)[:120]);raise web.HTTPBadRequest(text=str(e))
            keys=row.get('passkeys') or []
            if any(c['id']==cred['id'] for c in keys):raise web.HTTPBadRequest(text='This passkey is already registered')
            if len(keys)>=MAX_PASSKEYS:raise web.HTTPBadRequest(text=f'Up to {MAX_PASSKEYS} passkeys per account')
            cred.update(name=label,kind=kind,discoverable=d.get('discoverable') if isinstance(d.get('discoverable'),bool) else None,created=int(time.time()),last_used=None);row['passkeys']=keys+[cred];atomic(P/'users.json',u,0o600)
        LOG.info('Passkey added user=%s client=%s',name,r.headers.get('X-HX-Client'));audit(r,'passkey.add',name,name,passkey=label)
        return web.json_response({'ok':True,'id':cred['id']})
    async def passkey_remove(self,r):
        d=await self.data(r)
        async with self.lock:
            s=self.current(r)
            if not s:raise web.HTTPUnauthorized(text='Sign in to HX RMM')
            name=s['user'];u=self.users();row=u.get(name) or {}
            keys=row.get('passkeys') or [];gone=[c for c in keys if c['id']==d.get('id')]
            if not gone:raise web.HTTPBadRequest(text='Unknown passkey')
            row['passkeys']=[c for c in keys if c['id']!=d.get('id')]
            if not row['passkeys']:row.pop('passkeys')
            atomic(P/'users.json',u,0o600)
        audit(r,'passkey.remove',name,name,passkey=gone[0].get('name',''));return web.json_response({'ok':True})
    # ---- HX ACCOUNT SECURITY 1.0: sign in with a passkey alone, without the password ------------------------------------
    # The passkey must check the person itself (fingerprint, face or PIN: WebAuthn user verification), so it is still two
    # factors: something you have and something you are or know. Local accounts only: an Active Directory account signs in
    # with its password so the directory can still refuse someone it disabled.
    async def passkey_signin_begin(self,r):
        async with self.lock:
            if time.monotonic()<self.fail_until:raise web.HTTPTooManyRequests(text='Retry shortly')
            mine=sorted((v[1],k) for k,v in self.pk.items() if k.startswith('signin:')) # anyone may ask: keep the 64 newest, never crowd out the rest
            for _,k in mine[:max(0,len(mine)-63)]:self.pk.pop(k,None)
            chal=WA.challenge();self.pk_put('signin:'+chal,chal)
        return web.json_response(WA.passwordless_options(chal,HOST))
    async def passkey_signin_finish(self,r):
        d=await self.data(r);resp=d.get('credential')
        if not isinstance(resp,dict) or not isinstance(resp.get('id'),str):raise web.HTTPBadRequest(text='Invalid request')
        async with self.lock:
            if time.monotonic()<self.fail_until:raise web.HTTPTooManyRequests(text='Retry shortly')
            c=WA.challenge_of(resp);chal=self.pk_take('signin:'+c) if c else None
            u=self.users();found=next(((n,v,k) for n,v in u.items() for k in v.get('passkeys') or [] if k.get('id')==resp['id']),None)
            who=found[0] if found else '(unknown passkey)'
            def refuse(reason,text,status=web.HTTPUnauthorized):
                self.fail_until=time.monotonic()+3;LOG.warning('Failed passkey sign-in user=%s client=%s reason=%s',who,r.headers.get('X-HX-Client'),reason)
                audit(r,'sign-in',who,result='failed',reason='passkey without password: '+reason);raise status(text=text)
            if not chal:refuse('request expired','The request expired. Try again.')
            if not found:refuse('unknown passkey','This passkey is not registered in HX RMM. Sign in with your password, then add it under your name › Security.')
            name,row,cred=found
            if time.monotonic()<self.code_fail.get(name,(0,0))[1]:raise web.HTTPTooManyRequests(text='Too many failed attempts. Wait 15 minutes, then try again.')
            try:count=await asyncio.to_thread(WA.authenticate,resp,chal,HOST,ORIGIN,cred,True)
            except ImportError:raise web.HTTPServiceUnavailable(text='Passkeys need python3-cryptography on the server')
            except WA.Invalid as e:self.code_failed(name);refuse(str(e)[:120],str(e))
            if row.get('enabled') is not True:refuse('account disabled','This HX RMM account is disabled. Ask an administrator.',web.HTTPForbidden)
            if source(row)!='local':refuse('directory account','Active Directory accounts sign in with their password first, so the directory can check the account. Then use the passkey instead of the code.',web.HTTPForbidden)
            if not isinstance(row.get('totp'),dict):refuse('two-factor not set up','Sign in with your password to set up two-factor sign-in first.',web.HTTPForbidden)
            cred['sign_count']=count;cred['last_used']=int(time.time());atomic(P/'users.json',u,0o600);self.code_fail.pop(name,None);t=self.issue(r,name,row)
        LOG.info('Login user=%s source=local role=%s client=%s second_factor=passkey-only',name,role(row),r.headers.get('X-HX-Client'))
        audit(r,'sign-in',name,source='local',role=role(row),second_factor='passkey without password',passkey=cred.get('name',''))
        return self.cookie(web.json_response({'user':name}),t)
    # ---- HX ACCOUNT SECURITY 1.0: your own account (the menu under your name): authenticator apps, recovery codes, passkeys,
    # password and sessions. Every account reaches it, also Read-only and custom roles; it only ever changes the caller.
    def confirm(self,r,name,row,code,action,target=None):
        """A fresh code from one of the account's authenticator apps (the caller holds the lock and saves users.json)."""
        if time.monotonic()<self.fail_until:raise web.HTTPTooManyRequests(text='Retry shortly')
        if time.monotonic()<self.code_fail.get(name,(0,0))[1]:raise web.HTTPTooManyRequests(text='Too many wrong codes. Wait 15 minutes, then try again.')
        hit,step=match_any(row,code)
        if hit is None:
            self.code_failed(name);LOG.warning('Failed two-factor code action=%s user=%s client=%s',action,name,r.headers.get('X-HX-Client'))
            audit(r,action,name,name if target is None else target,'failed',reason='wrong two-factor code')
            raise web.HTTPUnauthorized(text='That code did not work. Enter the newest 6-digit code from your authenticator app.')
        hit['last']=step;hit['last_used']=int(time.time());self.code_fail.pop(name,None)
    def mine(self,r):
        """(name, users, row) of the signed-in account; refuses a disabled or removed one."""
        s=self.current(r)
        if not s:raise web.HTTPUnauthorized(text='Sign in to HX RMM')
        u=self.users();row=u.get(s['user'])
        if not row or row.get('enabled') is not True:raise web.HTTPUnauthorized(text='Sign in to HX RMM')
        return s['user'],u,row
    def own_factors(self,row):
        if source(row) not in ('local','ad'):raise web.HTTPBadRequest(text='Your sign-in provider handles two-factor sign-in and passkeys for this account')
        if not isinstance(row.get('totp'),dict):raise web.HTTPBadRequest(text='Set up two-factor sign-in first')
    async def account(self,r):
        name,u,row=self.mine(r);s=self.current(r);src=source(row);mfa=row.get('totp') if isinstance(row.get('totp'),dict) else {}
        mine=[v for v in self.sessions().values() if v['user']==name]
        return web.json_response({'user':name,'display':row.get('display',''),'source':src,'role':hxrbac.names().get(role(row),role(row)),
            'own_factors':src in ('local','ad'),'password':src=='local','two_factor':bool(mfa),
            'apps':[{'id':app_id(a),'name':a.get('name') or 'Authenticator app','created':a.get('created'),'last_used':a.get('last_used')} for a in authenticators(row)],
            'max_apps':MAX_APPS,'recovery_left':len(mfa.get('recovery') or []) if mfa else None,
            'passkeys':[{k:c.get(k) for k in ('id','name','kind','discoverable','created','last_used')} for c in row.get('passkeys') or []],'passwordless':src=='local','max_passkeys':MAX_PASSKEYS,
            'sessions':len(mine),'signed_in':s.get('issued'),'last_login':row.get('last_login')})
    async def app_begin(self,r):
        """Add another authenticator app: a current code from an app you already have, then scan the new QR code."""
        d=await self.data(r)
        async with self.lock:
            name,u,row=self.mine(r);self.own_factors(row)
            if len(authenticators(row))>=MAX_APPS:raise web.HTTPBadRequest(text=f'Up to {MAX_APPS} authenticator apps per account; remove one first')
            self.confirm(r,name,row,d.get('code'),'two-factor.app-add');atomic(P/'users.json',u,0o600)
            secret=hx_totp.new_secret();self.pk_put('app:'+name,{'secret':secret,'tries':0},APP_TTL)
        return web.json_response({'secret':secret,'uri':hx_totp.uri(secret,name)})
    async def app_finish(self,r):
        d=await self.data(r);label=' '.join(str(d.get('name') or '').split())[:40] or 'Authenticator app'
        async with self.lock:
            name,u,row=self.mine(r);self.own_factors(row)
            if time.monotonic()<self.fail_until:raise web.HTTPTooManyRequests(text='Retry shortly')
            v=self.pk.get('app:'+name);pend=v[0] if v and v[1]>time.monotonic() else None
            if not pend:raise web.HTTPBadRequest(text='Setup timed out. Start again.')
            step=hx_totp.match(pend['secret'],d.get('code'))
            if step is None:
                pend['tries']+=1;self.fail_until=time.monotonic()+3
                if pend['tries']>=CODE_LIMIT:self.pk.pop('app:'+name,None);raise web.HTTPBadRequest(text='Too many wrong codes. Start again.')
                raise web.HTTPBadRequest(text='That code did not match. Check that the clock of the phone or token is right and enter the newest code.')
            if len(authenticators(row))>=MAX_APPS:raise web.HTTPBadRequest(text=f'Up to {MAX_APPS} authenticator apps per account')
            self.pk.pop('app:'+name,None);now=int(time.time())
            row['totp_more']=[x for x in row.get('totp_more') or [] if isinstance(x,dict)]+[{'id':secrets.token_hex(8),'name':label,'secret':pend['secret'],'last':step,'created':now,'last_used':now}]
            atomic(P/'users.json',u,0o600)
        LOG.info('Authenticator app added user=%s client=%s',name,r.headers.get('X-HX-Client'));audit(r,'two-factor.app-add',name,name,app=label)
        return web.json_response({'ok':True})
    async def app_remove(self,r):
        """Remove one authenticator app. The last one stays: two-factor sign-in is required. When the first app goes, the
        next one takes its place and keeps the recovery codes."""
        d=await self.data(r)
        async with self.lock:
            name,u,row=self.mine(r);self.own_factors(row);apps=authenticators(row)
            gone=next((a for a in apps if app_id(a)==d.get('id')),None)
            if not gone:raise web.HTTPBadRequest(text='Unknown authenticator app')
            if len(apps)<2:raise web.HTTPBadRequest(text='This is your only authenticator app. Add another one first, or use "Set up again on a new phone".')
            rest=[a for a in apps if a is not gone];more=rest[1:]
            if gone is apps[0]:row['totp']={**{k:v for k,v in rest[0].items() if k!='id'},'recovery':gone.get('recovery',[])}
            if more:row['totp_more']=more
            else:row.pop('totp_more',None)
            atomic(P/'users.json',u,0o600)
        audit(r,'two-factor.app-remove',name,name,app=gone.get('name') or 'Authenticator app');return web.json_response({'ok':True})
    async def recovery_new(self,r):
        """New recovery codes (the old ones stop working), after a current authenticator code."""
        d=await self.data(r)
        async with self.lock:
            name,u,row=self.mine(r);self.own_factors(row)
            self.confirm(r,name,row,d.get('code'),'two-factor.recovery-new')
            codes,hashes=hx_totp.new_recovery();row['totp']['recovery']=hashes;atomic(P/'users.json',u,0o600)
        audit(r,'two-factor.recovery-new',name,name);return web.json_response({'recovery':codes})
    async def password_own(self,r):
        """Change your own password (local accounts): the current one first. Your other sessions end."""
        d=await self.data(r)
        async with self.lock:
            name,u,row=self.mine(r)
            if source(row)!='local':raise web.HTTPBadRequest(text='This account uses its directory password. Change it in Active Directory, Entra ID or your sign-in provider.')
            if time.monotonic()<self.fail_until:raise web.HTTPTooManyRequests(text='Retry shortly')
            if not await asyncio.to_thread(verify,d.get('current'),row):
                self.fail_until=time.monotonic()+3;audit(r,'password.change',name,name,'failed',reason='wrong current password')
                raise web.HTTPBadRequest(text='Your current password is not right')
            if d.get('password')==d.get('current'):raise web.HTTPBadRequest(text='Choose a new password, not the current one')
            try:new=await asyncio.to_thread(password_record,d.get('password'))
            except ValueError as e:raise web.HTTPBadRequest(text=str(e))
            ended=self.end_others(r,name);row.update(salt=new['salt'],hash=new['hash']);atomic(P/'users.json',u,0o600)
        LOG.info('Password changed user=%s client=%s',name,r.headers.get('X-HX-Client'));audit(r,'password.change',name,name,sessions_ended=ended)
        return web.json_response({'ok':True,'ended':ended})
    def end_others(self,r,name):
        s=self.sessions();t=shared.token(r.headers);me=hashlib.sha256(t.encode()).hexdigest() if t else ''
        keep={k:v for k,v in s.items() if v['user']!=name or k==me};self.save_sessions(keep);return len(s)-len(keep)
    async def sessions_end(self,r):
        """Sign out everywhere else: every other session of your account ends; this one stays."""
        async with self.lock:
            name,u,row=self.mine(r);ended=self.end_others(r,name)
        audit(r,'sessions.end',name,name,reason='signed out everywhere else',sessions_ended=ended);return web.json_response({'ok':True,'ended':ended})
    async def logout(self,r):
        async with self.lock:
            s=self.sessions();t=shared.token(r.headers);who=None
            if t:who=s.pop(hashlib.sha256(t.encode()).hexdigest(),None)
            self.save_sessions(s)
        if isinstance(who,dict):audit(r,'sign-out',who.get('user',''))
        a=web.json_response({'ok':True});a.set_cookie(shared.COOKIE,'',max_age=0,secure=True,httponly=True,samesite='Strict',path='/');return a
    async def me(self,r):
        s=self.current(r)
        if not s:raise web.HTTPUnauthorized(text='Sign in to HX RMM')
        return web.json_response({'user':s['user'],'role':s.get('role_id') or s.get('role','admin'),'read_only':shared.read_only(s),'admin':hxrbac.is_admin(s),'source':s.get('source','local'),**hxrbac.summary(s),'stepup_until':s.get('stepup') if isinstance(s.get('stepup'),(int,float)) and s['stepup']>time.time() else None})
    async def stepup(self,r):
        """HX RMM PUSH 1.0.0: confirm it is still you before an approval (Approvals page, phone or desktop). An account with
        two-factor sign-in enters a fresh authenticator code (a code is used once; recovery codes are kept for sign-in).
        A single sign-on account has no code here: its provider checked it at sign-in, so a recent sign-in counts.
        Success marks this session "stepup" until STEPUP seconds from now; Command checks it before an approval."""
        d=await self.data(r);code=d.get('code');now=time.time()
        async with self.lock:
            s=self.current(r)
            if not s:raise web.HTTPUnauthorized(text='Sign in to HX RMM')
            name=s['user']
            if shared.read_only(s):audit(r,'step-up',name,result='refused',reason='read-only access');raise web.HTTPForbidden(text='Read-only access: only administrators approve requests')
            if time.monotonic()<self.fail_until:raise web.HTTPTooManyRequests(text='Retry shortly')
            u=self.users();row=u.get(name)
            if not row or row.get('enabled') is not True:raise web.HTTPUnauthorized(text='Sign in to HX RMM')
            mfa=row.get('totp')
            if isinstance(mfa,dict):
                self.confirm(r,name,row,code,'step-up',target='');atomic(P/'users.json',u,0o600);used='two-factor code'
            elif source(row) in ('entra','oidc'):
                if now-float(s.get('issued') or 0)>FRESH:return web.json_response({'need':'signin','error':'Sign in again with your sign-in provider, then approve within 10 minutes.'},status=401)
                used='recent single sign-on'
            else:raise web.HTTPForbidden(text='Set up two-factor sign-in for this account first')
            ss=self.sessions();k=hashlib.sha256(shared.token(r.headers).encode()).hexdigest()
            if k not in ss:raise web.HTTPUnauthorized(text='Sign in to HX RMM')
            ss[k]['stepup']=now+STEPUP;self.save_sessions(ss)
        LOG.info('Step-up user=%s client=%s method=%s',name,r.headers.get('X-HX-Client'),used);audit(r,'step-up',name,method=used)
        return web.json_response({'ok':True,'until':now+STEPUP,'method':used})
    async def list_users(self,r):
        actor=self.require(r,admin=False);u=self.users();s=self.sessions();cfg=DIR.load()
        if hxrbac.role_of(self.current(r)).get('clients') is not None:u={k:v for k,v in u.items() if k==actor} # HX CLIENTS 1.0: a role limited to clients sees no other people
        return web.json_response({'actor':actor,'read_only':not hxrbac.is_admin(self.current(r)),'roles':hxrbac.names(),'local_admins':local_admins(u),
            'directory':{'ad':cfg['ad']['enabled'],'entra':cfg['entra']['enabled'],'oidc':OIDC.load()['enabled']},
            'users':[{'username':n,'enabled':v['enabled'],'role':role(v),'source':source(v),'display':v.get('display',''),'upn':v.get('upn',''),
                      'groups':v.get('groups',[]),'last_login':v.get('last_login'),'two_factor':isinstance(v.get('totp'),dict),'passkeys':len(v.get('passkeys') or []),
                      'sessions':sum(x['user']==n for x in s.values())} for n,v in sorted(u.items())],
            'my_passkeys':[{k:c.get(k) for k in ('id','name','created','last_used')} for c in (u.get(actor) or {}).get('passkeys') or []],
            'passkeys_possible':source(u.get(actor) or {}) in ('local','ad')})
    async def change(self,r):
        d=await self.data(r);name=d.get('username','');action=d.get('action');
        if not isinstance(name,str) or not shared.USER.fullmatch(name):raise web.HTTPBadRequest(text='Username: 2–32 lowercase letters, digits, dot, underscore or hyphen; starts with letter')
        async with self.lock:
            actor=self.require(r,admin=False);u=self.users();s=self.sessions()
            if not hxrbac.is_admin(self.current(r)) and not (action=='reset2fa' and name==actor):audit(r,'user.'+str(action)[:20],actor,name,'refused',reason='not an administrator');raise web.HTTPForbidden(text=hxrbac.ADMIN_ONLY)
            try:
                if action=='create':
                    if name in u or sum(source(v)=='local' for v in u.values())>=MAX_LOCAL or len(u)>=MAX_USERS:raise ValueError('Username exists or account limit reached')
                    new=d.get('role','admin')
                    if not hxrbac.known(new):raise ValueError('Unknown role')
                    u[name]=await asyncio.to_thread(password_record,d.get('password'));u[name]['role']=new
                elif action in ('reset','disable','enable','revoke','reset2fa','role','delete'):
                    if name not in u:raise ValueError('Unknown account')
                    row=u[name];local=source(row)=='local'
                    if action=='disable':
                        if name==actor:raise ValueError('Cannot disable your own account')
                        if local and role(row)=='admin' and local_admins(u,skip=name)<1:raise ValueError('Keep at least one enabled local administrator: it is the way in when the directory is unreachable')
                        row['enabled']=False
                    elif action=='enable':row['enabled']=True
                    elif action=='role':
                        new=d.get('role')
                        if not hxrbac.known(new):raise ValueError('Unknown role')
                        if not local:raise ValueError('The role of a directory account comes from its groups. Change the group mapping or the person\'s groups instead.')
                        if name==actor and new!='admin':raise ValueError('Cannot remove your own administrator role')
                        if role(row)=='admin' and new!='admin' and local_admins(u,skip=name)<1:raise ValueError('Keep at least one enabled local administrator')
                        row['role']=new
                    elif action=='reset':
                        if not local:raise ValueError('Directory accounts use their directory password. Reset it in Active Directory, Entra ID or the sign-in provider.')
                        new=await asyncio.to_thread(password_record,d.get('password'));row.update(salt=new['salt'],hash=new['hash']) # keeps two-factor, passkeys, role and state
                    elif action=='reset2fa':
                        mfa=row.get('totp')
                        if not isinstance(mfa,dict):raise ValueError('Two-factor sign-in is not set up for this account')
                        if name==actor and match_any(row,d.get('code'))[0] is None and hx_totp.use_recovery(mfa.get('recovery',[]),d.get('code')) is None:raise ValueError('Enter a current code from your authenticator app, or a recovery code')
                        drop_second_factors(row) # HX PASSKEYS 1.0: passkeys are a second factor too, and so is every authenticator app
                    elif action=='delete':
                        if local:raise ValueError('Local accounts are disabled, not removed')
                        if name==actor:raise ValueError('Cannot remove your own account')
                        del u[name]
                    # Revoke before committing any changed credentials; fail closed on error.
                    s={k:v for k,v in s.items() if v['user']!=name};self.save_sessions(s)
                else:raise ValueError('Unsupported action')
                atomic(P/'users.json',u,0o600)
            except ValueError as e:audit(r,'user.'+str(action)[:20],actor,name,'failed',reason=str(e),role=d.get('role'));raise web.HTTPBadRequest(text=str(e))
        LOG.info('Account action=%s target=%s actor=%s',action,name,actor);audit(r,'user.'+action,actor,name,role=d.get('role') if action in ('create','role') else None);return web.json_response({'ok':True})
    # ---- HX RMM ROLES 1.0.0: custom roles (Administrators) and four-eyes approvals (anyone with the permission) -------
    def device_groups(self):
        try:
            import hxgroups;snap=hxgroups.snapshot()
            return [{'id':g['id'],'name':g['name'],'count':len(g.get('members',[]))} for g in snap.get('groups',[])]
        except Exception:return None
    def clients(self): # HX CLIENTS 1.0: the clients a role can be limited to
        try:
            import hxclients
            return [{'id':c['id'],'name':c['name'],'count':c['devices']} for c in hxclients.snapshot()['clients']]
        except Exception:return None
    async def roles(self,r):
        self.require(r,admin=False);d=hxrbac.load();u=self.users();groups=await asyncio.to_thread(self.device_groups);clients=await asyncio.to_thread(self.clients)
        out=hxrbac.public(d)
        limited=hxrbac.role_of(self.current(r)).get('clients')
        for x in out['roles']:x['users']=sorted(n for n,v in u.items() if role(v)==x['id']) if limited is None else []
        if limited is not None:clients=[c for c in clients or [] if c['id'] in limited] # HX CLIENTS 1.0
        return web.json_response(dict(out,groups=groups,clients=clients,can_edit=hxrbac.is_admin(self.current(r))))
    def role_users(self,rid):
        u=self.users();cfg=DIR.load();oc=OIDC.load()
        mapped=[g['name'] for g in cfg['ad']['groups']+cfg['entra']['groups']+oc['groups'] if g.get('role')==rid]
        return [n for n,v in u.items() if v.get('role')==rid],mapped
    async def roles_change(self,r):
        actor=self.require(r);d=await self.data(r);action=d.get('action')
        async with self.lock:
            try:
                cur=hxrbac.load();roles=cur['roles'];ended=[]
                if action=='save':
                    rid=d.get('id')
                    if rid is not None and rid not in roles:raise ValueError('Unknown role')
                    if rid is None and len(roles)>=hxrbac.MAX_ROLES:raise ValueError('At most %d custom roles'%hxrbac.MAX_ROLES)
                    groups=await asyncio.to_thread(self.device_groups);clients=await asyncio.to_thread(self.clients)
                    new=hxrbac.validate(d.get('role'),roles,rid,{g['id'] for g in groups} if groups is not None else None,{c['id'] for c in clients} if clients is not None else None)
                    old=roles.get(rid);rid=rid or hxrbac.new_id(roles);roles[rid]=new
                    if old and any(old.get(k)!=new[k] for k in ('permissions','groups','clients','approval')):
                        # What the role allows changed: its people sign in again (every service also reads roles live).
                        ended,_=self.role_users(rid)
                    what='role.update' if old else 'role.create';target=new['name']
                    detail={'permissions':new['permissions'],'device_groups':new['groups'] or 'all devices','clients':new['clients'] or 'all clients','four_eyes':new['approval'],'sessions_ended':ended}
                elif action=='delete':
                    rid=d.get('id')
                    if rid not in roles:raise ValueError('Unknown role')
                    users,mapped=self.role_users(rid)
                    if users:raise ValueError('Give these people another role first: '+', '.join(sorted(users)[:10]))
                    if mapped:raise ValueError('Directory groups are mapped to this role; change the mapping first: '+', '.join(mapped[:5]))
                    target=roles.pop(rid)['name'];what='role.delete';detail={}
                elif action=='admin_approval':
                    a=d.get('approval')
                    if not isinstance(a,list) or any(p not in hxrbac.APPROVABLE for p in a):raise ValueError('Unknown permission')
                    cur['admin_approval']=[p for p in hxrbac.APPROVABLE if p in a];what='role.update';target=hxrbac.BUILTIN['admin'];detail={'four_eyes':cur['admin_approval']}
                else:raise ValueError('Unsupported action')
                atomic(hxrbac.ROLES_FILE,cur,0o640)
                for n in ended:self.revoke(n)
            except ValueError as e:audit(r,'role.'+str(action)[:20],actor,str(d.get('id') or '')[:40],'failed',reason=str(e));raise web.HTTPBadRequest(text=str(e))
        LOG.info('Role action=%s target=%s actor=%s',action,target,actor);audit(r,what,actor,target,**detail)
        return web.json_response({'ok':True})
    async def approvals(self,r):
        s=self.current(r)
        if not s:raise web.HTTPUnauthorized(text='Sign in to HX RMM')
        try:rows=await asyncio.to_thread(hxapprovals.listing,200)
        except Exception:raise web.HTTPServiceUnavailable(text='The approvals store cannot be read right now')
        limited=hxrbac.role_of(s).get('clients')
        if limited is not None: # HX CLIENTS 1.0: only requests about this role's own clients' devices
            try:mine=await asyncio.to_thread(hxrbac.client_hosts,limited)
            except Exception:mine=set()
            rows=[x for x in rows if x.get('hosts') and isinstance(x['hosts'],list) and all(str(h).upper() in mine for h in x['hosts'])]
        for x in rows:x['can_decide']=x['state']=='pending' and x['requester']!=s['user'] and await asyncio.to_thread(hxrbac.can,s,x['permission'],x['hosts'])
        return web.json_response({'user':s['user'],'requests':rows})
    async def approvals_decide(self,r):
        s=self.current(r)
        if not s:raise web.HTTPUnauthorized(text='Sign in to HX RMM')
        d=await self.data(r)
        try:out=await asyncio.to_thread(hxapprovals.decide,d.get('id'),d.get('decision'),s,d.get('note',''))
        except hxapprovals.Error as e:audit(r,'approval.'+str(d.get('decision'))[:20],s['user'],'#'+str(d.get('id'))[:12],'refused',reason=str(e));raise web.HTTPBadRequest(text=str(e))
        LOG.info('Approval request=%s decision=%s actor=%s',d.get('id'),d.get('decision'),s['user'])
        return web.json_response({'ok':True,'request':out})
    # ---- HX RMM DIRECTORY 1.0.0: Active Directory and Entra ID settings (administrators) ----------------------------
    async def directory(self,r):
        self.require(r);return web.json_response(dict(DIR.public(DIR.load(),ORIGIN),oidc=OIDC.public(OIDC.load(),ORIGIN)))
    async def options(self,r):
        cfg=DIR.load();oc=OIDC.load()
        return web.json_response({'entra':cfg['entra']['enabled'],'ad':cfg['ad']['enabled'],'oidc':'Sign in with '+OIDC.label(oc) if oc['enabled'] else None})
    async def directory_change(self,r):
        actor=self.require(r);d=await self.data(r);action=d.get('action');cfg=DIR.load();form=d.get('settings') or {}
        if not isinstance(form,dict):raise web.HTTPBadRequest(text='Invalid request')
        try:
            if action in ('ad_test','ad_find_group','ad_check_user','ad_save'):
                ad=DIR.validate_ad(form,cfg['ad'])
                if action=='ad_find_group':return web.json_response({'groups':await asyncio.to_thread(DIR.ad_find_group,ad,d.get('name',''))})
                if action=='ad_check_user':return web.json_response(await asyncio.to_thread(DIR.ad_check_user,ad,d.get('username','')))
                res=await asyncio.to_thread(DIR.ad_test,ad)
                if action=='ad_test' or not res['ok'] and d.get('enabled'):return web.json_response(res)
                ad['enabled']=bool(d.get('enabled'))
                if ad['enabled'] and not ad['groups']:raise ValueError('Map at least one group before turning on Active Directory sign-in')
                cfg['ad']=ad
            elif action in ('entra_test','entra_save'):
                en=DIR.validate_entra(form,cfg['entra']);res=await asyncio.to_thread(DIR.entra_test,en)
                if action=='entra_test' or not res['ok'] and d.get('enabled'):return web.json_response(res)
                en['enabled']=bool(d.get('enabled'))
                if en['enabled'] and not en['groups']:raise ValueError('Map at least one group before turning on Entra ID sign-in')
                cfg['entra']=en
            elif action in ('ad_off','entra_off'):cfg[action[:-4]]['enabled']=False;res={'ok':True}
            elif action in ('oidc_test','oidc_save','oidc_off'):return await self.oidc_change(actor,action,d,form,r)
            else:raise ValueError('Unsupported action')
        except ValueError as e:raise web.HTTPBadRequest(text=str(e))
        except hxldap.Error as e:return web.json_response({'ok':False,'error':str(e),'untrusted':DIR.cert_info_der(e.der) if isinstance(e,hxldap.UntrustedCertificate) else None})
        async with self.lock:await asyncio.to_thread(DIR.save,cfg)
        LOG.info('Directory settings action=%s actor=%s ad=%s entra=%s',action,actor,cfg['ad']['enabled'],cfg['entra']['enabled'])
        audit(r,'directory.'+action,actor,'Active Directory' if action.startswith('ad') else 'Entra ID',ad_enabled=cfg['ad']['enabled'],entra_enabled=cfg['entra']['enabled'])
        return web.json_response(dict(res,saved=True,directory=DIR.public(cfg,ORIGIN)))
    async def oidc_change(self,actor,action,d,form,r=None):
        """HX RMM OIDC 1.0.0: test, save or turn off generic OpenID Connect sign-in. Saving needs a passing test."""
        oc=OIDC.load()
        if action=='oidc_off':oc['enabled']=False;res={'ok':True}
        else:
            try:new=OIDC.validate(form,oc)
            except ValueError as e:raise web.HTTPBadRequest(text=str(e))
            res=await asyncio.to_thread(OIDC.test,new)
            if action=='oidc_test' or not res['ok']:return web.json_response(res)
            new['enabled']=bool(d.get('enabled'))
            if new['enabled'] and not new['groups']:raise web.HTTPBadRequest(text='Map at least one group before turning on OpenID Connect sign-in')
            oc=new
        async with self.lock:await asyncio.to_thread(OIDC.save,oc)
        LOG.info('Directory settings action=%s actor=%s oidc=%s issuer=%s',action,actor,oc['enabled'],oc['issuer'])
        audit(r,'directory.'+action,actor,'OpenID Connect',oidc_enabled=oc['enabled'],issuer=oc['issuer'])
        return web.json_response(dict(res,saved=True,oidc=OIDC.public(oc,ORIGIN)))
    # ---- HX RMM DIRECTORY 1.0.0: Entra ID sign-in (OpenID Connect authorization code flow with PKCE) ---------------
    def sso_fail(self,msg):
        a=web.Response(status=303,headers={'Location':'/auth/?error='+urllib.parse.quote(str(msg)[:300])});a.set_cookie(SSO_COOKIE,'',max_age=0,secure=True,httponly=True,samesite='Lax',path='/');return a
    # HX RMM OIDC 1.0.0: the same flow serves Entra ID (kind "entra") and any OpenID Connect provider (kind "oidc").
    SSO_NAMES={'entra':'Microsoft','oidc':'your sign-in provider'}
    async def sso_start(self,r):
        kind=r.match_info['kind']
        if kind=='entra':
            cfg=DIR.load()['entra']
            if not cfg['enabled']:return self.sso_fail('Sign-in with Microsoft is turned off')
        else:
            cfg=OIDC.load()
            if not cfg['enabled']:return self.sso_fail('Single sign-on is turned off')
        now=time.monotonic();self.sso={k:v for k,v in self.sso.items() if v['expires']>now}
        if len(self.sso)>=64:return self.sso_fail('Too many sign-ins in progress. Try again in a minute.')
        key=secrets.token_urlsafe(32);state=secrets.token_urlsafe(32);nonce=secrets.token_urlsafe(32);verifier,challenge=DIR.pkce()
        if kind=='entra':url=DIR.authorize_url(cfg,ORIGIN+DIR.CALLBACK,state,nonce,challenge)
        else:
            try:meta=await asyncio.to_thread(OIDC.discover,cfg)
            except OIDC.Denied as e:LOG.warning('OpenID Connect provider unavailable: %s',e);return self.sso_fail(str(e)+' Local accounts still work.')
            url=OIDC.authorize_url(cfg,meta,ORIGIN+OIDC.CALLBACK,state,nonce,challenge)
        self.sso[hashlib.sha256(key.encode()).hexdigest()]={'kind':kind,'state':state,'nonce':nonce,'verifier':verifier,'expires':now+600}
        a=web.Response(status=302,headers={'Location':url})
        a.set_cookie(SSO_COOKIE,key,max_age=600,secure=True,httponly=True,samesite='Lax',path='/');return a
    async def sso_callback(self,r):
        kind=r.match_info['kind'];who=self.SSO_NAMES[kind];key=r.cookies.get(SSO_COOKIE,'');pend=self.sso.pop(hashlib.sha256(key.encode()).hexdigest(),None) if key else None
        try:
            try:
                if not pend or pend['expires']<=time.monotonic() or pend.get('kind','entra')!=kind:raise DIR.Denied('The sign-in took too long or started in another browser. Try again.')
                if not secrets.compare_digest(r.query.get('state',''),pend['state']):raise DIR.Denied('The sign-in could not be matched to this browser. Try again.')
                if r.query.get('error'):raise DIR.Denied(who[0].upper()+who[1:]+': '+r.query.get('error_description',r.query['error']).split('\r\n')[0][:240])
                if kind=='entra':
                    cfg=DIR.load()['entra']
                    if not cfg['enabled']:raise DIR.Denied('Sign-in with Microsoft is turned off')
                    redeem=lambda:DIR.entra_redeem(cfg,r.query.get('code'),ORIGIN+DIR.CALLBACK,pend['verifier'],pend['nonce'])
                else:
                    cfg=OIDC.load()
                    if not cfg['enabled']:raise DIR.Denied('Single sign-on is turned off')
                    redeem=lambda:OIDC.redeem(cfg,r.query.get('code'),ORIGIN+OIDC.CALLBACK,pend['verifier'],pend['nonce'])
                try:info=await asyncio.to_thread(redeem)
                except (DIR.Denied,OIDC.Denied) as e:
                    async with self.lock:self.revoke_external(kind,getattr(e,'external',None))
                    raise
                async with self.lock:
                    name,row=self.upsert(info,kind);t=self.issue(r,name,row)
            except OIDC.Denied as e:raise DIR.Denied(str(e))
        except DIR.Denied as e:
            LOG.warning('%s sign-in refused client=%s reason=%s','Entra ID' if kind=='entra' else 'OpenID Connect',r.headers.get('X-HX-Client'),e);audit(r,'sign-in','(Entra ID)' if kind=='entra' else '(OpenID Connect)',result='refused',source=kind,reason=str(e))
            return self.sso_fail(e)
        LOG.info('Login user=%s source=%s role=%s client=%s',name,kind,row['role'],r.headers.get('X-HX-Client'));audit(r,'sign-in',name,source=kind,role=row['role'])
        # A page, not a redirect: the session cookie is SameSite=Strict, and the browser only sends it on a navigation
        # that starts on this site.
        a=web.Response(text='<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=/"><title>HX RMM</title></head><body><p>Signed in as '+html.escape(name)+'. <a href="/">Continue to HX RMM</a></p></body></html>',content_type='text/html')
        a.set_cookie(SSO_COOKIE,'',max_age=0,secure=True,httponly=True,samesite='Lax',path='/');return self.cookie(a,t)
    async def asset(self,r):
        name=r.match_info.get('name','login.html')
        if name not in ('login.html','users.html','security.html','security.js','identity.js','identity.css','qrcode.js','directory.js','oidc.js','readonly.js','readonly.css','roles.js','theme.js'):raise web.HTTPNotFound()
        if name in ('users.html','security.html'):self.require(r,admin=False)
        if name=='login.html' and self.current(r):raise web.HTTPFound('/')
        return web.FileResponse(APP/name)
    async def theme(self,r):
        # The light theme of each console page (tools/build_theme.py); no secret in it, so no sign-in needed, like readonly.css.
        name=r.match_info.get('name','')
        if not re.fullmatch(r'[a-z0-9-]{1,64}\.css',name) or not (APP/'theme'/name).is_file():raise web.HTTPNotFound()
        return web.FileResponse(APP/'theme'/name,headers={'Content-Type':'text/css; charset=utf-8'})
    @web.middleware
    async def guard(self,r,handler):
        peer=r.transport.get_extra_info('peername')[0] if r.transport and r.transport.get_extra_info('peername') else ''
        if not private(peer,r.headers):raise web.HTTPForbidden()
        if r.method not in ('GET','HEAD') and r.headers.get('Origin')!=ORIGIN:raise web.HTTPForbidden(text='Invalid origin')
        try:a=await handler(r)
        except web.HTTPException as e:a=e
        a.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'SAMEORIGIN','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'self'"});return a
    def app(self):
        a=web.Application(middlewares=[self.guard],client_max_size=65536);a.router.add_get(PREFIX,self.asset)
        for n,f in [('me',self.me),('account',self.account),('users',self.list_users),('directory',self.directory),('options',self.options),('roles',self.roles),('approvals',self.approvals)]:a.router.add_get(PREFIX+'api/'+n,f)
        for n,f in [('login',self.login),('enroll',self.enroll),('logout',self.logout),('change',self.change),('stepup',self.stepup),('directory',self.directory_change),('roles',self.roles_change),('approvals',self.approvals_decide),('passkey/begin',self.passkey_begin),('passkey/finish',self.passkey_finish),('passkey/remove',self.passkey_remove),('passkey/signin/begin',self.passkey_signin_begin),('passkey/signin/finish',self.passkey_signin_finish),
                      ('account/app/begin',self.app_begin),('account/app/finish',self.app_finish),('account/app/remove',self.app_remove),('account/recovery',self.recovery_new),('account/password',self.password_own),('account/sessions/end',self.sessions_end)]:a.router.add_post(PREFIX+'api/'+n,f)
        a.router.add_get(PREFIX+'sso/{kind:entra|oidc}/start',self.sso_start);a.router.add_get(PREFIX+'sso/{kind:entra|oidc}/callback',self.sso_callback)
        a.router.add_get(PREFIX+'theme/{name}',self.theme);a.router.add_get(PREFIX+'{name}',self.asset);return a
if __name__=='__main__':
    logging.basicConfig(level=logging.INFO,format='%(message)s');web.run_app(Store().app(),host=HXS.BIND,port=8449,access_log=None)
