"""Managed SSH trust: only authenticated enrolled Linux identities, no arbitrary destinations."""
import base64, json, os, pathlib, re, secrets, struct, tempfile, threading, time, subprocess
from contextlib import suppress
import hxsettings as HXS
CONF=pathlib.Path('/etc/hyperx-rmm/remote'); MANAGED=CONF/'managed'; POLICY=CONF/'trust-policy.json'; LOCK=threading.RLock()
LEASE=600; NAME=re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
def key(v):
    if not isinstance(v,str) or len(v)>200:raise ValueError('Invalid key')
    a=v.split(' ')
    if len(a)!=2 or a[0]!='ssh-ed25519':raise ValueError('Ed25519 public key required')
    raw=base64.b64decode(a[1],validate=True)
    if len(raw)!=51 or raw[:19]!=struct.pack('>I',11)+b'ssh-ed25519'+struct.pack('>I',32):raise ValueError('Invalid key blob')
    return 'ssh-ed25519 '+base64.b64encode(raw).decode()
def read(path):return json.loads(path.read_text())
def put(path,content):
    fd,tmp=tempfile.mkstemp(dir=MANAGED,prefix='.trust-')
    try:
        with os.fdopen(fd,'w') as f:
            f.write(content);f.flush();os.fchmod(f.fileno(),0o640);os.fchown(f.fileno(),-1,MANAGED.stat().st_gid);os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        with suppress(FileNotFoundError):os.unlink(tmp)
def handle(host,kind,r,registry):
    if kind=='windows':
        from windows_password import report
        with LOCK:return report(host,kind,r,registry,CONF,MANAGED,put)
    if not NAME.fullmatch(host) or kind!='linux' or registry.get(host,{}).get('kind')!='linux' or r.get('host')!=host or r.get('kind')!=kind:raise ValueError('Identity mismatch')
    v=r.get('agent_version')  # 1.4.6 and every later release
    if not isinstance(v,str) or not re.fullmatch(r'(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})',v) or tuple(map(int,v.split('.')))<(1,0,0):raise ValueError('Unsupported provisioning agent')
    identity=registry[host]['key']; now=int(time.time()); path=MANAGED/(host+'.json')
    with LOCK:
        old=read(path) if path.exists() else {};phase=r.get('phase')
        policy=read(POLICY);pub=key(policy['public_key'])
        if policy.get('enabled') is not True or r.get('disabled') is True:
            if old:old.update(ready_until=0,status='disabled',pending=None);put(path,json.dumps(old))
            return {'allowed':False}
        pin=key(r.get('host_key'))
        # Never automatically replace a previously pinned host or its enrolled identity.
        if old and (old.get('identity')!=identity or old.get('host_key')!=pin):
            old.update(ready_until=0,status='identity_changed',pending=None);put(path,json.dumps(old));return {'allowed':False}
        if phase=='request':
            # A previously manually verified Ed25519 key is also authoritative.
            manual=CONF/'known_hosts'
            if manual.is_file():
                lookup=subprocess.run(['/usr/bin/ssh-keygen','-F',HXS.host_address(host),'-f',str(manual)],capture_output=True,text=True,timeout=5)
                if lookup.returncode not in (0,1):raise ValueError('Existing known_hosts lookup failed')
                for line in lookup.stdout.splitlines():
                    fields=line.split()
                    if line.startswith('#') or len(fields)<3:continue
                    if fields[0].startswith('@'):raise ValueError('Existing host-key policy needs review')
                    if fields[1]=='ssh-ed25519' and key(' '.join(fields[1:3]))!=pin:
                        if old:old.update(ready_until=0,status='manual_pin_conflict',pending=None);put(path,json.dumps(old))
                        return {'allowed':False}
            if not old:old=dict(identity=identity,host_key=pin,ready_until=0,status='pending')
            token=secrets.token_hex(16);expires=now+LEASE;old['pending']={'token':token,'expires':expires};put(path,json.dumps(old))
            return {'allowed':True,'public_key':pub,'expires':expires,'token':token}
        if phase=='installed':
            p=old.get('pending') or {}
            if not p or p.get('token')!=r.get('token') or p['expires']<=now:raise ValueError('Lease acknowledgement invalid')
            old.update(ready_until=p['expires'],status='ready',pending=None,reported=now)
            put(MANAGED/(host+'.known_hosts'),HXS.host_address(host)+' '+pin+'\n');put(path,json.dumps(old));return {'ok':True}
        raise ValueError('Invalid phase')
