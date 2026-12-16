"""Sentinel agent protocol. No network or execution privilege in the receiver."""
import base64, binascii, fcntl, json, math, os, pathlib, re, stat, struct, tempfile, time
HOME=pathlib.Path('/var/lib/hxsentinel')
AUTH=HOME/'.ssh/authorized_keys'
INBOX=HOME/'inbox'
BIN='/opt/hyperx-rmm/ops/sentinel/receiver.py'
HOST=re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
ENTRY=re.compile(r'restrict,command="/usr/bin/python3 '+re.escape(BIN)+r' report ([A-Z0-9][A-Z0-9-]*) (linux|windows)" ssh-ed25519 ([A-Za-z0-9+/=]+) sentinel-agent\Z')
BOOT=re.compile(r'restrict,command="/usr/bin/python3 '+re.escape(BIN)+r' enroll" ssh-ed25519 ([A-Za-z0-9+/=]+) sentinel-bootstrap\Z')
MAX_AGENTS=500
INBOX_MAX=2*1048576 # stored reports; inventories are the largest

def need(ok,msg):
    if not ok: raise ValueError(msg)

def read_text(path,limit=262144):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        need(stat.S_ISREG(os.fstat(f.fileno()).st_mode),'Not a regular file')
        data=f.read(limit+1); need(len(data)<=limit,'File too large'); return data.decode('utf-8-sig')

def read_json(path,limit=262144): return json.loads(read_text(path,limit))

def atomic(path,data,mode=0o600,owner=None):
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.sentinel-')
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as f:
            f.write(data); f.flush(); os.fchmod(f.fileno(),mode)
            if owner is not None: os.fchown(f.fileno(),*owner)
            os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def key_blob(value):
    need(isinstance(value,str) and len(value)<=512,'Invalid public key')
    p=value.strip().split(); need(len(p)>=2 and p[0]=='ssh-ed25519','Ed25519 key required')
    try: b=base64.b64decode(p[1],validate=True)
    except (ValueError,binascii.Error): raise ValueError('Invalid public key')
    need(len(b)==51 and b[:19]==struct.pack('>I',11)+b'ssh-ed25519'+struct.pack('>I',32),'Invalid SSH key blob')
    return base64.b64encode(b).decode()

def registry():
    lines=read_text(AUTH,1024*1024).splitlines(); agents={}; bootstrap=[]
    for l in lines:
        if not l: continue
        b=BOOT.fullmatch(l)
        if b: bootstrap.append(b[1]); continue
        m=ENTRY.fullmatch(l); need(m is not None,'Unexpected authorized_keys entry')
        host,kind,key=m.groups(); need(HOST.fullmatch(host) and host not in agents,'Invalid registry')
        agents[host]={'kind':kind,'key':key}
    need(len(bootstrap)<=1 and len(agents)<=MAX_AGENTS,'Registry limit exceeded')
    return lines,agents,bootstrap

def enrolled(): return {h:r['kind'] for h,r in registry()[1].items()}

def locked():
    # Separate inode: the authorized_keys file is atomically replaced.
    fd=os.open(HOME/'.ssh/registry.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    if os.geteuid()==0:
        # Root tools (ctl.py) share the lock with the receiver, which runs as the sentinel user: keep it theirs.
        import pwd; u=pwd.getpwnam('hxsentinel'); os.fchown(fd,u.pw_uid,u.pw_gid)
    f=os.fdopen(fd,'r+'); fcntl.flock(f,fcntl.LOCK_EX); return f

def enroll(r):
    host=r.get('host'); kind=r.get('kind'); need(isinstance(host,str) and HOST.fullmatch(host) and kind in ('linux','windows'),'Invalid agent identity')
    key=key_blob(r.get('public_key'))
    with locked():
        lines,agents,boots=registry(); need(bool(boots),'Enrollment disabled')
        need(key not in boots,'Bootstrap key cannot be agent identity')
        deny=HOME/'revoked.txt'
        need(not deny.exists() or host not in read_text(deny).splitlines(),'Host revoked')
        if host in agents:
            need(agents[host]=={'kind':kind,'key':key},'Identity already registered; existing key retained')
            return host
        need(len(agents)<MAX_AGENTS and all(x['key']!=key for x in agents.values()),'Agent limit or duplicate key')
        lines.append(f'restrict,command="/usr/bin/python3 {BIN} report {host} {kind}" ssh-ed25519 {key} sentinel-agent')
        atomic(AUTH,'\n'.join(lines)+'\n')
    return host

def num(v,lo,hi):
    need(type(v) in (int,float) and math.isfinite(v) and lo<=v<=hi,'Invalid numeric field'); return v

def pct(v): return None if v is None else round(num(v,0,100),2)
def string(v,n=120):
    need(isinstance(v,str) and 0<len(v)<=n and all(ord(c)>=32 and ord(c)!=127 for c in v),'Invalid text field'); return v

def pairs(v,allowed,limit=50):
    need(isinstance(v,dict) and len(v)<=limit,'Invalid checks')
    return {string(k):x for k,x in v.items() if x in allowed} if all(isinstance(x,str) and x in allowed for x in v.values()) else (_ for _ in ()).throw(ValueError('Invalid check state'))

# Optional advanced telemetry: bad optional rows never block the basic heartbeat.
ADVANCED_FIELDS={
    'interfaces':(64,{'rx_mbps':(0,1e8),'tx_mbps':(0,1e8)}),
    'disk_io':(64,{'read_mbps':(0,1e8),'write_mbps':(0,1e8),'read_iops':(0,1e10),'write_iops':(0,1e10),'read_ms':(0,1e9),'write_ms':(0,1e9)}),
    'processes':(30,{'pid':(1,2**32-1),'cpu_pct':(0,100),'rss_mb':(0,1e10)}),
    'sensors':(64,{'temp_c':(-100,250)}),
    'gpus':(48,{'util_pct':(0,100),'vram_mb':(0,1e9),'temp_c':(-100,250)})
}
def validate_advanced(raw):
    if not isinstance(raw,dict):return {}
    out={}
    for group,(limit,fields) in ADVANCED_FIELDS.items():
        rows=raw.get(group)
        if not isinstance(rows,list) or len(rows)>limit:continue
        checked=[]; rejected=0
        for row in rows:
            try:
                need(isinstance(row,dict),'Invalid advanced row')
                clean={'name':string(row.get('name'))}
                for k,(lo,hi) in fields.items():
                    v=row.get(k)
                    if k=='pid':need(type(v) is int,'Invalid process id')
                    clean[k]=None if v is None else round(num(v,lo,hi),3)
                checked.append(clean)
            except (ValueError,TypeError,OverflowError):rejected+=1
        out[group]=checked
        if rejected:out[group+'_rejected']=rejected
    return out

# HX OS REPORT: optional operating system description. Text only; a bad field is dropped and never blocks the heartbeat.
OS_FIELDS=('id','name','version_id','pretty','product','product_version','caption','version','build','display_version')
def validate_os(raw):
    if not isinstance(raw,dict):return {}
    out={}
    for k in OS_FIELDS:
        try:out[k]=string(raw[k],120)
        except (KeyError,ValueError,TypeError):pass
    return out

# HX INVENTORY 1.0: installed software, kernel, Windows update level and hardware. Sent after each patch scan.
INVENTORY_LIMITS={'packages':8000,'programs':4000,'hotfixes':1000}
INVENTORY_OS=('id','version_id','name','pretty','product','product_version','version_codename','id_like','caption','version','build','ubr','display_version','edition','installation','arch')
INVENTORY_HW=('vendor','model','serial','bios','cpu')
KB=re.compile(r'KB[0-9]{1,9}\Z')
def field(v,n=120,empty=True):
    need(isinstance(v,str) and len(v)<=n and (empty or v) and all(ord(c)>=32 and ord(c)!=127 for c in v),'Invalid inventory text'); return v
def validate_inventory(r,d,kind):
    manager=r.get('manager'); need(manager in (('windows',) if kind=='windows' else ('dpkg','rpm','none')),'Invalid package manager')
    d.update(manager=manager,truncated=r.get('truncated') is True,packages=[],programs=[],hotfixes=[],kernel='',os={},hardware={})
    if kind=='linux':
        rows=r.get('packages'); need(isinstance(rows,list) and len(rows)<=INVENTORY_LIMITS['packages'],'Invalid package list')
        for row in rows:
            need(isinstance(row,list) and len(row) in (3,5),'Invalid package row')
            d['packages'].append([field(row[0],120,False),field(row[1],120,False)]+[field(x,120) for x in row[2:]])
        d['kernel']=field(r.get('kernel',''),120)
    else:
        rows=r.get('programs'); need(isinstance(rows,list) and len(rows)<=INVENTORY_LIMITS['programs'],'Invalid program list')
        for row in rows:
            need(isinstance(row,list) and len(row)==4,'Invalid program row')
            d['programs'].append([field(row[0],160,False),field(row[1],60),field(row[2],120),field(row[3],8)])
        kbs=r.get('hotfixes',[]); need(isinstance(kbs,list) and len(kbs)<=INVENTORY_LIMITS['hotfixes'] and all(isinstance(x,str) and KB.fullmatch(x) for x in kbs),'Invalid hotfix list')
        d['hotfixes']=sorted(set(kbs))
    o=r.get('os') if isinstance(r.get('os'),dict) else {}
    for k in INVENTORY_OS:
        try: d['os'][k]=field(o[k],120,False)
        except (KeyError,ValueError,TypeError): pass
    hw=r.get('hardware') if isinstance(r.get('hardware'),dict) else {}
    for k in INVENTORY_HW:
        try: d['hardware'][k]=field(hw[k],120,False)
        except (KeyError,ValueError,TypeError): pass
    for k,hi in (('cores',4096),('memory_mb',2**31)):
        if type(hw.get(k)) is int and 0<hw[k]<=hi: d['hardware'][k]=hw[k]
    return d

def validate(r,host,kind,now):
    need(isinstance(r,dict) and r.get('host')==host and r.get('kind')==kind,'Agent identity mismatch')
    stamp=num(r.get('sampled'),now-3600,now+300)
    mode=r.get('mode'); need(mode in ('heartbeat','patch','inventory'),'Invalid report mode')
    d=dict(host=host,kind=kind,mode=mode,sampled=stamp,received=now)
    if mode=='inventory': return validate_inventory(r,d,kind)
    if mode=='patch':
        need(type(r.get('ok')) is bool,'Invalid scan state'); d.update(ok=r['ok'],pending=None,reboot=None,items=[])
        if r['ok']:
            need(type(r.get('pending')) is int and type(r.get('reboot')) is bool,'Invalid patch data')
            need(isinstance(r.get('items'),list) and len(r['items'])<=300,'Invalid item list')
            d.update(pending=num(r['pending'],0,100000),reboot=r['reboot'],items=[string(x,400) for x in r['items']])
    else:
        d.update(version=string(r.get('version'),32),cpu=pct(r.get('cpu')),memory=pct(r.get('memory')),uptime=num(r.get('uptime'),0,10**10) if r.get('uptime') is not None else None)
        disks=r.get('disks',{}); need(isinstance(disks,dict) and len(disks)<=64,'Invalid disks'); d['disks']={string(k):pct(v) for k,v in disks.items()}
        d['services']=pairs(r.get('services',{}),('running','stopped','unknown','not-installed'))
        d['checks']=pairs(r.get('checks',{}),('healthy','warning','critical','unknown'))
        net=r.get('network',{}); need(isinstance(net,dict) and set(net)<= {'rx','tx'},'Invalid network counters'); d['network']={k:num(v,0,2**64-1) for k,v in net.items()}
        d['advanced']=validate_advanced(r.get('advanced'))
        d['os']=validate_os(r.get('os'))
    return d

def receive(r,host,kind,now=None):
    now=time.time() if now is None else now; d=validate(r,host,kind,now)
    with locked():
        need(registry()[1].get(host,{}).get('kind')==kind,'Agent no longer enrolled')
        path=INBOX/(host+'.'+d['mode']+'.json')
        if path.exists():
            old=read_json(path,INBOX_MAX); need(d['sampled']>=old['sampled'],'Out-of-order report')
        atomic(path,json.dumps(d,allow_nan=False))
    return host

def report(host,mode):
    try: return read_json(INBOX/(host+'.'+mode+'.json'),INBOX_MAX)
    except (OSError,ValueError,TypeError): return None

def patch_level(pending,reboot):
    # Settings -> Warnings & thresholds: what pending updates and a required restart raise.
    import hxalerts as A
    levels=([A.level('patch.reboot')] if reboot else [])+([A.level('patch.pending')] if pending else [])
    return 'critical' if 'critical' in levels else 'warning' if 'warning' in levels else 'healthy'
def compliance_rows(old,now=None):
    now=time.time() if now is None else now; rows={x['name']:x for x in old}
    # Registry drives discovery; no manual hostname list or credential issuance.
    try: agents=enrolled()
    except (OSError,ValueError):
        print("Sentinel registry unavailable; retaining legacy patch observations")
        return old
    for host,kind in agents.items():
        r=report(host,'patch'); row=dict(name=host,kind=kind,level='unknown',status='Awaiting agent scan',pending=None,reboot=None,sampled=None,items=[])
        if r:
            row['sampled']=r.get('sampled')
            if not 0<=now-r['received']<=9*3600 or not -300<=now-r['sampled']<=9*3600: row['status']='Report stale'
            elif not r['ok']: row['status']='Scan unsuccessful'
            else: row.update(pending=r['pending'],reboot=r['reboot'],items=r['items'],level=patch_level(r['pending'],r['reboot']),status='Reboot required' if r['reboot'] else 'Updates available' if r['pending'] else 'No pending updates')
        # During migration preserve a fresh legacy scan until the new first scan arrives.
        if not r and host in rows and rows[host]['level'] in ('healthy','warning'): continue
        rows[host]=row
    return sorted(rows.values(),key=lambda r:(r['kind'],r['name']))
