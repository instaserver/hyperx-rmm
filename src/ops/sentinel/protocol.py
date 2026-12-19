"""Sentinel agent protocol. No network or execution privilege in the receiver."""
import base64, binascii, fcntl, json, math, os, pathlib, re, stat, struct, tempfile, time
HOME=pathlib.Path('/var/lib/hxsentinel')
AUTH=HOME/'.ssh/authorized_keys'
INBOX=HOME/'inbox'
BIN='/opt/hxrmm/ops/sentinel/receiver.py'
HOST=re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
ENTRY=re.compile(r'restrict,command="/usr/bin/python3 '+re.escape(BIN)+r' report ([A-Z0-9][A-Z0-9-]*) (linux|windows|macos)" ssh-ed25519 ([A-Za-z0-9+/=]+) sentinel-agent\Z')
BOOT=re.compile(r'restrict,command="/usr/bin/python3 '+re.escape(BIN)+r' enroll" ssh-ed25519 ([A-Za-z0-9+/=]+) sentinel-bootstrap\Z')
# HX RMM SCALE 1.0: tested capacity of one server (docs/INSTALL.md, "Server size"). Every online agent holds one SSH
# session and one receiver process for its command channel, about 10 MB of memory, so 2,000 agents need about 20 GB.
MAX_AGENTS=2000
REGISTRY_MAX=4*1048576  # authorized_keys: about 190 bytes per agent
INBOX_MAX=2*1048576 # stored reports; inventories are the largest
# HX HELP 1.0.0: help requests from the HX Help app wait in inbox/help (one file per request) until
# hxrmm-help.timer (root, hxhelp.py sync) takes them. HELP_OUT holds, per device, what the app may show:
# the end-user settings and that device's requests with the replies meant for the person (written by root).
HELP_INBOX=INBOX/'help'
HELP_OUT=HOME/'help'
HELP_PENDING=20      # requests from one device waiting to be taken; more are refused until the timer has run
# HX ANTIVIRUS 1.0: HX Anti-Virus reports (engine state and detections) wait in inbox/av, one file per report, until
# hxrmm-av.timer (root, hxav.py sync) takes them. AV_OUT holds the signature bundle and, per device, whether
# protection is on and its policy (written by root); the agent fetches them with mode "av_status".
AV_INBOX=INBOX/'av'
AV_OUT=HOME/'av'
AV_PENDING=40        # reports from one device waiting to be taken
AV_BUNDLE_MAX=9*1048576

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

_REG={'c':(None,None,None)}   # (file key, parse, host -> kind), replaced as one value so threads never see a mix
def registry():
    """(lines, agents, bootstrap keys) from authorized_keys. The file is always replaced, never edited in place, so its
    parse is kept until its inode, size or time changes: the command channel asks once per agent every few seconds."""
    lines,agents,bootstrap=_parsed()
    return list(lines),{h:dict(r) for h,r in agents.items()},list(bootstrap)

def _parsed():
    st=os.lstat(AUTH)
    key=(st.st_ino,st.st_size,st.st_mtime_ns,str(AUTH))
    c=_REG['c']
    if c[0]==key: return c[1]
    lines=read_text(AUTH,REGISTRY_MAX).splitlines(); agents={}; bootstrap=[]
    for l in lines:
        if not l: continue
        b=BOOT.fullmatch(l)
        if b: bootstrap.append(b[1]); continue
        m=ENTRY.fullmatch(l); need(m is not None,'Unexpected authorized_keys entry')
        host,kind,key_=m.groups(); need(HOST.fullmatch(host) and host not in agents,'Invalid registry')
        agents[host]={'kind':kind,'key':key_}
    need(len(bootstrap)<=1 and len(agents)<=MAX_AGENTS,'Registry limit exceeded')
    c=(key,(tuple(lines),agents,tuple(bootstrap)),{h:r['kind'] for h,r in agents.items()})
    _REG['c']=c
    return c[1]

def enrolled():
    _parsed(); c=_REG['c']; return dict(c[2])

def locked():
    # Separate inode: the authorized_keys file is atomically replaced.
    fd=os.open(HOME/'.ssh/registry.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    if os.geteuid()==0:
        # Root tools (ctl.py) share the lock with the receiver, which runs as the sentinel user: keep it theirs.
        import pwd; u=pwd.getpwnam('hxsentinel'); os.fchown(fd,u.pw_uid,u.pw_gid)
    f=os.fdopen(fd,'r+'); fcntl.flock(f,fcntl.LOCK_EX); return f

# HX RMM LICENSE 1.0: the license module (hxrmm-license.timer, root) decides whether new agents may enroll and writes it
# here; this receiver has no network access, so it only reads the decision. A missing or unreadable file never blocks
# enrollment. Agents already enrolled (and replacements of their key) are never refused for the license.
LICENSE_GATE=HOME/'license.json'
def license_gate(count):
    try: g=read_json(LICENSE_GATE,16384)
    except (OSError,ValueError,TypeError): return
    if not isinstance(g,dict) or g.get('schema')!=1: return
    msg=g.get('message') if isinstance(g.get('message'),str) and g.get('message') else 'The HX RMM license does not allow more devices'
    need(g.get('enroll_open') is not False,msg[:300])
    cap=g.get('max_registered')
    need(type(cap) is not int or count<cap,msg[:300] or 'The HX RMM license does not allow more devices')

def enroll(r):
    host=r.get('host'); kind=r.get('kind'); need(isinstance(host,str) and HOST.fullmatch(host) and kind in ('linux','windows','macos'),'Invalid agent identity')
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
        license_gate(len(agents))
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

# HX POSTURE 1.0: read-only security posture, sent by agents at most once an hour. A section that does not validate is
# stored as None (shown as "No data") and never rejects the rest of the report.
POSTURE_SECTIONS={'windows':('defender','firewall','bitlocker','secure_boot','admins'),'linux':('firewall','encryption','secure_boot','admins','updates'),
                  'macos':('firewall','filevault','sip','gatekeeper','admins','updates')}
POSTURE_MOUNTS=('/','/home','/var','/srv','swap')
SID=re.compile(r'(S-1-[0-9]{1,14}(-[0-9]{1,10}){1,15})?\Z')
UNIX_NAME=re.compile(r'%?[A-Za-z0-9_.@\\ $+-]{1,64}\Z')
def text(v,n,empty=True):
    need(isinstance(v,str) and len(v)<=n and (empty or v) and all(ord(c)>=32 and ord(c)!=127 for c in v),'Invalid posture text'); return v
def flag(v,none=False):
    need(type(v) is bool or (none and v is None),'Invalid posture flag'); return v
def whole(v,lo,hi,none=False):
    if none and v is None: return None
    need(type(v) is int and lo<=v<=hi,'Invalid posture number'); return v
def rows(v,limit):
    need(isinstance(v,list) and len(v)<=limit,'Invalid posture list'); return v
def posture_defender(v):
    need(isinstance(v,dict),'Invalid Defender data'); d={'present':flag(v.get('present'))}
    for k in ('antivirus','realtime','tamper'):
        if k in v: d[k]=flag(v[k],True)
    for k in ('mode','signature_version'):
        if v.get(k) is not None: d[k]=text(v[k],40)
    d['signature_age_hours']=whole(v.get('signature_age_hours'),0,876000,True)
    d['others']=[]
    for o in rows(v.get('others',[]),10):
        need(isinstance(o,dict),'Invalid antivirus product'); d['others'].append(dict(name=text(o.get('name'),80,False),enabled=flag(o.get('enabled')),current=flag(o.get('current'))))
    return d
def posture_firewall(v,kind):
    need(isinstance(v,dict),'Invalid firewall data')
    if kind=='macos':  # HX MACOS 1.0: the application firewall
        return dict(enabled=flag(v.get('enabled')),stealth=flag(v.get('stealth')),block_all=flag(v.get('block_all')))
    if kind=='linux':
        need(v.get('ufw') in ('active','inactive','absent','unknown') and v.get('firewalld') in ('running','stopped','absent') and v.get('input') in ('drop','accept','none','unknown'),'Invalid firewall state')
        return dict(ufw=v['ufw'],firewalld=v['firewalld'],input=v['input'],rules=whole(v.get('rules'),0,10**6))
    p=v.get('profiles'); need(isinstance(p,dict) and set(p)<={'Domain','Private','Public'},'Invalid firewall profiles')
    active=rows(v.get('active',[]),3); need(all(x in ('Domain','Private','Public') for x in active),'Invalid network profile')
    out={}
    for name,x in p.items():
        need(isinstance(x,dict),'Invalid firewall profile'); out[name]=dict(enabled=flag(x.get('enabled')),inbound=text(x.get('inbound',''),20))
    return dict(profiles=out,active=sorted(set(active)))
def posture_bitlocker(v):
    need(isinstance(v,dict),'Invalid BitLocker data'); out=dict(available=flag(v.get('available')),volumes=[])
    for x in rows(v.get('volumes',[]),26):
        need(isinstance(x,dict) and isinstance(x.get('mount'),str) and re.fullmatch(r'[A-Z]:',x['mount']),'Invalid BitLocker volume')
        out['volumes'].append(dict(mount=x['mount'],os=flag(x.get('os')),protection=whole(x.get('protection'),0,2),conversion=whole(x.get('conversion'),0,5,True)))
    return out
def posture_encryption(v):
    out=[]
    for x in rows(v,16):
        need(isinstance(x,list) and len(x)==2 and x[0] in POSTURE_MOUNTS and x[1] in ('luks','dm-crypt','zfs','none','unknown'),'Invalid encryption row'); out.append(list(x))
    return out
def posture_admins(v,kind):
    need(isinstance(v,dict),'Invalid administrator data')
    if kind=='windows':
        members=[]
        for m in rows(v.get('members'),100):
            need(isinstance(m,dict),'Invalid member')
            members.append(dict(name=text(m.get('name'),120,False),type=text(m.get('type',''),20),source=text(m.get('source',''),20),sid=text(m.get('sid',''),100)))
            need(SID.fullmatch(members[-1]['sid']) is not None,'Invalid SID')
        return dict(members=members,domain_controller=flag(v.get('domain_controller',False)))
    g=v.get('groups'); need(isinstance(g,dict) and set(g)<={'sudo','wheel','admin'},'Invalid administrator groups')
    if kind=='macos': v=dict(v,uid0=[],sudoers=[])
    def name(x):
        need(isinstance(x,str) and UNIX_NAME.fullmatch(x) is not None,'Invalid account name'); return x
    sudoers=[]
    for x in rows(v.get('sudoers',[]),100):
        need(isinstance(x,list) and len(x)==2,'Invalid sudoers row'); sudoers.append([name(x[0]),flag(x[1])])
    return dict(groups={k:[name(x) for x in rows(m,100)] for k,m in g.items()},uid0=[name(x) for x in rows(v.get('uid0',[]),20)],sudoers=sudoers)
def posture_updates(v):
    need(isinstance(v,dict) and v.get('manager') in ('apt','dnf','other','softwareupdate'),'Invalid update data')
    return dict(manager=v['manager'],installed=flag(v.get('installed')),enabled=flag(v.get('enabled'),True),detail=text(v.get('detail',''),200))
def secure_boot(v,kind):
    need(v in ('on','off','bios','unknown')+(('container',) if kind=='linux' else ()),'Invalid Secure Boot state'); return v
def validate_posture(r,host,kind,now):
    d=dict(host=host,kind=kind,mode='posture',sampled=num(r.get('sampled'),now-3600,now+300),received=now,version=string(r.get('version'),32))
    state=lambda *ok:(lambda v:v if v in ok else (_ for _ in ()).throw(ValueError('Invalid state')))
    check={'defender':posture_defender,'bitlocker':posture_bitlocker,'encryption':posture_encryption,'updates':posture_updates,
           'filevault':state('on','off','encrypting','decrypting','unknown'),'sip':state('on','off','unknown'),'gatekeeper':state('on','off','unknown'),
           'firewall':lambda v:posture_firewall(v,kind),'admins':lambda v:posture_admins(v,kind),
           'secure_boot':lambda v:secure_boot(v,kind)}
    for k in POSTURE_SECTIONS[kind]:
        try: d[k]=None if r.get(k) is None else check[k](r[k])
        except (ValueError,TypeError,AttributeError): d[k]=None
    if kind=='linux': d['container']=r.get('container') is True
    return d

# HX OS REPORT: optional operating system description. Text only; a bad field is dropped and never blocks the heartbeat.
OS_FIELDS=('id','name','version_id','pretty','product','product_version','caption','version','build','display_version')
def validate_os(raw):
    if not isinstance(raw,dict):return {}
    out={}
    for k in OS_FIELDS:
        try:out[k]=string(raw[k],120)
        except (KeyError,ValueError,TypeError):pass
    return out

# HX REMOTE EXTRAS 1.0.0: network adapters (MAC and IPv4 networks) for Wake-on-LAN. Optional; a bad entry is dropped
# and never blocks the heartbeat.
MAC=re.compile(r'[0-9a-f]{2}(?::[0-9a-f]{2}){5}\Z')
def validate_nics(raw):
    import ipaddress
    out=[]
    if not isinstance(raw,list):return out
    for n in raw[:8]:
        try:
            mac=n['mac'].lower()
            if not MAC.fullmatch(mac) or mac in ('00:00:00:00:00:00','ff:ff:ff:ff:ff:ff') or int(mac[:2],16)&1:continue
            nets=[str(ipaddress.IPv4Interface(c)) for c in n.get('ipv4',[])[:4] if isinstance(c,str) and len(c)<=18 and '/' in c]
            out.append({'name':string(n.get('name') or mac,64),'mac':mac,'ipv4':nets})
        except (KeyError,ValueError,TypeError,AttributeError):continue
    return out

# HX INVENTORY 1.0: installed software, kernel, Windows update level and hardware. Sent after each patch scan.
INVENTORY_LIMITS={'packages':8000,'programs':4000,'hotfixes':1000}
INVENTORY_OS=('id','version_id','name','pretty','product','product_version','version_codename','id_like','caption','version','build','ubr','display_version','edition','installation','arch')
INVENTORY_HW=('vendor','model','serial','bios','bios_date','cpu')
KB=re.compile(r'KB[0-9]{1,9}\Z')
def field(v,n=120,empty=True):
    need(isinstance(v,str) and len(v)<=n and (empty or v) and all(ord(c)>=32 and ord(c)!=127 for c in v),'Invalid inventory text'); return v
def validate_inventory(r,d,kind):
    manager=r.get('manager'); need(manager in {'windows':('windows',),'macos':('macos',)}.get(kind,('dpkg','rpm','pacman','portage','none')),'Invalid package manager')
    d.update(manager=manager,truncated=r.get('truncated') is True,packages=[],programs=[],hotfixes=[],kernel='',os={},hardware={})
    if kind in ('linux','macos'):   # macOS: applications as [name, version, source]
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

# HX CONFIG CHECKS 1.0: read-only configuration facts ({"facts": {key: value}}) for detection templates and baseline
# checks. Keys come from a fixed list in the agents; a value is text, a number, true/false, null or a list of text.
FACT_KEY=re.compile(r'[A-Za-z0-9_.:/@-]{1,100}')
def validate_config(r,host,kind,now):
    d=dict(host=host,kind=kind,mode='config',sampled=num(r.get('sampled'),now-3600,now+300),received=now,version=string(r.get('version'),32),facts={})
    f=r.get('facts'); need(isinstance(f,dict) and len(f)<=600,'Invalid configuration facts')
    for k,v in f.items():
        if not (isinstance(k,str) and FACT_KEY.fullmatch(k)): continue
        if v is None or type(v) is bool: d['facts'][k]=v
        elif type(v) is int and -2**53<v<2**53: d['facts'][k]=v
        elif isinstance(v,str) and len(v)<=600: d['facts'][k]=''.join(c if c.isprintable() else ' ' for c in v)
        elif isinstance(v,list) and len(v)<=400 and all(isinstance(x,str) and len(x)<=200 for x in v): d['facts'][k]=[''.join(c if c.isprintable() else ' ' for c in x) for x in v]
    return d

# HX HELP 1.0.0: a request for help typed by the person signed in on the device (HX Help app). The account comes
# from the owner of the file the app dropped for the agent (Windows SID / Linux uid), never from the app's own claim.
HELP_ID=re.compile(r'[0-9a-f]{32}\Z')
HELP_SID=re.compile(r'(?:S-1-[0-9]{1,14}(?:-[0-9]{1,10}){1,15}|uid:[0-9]{1,10})\Z')
HELP_URGENCY=('low','normal','high')
HELP_SHOT=700*1024   # screenshot bytes after base64 decoding
def help_text(v,n,empty=True):
    need(isinstance(v,str),'Invalid help text')
    v=v.replace('\r\n','\n').replace('\r','\n').strip()
    need(len(v)<=n and (empty or v) and all(c in '\n\t' or (ord(c)>=32 and ord(c)!=127 and not 0xD800<=ord(c)<=0xDFFF) for c in v),'Invalid help text')
    return v
def help_line(v,n,empty=True):
    v=' '.join(help_text(v,n,empty).split()); return v
def validate_help(r,host,kind,now):
    rid=r.get('id'); need(isinstance(rid,str) and HELP_ID.fullmatch(rid),'Invalid help request id')
    sid=r.get('sid'); need(isinstance(sid,str) and HELP_SID.fullmatch(sid) and (sid.startswith('uid:'))==(kind=='linux'),'Invalid account id')
    urgency=r.get('urgency','normal'); need(urgency in HELP_URGENCY,'Invalid urgency')
    d=dict(host=host,kind=kind,mode='help',id=rid,sampled=num(r.get('sampled'),now-7*86400,now+300),received=now,version=string(r.get('version'),32),
           user=help_line(r.get('user'),120,False),sid=sid,subject=help_line(r.get('subject'),120,False),message=help_text(r.get('message',''),4000),
           urgency=urgency,contact={},device={},screenshot=None)
    c=r.get('contact') or {}; need(isinstance(c,dict) and set(c)<={'phone','email'},'Invalid contact')
    if c.get('phone'): d['contact']['phone']=help_line(c['phone'],40)
    if c.get('email'):
        e=help_line(c['email'],120); need(re.fullmatch(r'[^@\s]{1,64}@[^@\s]{1,120}',e),'Invalid e-mail address'); d['contact']['email']=e
    dev=r.get('device') or {}
    if isinstance(dev,dict):   # what the app saw on the device; optional, a bad field is dropped
        for k,n in (('os',120),('session',40),('domain',120)):
            try: d['device'][k]=help_line(dev[k],n,False)
            except (KeyError,ValueError,TypeError): pass
        ips=dev.get('ip')
        if isinstance(ips,list): d['device']['ip']=[x for x in ips[:8] if isinstance(x,str) and re.fullmatch(r'[0-9a-fA-F.:]{2,45}',x)]
        if type(dev.get('uptime')) in (int,float) and 0<=dev['uptime']<10**9: d['device']['uptime']=int(dev['uptime'])
    shot=r.get('screenshot')
    if shot is not None:
        need(isinstance(shot,dict) and shot.get('type') in ('jpeg','png') and isinstance(shot.get('data'),str) and len(shot['data'])<=(HELP_SHOT*4)//3+4,'Invalid screenshot')
        try: raw=base64.b64decode(shot['data'],validate=True)
        except (ValueError,binascii.Error): raise ValueError('Invalid screenshot')
        magic=b'\xff\xd8\xff' if shot['type']=='jpeg' else b'\x89PNG\r\n\x1a\n'
        need(0<len(raw)<=HELP_SHOT and raw.startswith(magic),'Invalid screenshot')
        d['screenshot']={'type':shot['type'],'data':shot['data']}
    return d

# HX HYPER-V 1.0: a Hyper-V host's VMs, read-only, from the Windows agent. A bad VM row is dropped, never the report.
HYPERV_ID=re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z')
HYPERV_IP=re.compile(r'[0-9a-fA-F.:]{3,45}\Z')
def validate_hyperv(r,host,kind,now):
    need(kind=='windows','Hyper-V reports come from Windows agents')
    d=dict(host=host,kind=kind,mode='hyperv',sampled=num(r.get('sampled'),now-3600,now+300),received=now,version=string(r.get('version'),32),vms=[])
    rows=r.get('vms'); need(isinstance(rows,list) and len(rows)<=300,'Invalid Hyper-V VM list')
    def count(v,hi):
        return v if type(v) is int and 0<=v<=hi else None
    for v in rows:
        try:
            need(isinstance(v,dict) and isinstance(v.get('id'),str) and HYPERV_ID.fullmatch(v['id']),'Invalid VM id')
            o=v.get('oldest_checkpoint')
            d['vms'].append(dict(id=v['id'].lower(),name=string(v.get('name'),128),state=string(v.get('state'),30),cpus=count(v.get('cpus'),4096),
                                 memory_mb=count(v.get('memory_mb'),2**31),uptime=count(v.get('uptime'),10**10),
                                 heartbeat=text(v.get('heartbeat') or '',40),replication=text(v.get('replication') or '',30),
                                 checkpoints=count(v.get('checkpoints'),100000),oldest_checkpoint=o if type(o) is int and 0<o<now+86400 else None,
                                 guest_host=text(v.get('guest_host') or '',253),generation=count(v.get('generation'),9),config_version=text(v.get('config_version') or '',10),
                                 ips=[x for x in (v.get('ips') or [])[:8] if isinstance(x,str) and HYPERV_IP.fullmatch(x)] if isinstance(v.get('ips'),list) else []))
        except (ValueError,TypeError,AttributeError): continue
    return d

# HX ANTIVIRUS 1.0: one HX Anti-Virus report: the engine's state and new detections. A bad event is dropped, never the
# report; identity comes from the forced command.
AV_ID=re.compile(r'[0-9a-f]{32}\Z'); AV_SHA=re.compile(r'[0-9a-f]{64}\Z'); AV_REV=re.compile(r'[0-9a-f]{1,32}\Z')
AV_TYPES=('file','process','behavior','canary','exec'); AV_SEV=('low','medium','high','critical')
AV_ACTIONS=('quarantined','blocked','killed','alerted','deleted','failed','isolated')
def av_text(v,n):
    if v is None: return ''
    need(isinstance(v,str),'Invalid text')
    v=''.join(c if c.isprintable() else ' ' for c in v).strip()
    return v[:n]
def av_int(v,lo,hi):
    return v if type(v) is int and lo<=v<=hi else None
def av_scan(v,now):
    if not isinstance(v,dict): return None
    return dict(id=v['id'] if isinstance(v.get('id'),str) and AV_ID.fullmatch(v['id']) else '',type=v.get('type') if v.get('type') in ('quick','full','custom') else 'quick',
                started=av_int(v.get('started'),0,int(now)+86400),finished=av_int(v.get('finished'),0,int(now)+86400),files=av_int(v.get('files'),0,10**10),
                detections=av_int(v.get('detections'),0,10**7),state=v.get('state') if v.get('state') in ('running','completed','failed','stopped') else 'completed',
                error=av_text(v.get('error'),200),by=av_text(v.get('by'),40))
def validate_av(r,host,kind,now):
    need(kind in ('linux','windows'),'HX Anti-Virus runs on Windows and Linux agents')
    d=dict(host=host,kind=kind,mode='av',sampled=num(r.get('sampled'),now-7*86400,now+300),received=now,version=string(r.get('version'),32),state={},events=[])
    st=r.get('state'); need(isinstance(st,dict),'Invalid engine state')
    s=d['state']
    s['engine']=st.get('engine') if st.get('engine') in ('running','starting','stopped','error') else 'error'
    for k in ('realtime','behavior','isolated','canaries_on'): s[k]=st.get(k) is True
    s['block_exec']=st.get('block_exec') if type(st.get('block_exec')) is bool else None
    s['signatures']=st['signatures'] if isinstance(st.get('signatures'),str) and AV_REV.fullmatch(st['signatures']) else ''
    for k,hi in (('hashes',10**7),('rules',10**5),('behaviors',10**5),('watched',10**7),('canaries',10**4),('isolated_at',int(now)+86400),('started',int(now)+86400)): s[k]=av_int(st.get(k),0,hi)
    for k,n in (('isolation_error',200),('realtime_error',200),('block_error',200),('engine_error',200)): s[k]=av_text(st.get(k),n)
    s['last_scan']=av_scan(st.get('last_scan'),now); s['scan']=av_scan(st.get('scan'),now)
    q=st.get('quarantine') or []; need(isinstance(q,list),'Invalid quarantine'); s['quarantine']=[]
    for x in q[:500]:
        if isinstance(x,dict) and isinstance(x.get('id'),str) and AV_ID.fullmatch(x['id']):
            s['quarantine'].append(dict(id=x['id'],path=av_text(x.get('path'),1024),sha256=x['sha256'] if isinstance(x.get('sha256'),str) and AV_SHA.fullmatch(x['sha256']) else '',
                                        size=av_int(x.get('size'),0,2**50),at=av_int(x.get('at'),0,int(now)+86400),name=av_text(x.get('name'),160)))
    ev=r.get('events') or []; need(isinstance(ev,list) and len(ev)<=300,'Invalid event list')
    for e in ev:
        try:
            need(isinstance(e,dict) and isinstance(e.get('id'),str) and AV_ID.fullmatch(e['id']) and e.get('type') in AV_TYPES and e.get('severity') in AV_SEV,'Invalid event')
            sh=e.get('sha256') or ''; need(isinstance(sh,str) and (sh=='' or AV_SHA.fullmatch(sh)),'Invalid hash')
            t=e.get('technique') or ''; need(isinstance(t,str) and (t=='' or re.fullmatch(r'T[0-9]{4}(?:\.[0-9]{3})?',t)),'Invalid technique')
            d['events'].append(dict(id=e['id'],at=num(e.get('at'),now-30*86400,now+300),type=e['type'],severity=e['severity'],rule=av_text(e.get('rule'),64),
                                    name=av_text(e.get('name'),160),path=av_text(e.get('path'),1024),sha256=sh,size=av_int(e.get('size'),0,2**50),
                                    pid=av_int(e.get('pid'),0,2**32),process=av_text(e.get('process'),260),cmdline=av_text(e.get('cmdline'),2000),
                                    user=av_text(e.get('user'),120),action=e.get('action') if e.get('action') in AV_ACTIONS else 'alerted',
                                    detail=av_text(e.get('detail'),500),technique=t))
        except (ValueError,TypeError): continue
    return d

def validate(r,host,kind,now):
    need(isinstance(r,dict) and r.get('host')==host and r.get('kind')==kind,'Agent identity mismatch')
    if r.get('mode')=='help': return validate_help(r,host,kind,now)  # HX HELP 1.0.0
    if r.get('mode')=='posture': return validate_posture(r,host,kind,now)  # HX POSTURE 1.0
    if r.get('mode')=='config': return validate_config(r,host,kind,now)  # HX CONFIG CHECKS 1.0
    if r.get('mode')=='hyperv': return validate_hyperv(r,host,kind,now)  # HX HYPER-V 1.0
    if r.get('mode')=='av': return validate_av(r,host,kind,now)  # HX ANTIVIRUS 1.0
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
        d['nics']=validate_nics(r.get('nics'))
    return d

def receive(r,host,kind,now=None):
    now=time.time() if now is None else now; d=validate(r,host,kind,now)
    with locked():
        need(registry()[1].get(host,{}).get('kind')==kind,'Agent no longer enrolled')
        if d['mode']=='help':   # HX HELP 1.0.0: one file per request; the same request sent again is accepted once
            path=HELP_INBOX/(host+'.'+d['id']+'.json')
            if not path.exists():
                need(sum(1 for _ in HELP_INBOX.glob(host+'.*.json'))<HELP_PENDING,'Too many help requests waiting')
                atomic(path,json.dumps(d,allow_nan=False))
            return host
        if d['mode']=='av':   # HX ANTIVIRUS 1.0: one file per report (each carries detections); bounded per device
            need(sum(1 for _ in AV_INBOX.glob(host+'.*.json'))<AV_PENDING,'Too many reports waiting')
            atomic(AV_INBOX/('%s.%015.4f.%s.json'%(host,d['sampled'],os.urandom(4).hex())),json.dumps(d,allow_nan=False))
            return host
        path=INBOX/(host+'.'+d['mode']+'.json')
        if path.exists():
            old=read_json(path,INBOX_MAX); need(d['sampled']>=old['sampled'],'Out-of-order report')
        atomic(path,json.dumps(d,allow_nan=False))
    return host

def help_status(host,kind):
    """HX HELP 1.0.0: what the HX Help app on this device may show (written by hxhelp.py sync)."""
    need(registry()[1].get(host,{}).get('kind')==kind,'Agent no longer enrolled')
    try: d=read_json(HELP_OUT/(host+'.json'),65536)
    except FileNotFoundError: d=None
    return d if isinstance(d,dict) else {'schema':1,'enabled':False}

def av_status(host,kind,r):
    """HX ANTIVIRUS 1.0: whether protection is on for this device, its policy, and the signature bundle when the agent's
    copy (r['have']) is not the current one (written by hxav.py sync)."""
    need(registry()[1].get(host,{}).get('kind')==kind and kind in ('linux','windows'),'Agent no longer enrolled')
    have=r.get('have',''); need(isinstance(have,str) and len(have)<=32,'Invalid revision')
    try: d=read_json(AV_OUT/(host+'.json'),65536)
    except FileNotFoundError: d=None
    if not isinstance(d,dict) or d.get('enabled') is not True: return {'schema':1,'enabled':False}
    if d.get('signatures')!=have:
        try:
            b=read_json(AV_OUT/'signatures.json',AV_BUNDLE_MAX)
            if isinstance(b,dict) and b.get('revision')==d.get('signatures'): d['bundle']=b
        except FileNotFoundError: pass
    return d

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
