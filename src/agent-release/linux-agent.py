#!/usr/bin/env python3
import json, os, pathlib, socket, subprocess, sys, time
BASE=pathlib.Path('/opt/hxagent'); HOST=socket.gethostname().split('.')[0].upper(); VERSION='2.0.0'
# HX RMM 2.0 moved the agent from /opt/hyperx-agent to /opt/hxagent, and its Help app and log with it. The first
# heartbeat of this version (as root) moves the folders and leaves a link at each old path, so a 1.x updater, unit or
# script that still names an old path keeps working; then it points the agent's units and helpers at the new paths.
LEGACY_DIRS=(('/opt/hyperx-agent','/opt/hxagent'),('/opt/hyperx-help','/opt/hxhelp'),('/var/lib/hyperx-help','/var/lib/hxhelp'))
def legacy_text(t):return t.replace('/opt/hyperx-agent','/opt/hxagent').replace('HyperX','HX')
def layout_migrate(root=''):
    """root: '' on a device; a test folder in the tests."""
    import glob
    for old,new in LEGACY_DIRS:
        old,new=root+old,root+new
        if os.path.isdir(old) and not os.path.islink(old) and not os.path.lexists(new):
            os.rename(old,new)
            try:os.symlink(new,old)
            except OSError:os.rename(new,old);raise
    agent=root+'/opt/hxagent';units=root+'/etc/systemd/system'
    if not os.path.isdir(agent) or os.path.islink(agent):return
    reload=False
    for f in sorted(glob.glob(units+'/hxagent-*.service')+glob.glob(units+'/hxagent-*.timer'))+[agent+'/run.py',agent+'/update.py']:
        try:t=pathlib.Path(f).read_text()
        except (OSError,UnicodeDecodeError):continue
        n=legacy_text(t) if f.startswith(units) else t.replace("'/opt/hyperx-agent'","'/opt/hxagent'")
        if n==t:continue
        tmp=f+'.hx-new';pathlib.Path(tmp).write_text(n);os.chmod(tmp,os.stat(f).st_mode&0o7777);os.replace(tmp,f);reload=reload or f.startswith(units)
    for old in ('/usr/share/applications/hyperx-help.desktop','/opt/hxhelp/hyperx-help'):
        if os.path.isfile(root+old) and not os.path.islink(root+old):os.unlink(root+old)
    log=root+'/var/log/hyperx-agent.log'
    if os.path.isfile(log) and not os.path.lexists(root+'/var/log/hxagent.log'):os.rename(log,root+'/var/log/hxagent.log')
    if reload and not root:subprocess.run(['/usr/bin/systemctl','daemon-reload'],timeout=30,capture_output=True)
    return reload
if __name__=='__main__' and sys.argv[1:2]==['heartbeat'] and os.geteuid()==0:
    try:layout_migrate()
    except Exception as e:print('Agent folders not moved:',type(e).__name__,str(e)[:160],file=sys.stderr)
if not BASE.is_dir() and os.path.isdir('/opt/hyperx-agent'):BASE=pathlib.Path('/opt/hyperx-agent')   # not moved (yet)
AGENT_DIRS=tuple(dict.fromkeys((str(BASE),'/opt/hxagent','/opt/hyperx-agent')))   # the agent's own files, by either name
IS_PVE=pathlib.Path('/usr/bin/pveversion').is_file()
ENV={**os.environ,'LC_ALL':'C','DEBIAN_FRONTEND':'noninteractive'}
def run(args,timeout=10): return subprocess.check_output(args,text=True,timeout=timeout,env=ENV,stderr=subprocess.DEVNULL).strip()
# HX ENDPOINTS 1.0: the server sends, over the authenticated command channel, the ordered addresses this agent may use:
# its site relay, the primary, then fallback servers (a warm standby). Every one must present this server's pinned
# host key (HostKeyAlias), so a relay or a standby restored from the self-backup is the only thing that can answer.
SERVERS=BASE/'servers.json';SERVERS_STATE=BASE/'servers-state.json'
def endpoint_ok(h,p):
    import re
    return isinstance(h,str) and bool(re.fullmatch(r'[a-z0-9][a-z0-9.:-]{0,252}',h)) and type(p) is int and 1<=p<=65535
def endpoints():
    try:
        lst=[(e['host'],e['port']) for e in json.loads(SERVERS.read_text())['servers']][:6]
        if not lst or not all(endpoint_ok(h,p) for h,p in lst):raise ValueError('Invalid server list')
    except (OSError,ValueError,KeyError,TypeError):lst=[('__HX_SERVER__',22)]
    try:
        st=json.loads(SERVERS_STATE.read_text());last=(st['host'],st['port'])
        # Stay on the address that answered last for ten minutes, then try the preferred one again.
        if last in lst and 0<=time.time()-st['at']<600:lst=[last]+[x for x in lst if x!=last]
    except (OSError,ValueError,KeyError,TypeError):pass
    return lst
def remember_endpoint(e,preferred):
    try:
        if e==preferred:SERVERS_STATE.unlink(missing_ok=True)
        else:atomic_json(SERVERS_STATE,{'host':e[0],'port':e[1],'at':time.time()})
    except OSError:pass
def ssh_args(key,e,connect=10):
    return ['ssh','-F','/dev/null','-T','-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(BASE/'known_hosts'),'-o','GlobalKnownHostsFile=/dev/null','-o','HostKeyAlias=__HX_SERVER__','-o','ConnectTimeout=%d'%connect,'-o','ClearAllForwardings=yes','-i',str(key),'-p',str(e[1]),'hxsentinel@'+e[0]]
def ssh_call(key,data,connect=10,timeout=40):
    # ssh exits 255 when it cannot connect or log in: try the next address. Any other failure is the server's answer.
    lst=endpoints();preferred=None
    try:preferred=[(e['host'],e['port']) for e in json.loads(SERVERS.read_text())['servers']][0]
    except (OSError,ValueError,KeyError,TypeError,IndexError):preferred=('__HX_SERVER__',22)
    err=None
    for e in lst[:4]:
        args=ssh_args(key,e,connect)
        r=subprocess.run(args,input=data,capture_output=True,timeout=timeout)
        if r.returncode==255:err=subprocess.CalledProcessError(255,args[:1],r.stdout,r.stderr);continue
        remember_endpoint(e,preferred)
        if r.returncode:raise subprocess.CalledProcessError(r.returncode,args[:1],r.stdout,r.stderr)
        return r.stdout
    raise err or RuntimeError('No server address')
def send(key,obj):
    out=ssh_call(key,json.dumps(obj).encode())
    if out:sys.stdout.write(out.decode('utf-8','replace')[:400]);sys.stdout.flush()
def ensure():
    key=BASE/'id_ed25519'; boot=BASE/'bootstrap'
    if not key.exists(): subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(key)],check=True,timeout=20)
    if boot.exists():
        send(boot,dict(host=HOST,kind='linux',public_key=run(['ssh-keygen','-y','-f',str(key)])))
        boot.unlink()
    return key

def safe(fn,default=None):
    try: return fn()
    except Exception: return default

def cpu():
    def snap():
        a=list(map(int,pathlib.Path('/proc/stat').read_text().splitlines()[0].split()[1:9])); return sum(a),a[3]+a[4]
    a,b=snap(); time.sleep(.3); c,d=snap(); return max(0,min(100,100*(1-(d-b)/(c-a)))) if c>a else None

def memory():
    m={l.split(':')[0]:int(l.split()[1]) for l in pathlib.Path('/proc/meminfo').read_text().splitlines()}; return 100*(1-m['MemAvailable']/m['MemTotal'])

def disks():
    # Only explicit local filesystems; never touch remote SMB/autofs mounts.
    d={}
    for l in pathlib.Path('/proc/self/mountinfo').read_text().splitlines():
        left,right=l.split(' - ',1); t=right.split()[0]; path=left.split()[4].replace('\\040',' ')
        if t in ('ext4','xfs','btrfs','zfs') and len(path)<=120 and len(d)<64:
            v=safe(lambda:os.statvfs(path));
            if v and v.f_blocks: d[path]=100*(1-v.f_bavail/v.f_blocks)
    return d

def network():
    rx=tx=0
    for l in pathlib.Path('/proc/net/dev').read_text().splitlines()[2:]:
        name,vals=l.split(':'); a=vals.split()
        if name.strip()!='lo': rx+=int(a[0]); tx+=int(a[8])
    return dict(rx=rx,tx=tx)

# HX REMOTE EXTRAS 1.0.0: wired and wireless adapters with their MAC and IPv4 networks, so HX RMM can wake a
# sleeping device through another agent on the same network. No other address or neighbour data is sent.
def nics():
    out=[]
    for a in json.loads(run(['ip','-j','addr','show'],5)):
        if not isinstance(a,dict) or a.get('ifname')=='lo' or a.get('link_type')!='ether':continue
        mac=str(a.get('address','')).lower()
        if len(mac)!=17 or mac=='00:00:00:00:00:00':continue
        ipv4=[f"{x['local']}/{x['prefixlen']}" for x in a.get('addr_info',[]) if isinstance(x,dict) and x.get('family')=='inet' and x.get('scope')=='global'][:4]
        out.append(dict(name=str(a.get('ifname',''))[:32],mac=mac,ipv4=ipv4))
        if len(out)>=8:break
    return out
def services():
    # HX RMM: report the well-known infrastructure services that are installed here (HX Ops listed them per
    # lab host name).
    names=['ssh.service']; known=['pveproxy','pvedaemon','pvestatd','pve-cluster','corosync','pve-ha-lrm','pve-ha-crm','watchdog-mux','proxmox-backup','proxmox-backup-proxy','proxmox-datacenter-api','docker','nginx']
    roles={HOST:[n for n in known if any(pathlib.Path(d,n+'.service').exists() for d in ('/lib/systemd/system','/usr/lib/systemd/system','/etc/systemd/system'))]}
    names+= [n if '.' in n else n+'.service' for n in roles.get(HOST,[])]
    d={}
    for n in names:
        v=safe(lambda:run(['systemctl','show',n,'-p','LoadState','-p','ActiveState','--value'],3),'').splitlines()
        d[n]='not-installed' if 'not-found' in v else 'running' if 'active' in v else 'stopped' if 'inactive' in v or 'failed' in v else 'unknown'
    return d

# Advanced telemetry v1: local, read-only, bounded samples; no process arguments.
def advanced_snapshot():
    import re
    p=pathlib.Path
    net={}; disk={}; procs={}
    for line in p('/proc/net/dev').read_text().splitlines()[2:]:
        name,raw=line.split(':',1); name=name.strip(); a=raw.split()
        if name!='lo': net[name]=(int(a[0]),int(a[8]))
    for line in p('/proc/diskstats').read_text().splitlines():
        a=line.split(); n=a[2]
        if len(a)>=14 and re.fullmatch(r'(sd[a-z]+|nvme\d+n\d+|vd[a-z]+|xvd[a-z]+|hd[a-z]+|mmcblk\d+|dm-\d+|md\d+)',n):
            disk[n]=tuple(map(int,a[3:14]))
    for entry in list(p('/proc').iterdir())[:20000]:
        if not entry.name.isdecimal(): continue
        try:
            s=(entry/'stat').read_text(); end=s.rfind(')'); a=s[end+2:].split(); name=s[s.index('(')+1:end]
            procs[int(entry.name)]=(name,int(a[11])+int(a[12]),int(a[19]),max(0,int(a[21]))*os.sysconf('SC_PAGE_SIZE'))
        except (OSError,ValueError,IndexError):continue
        if len(procs)>=4096:break
    return net,disk,procs

def delta(a,b): return b-a if b>=a else None

def advanced_rates(first,second,seconds,cores,hz):
    n0,d0,p0=first;n1,d1,p1=second
    out={'interfaces':[],'disk_io':[],'processes':[]}
    if not .1<=seconds<=30:return out
    for name,(rx,tx) in sorted(n1.items())[:64]:
        if name not in n0:continue
        a,b=n0[name]; x,y=delta(a,rx),delta(b,tx)
        if x is not None and y is not None:out['interfaces'].append(dict(name=name,rx_mbps=x*8/seconds/1e6,tx_mbps=y*8/seconds/1e6))
    for name,v in sorted(d1.items())[:64]:
        if name not in d0:continue
        dif=[delta(a,b) for a,b in zip(d0[name],v)];r,_,rs,rt,w,_,ws,wt,_,busy,_=dif
        if any(x is None for x in (r,rs,rt,w,ws,wt,busy)):continue
        out['disk_io'].append(dict(name=name,read_mbps=rs*512/seconds/1e6,write_mbps=ws*512/seconds/1e6,read_iops=r/seconds,write_iops=w/seconds,read_ms=rt/r if r else None,write_ms=wt/w if w else None))
    rows=[]
    for pid,(name,ticks,start,rss) in p1.items():
        old=p0.get(pid)
        if not old or old[2]!=start or ticks<old[1]:continue
        rows.append(dict(name=''.join(c if 32<=ord(c)!=127 else '?' for c in name)[:120] or '?',pid=pid,cpu_pct=min(100,100*(ticks-old[1])/hz/seconds/cores),rss_mb=rss/1048576))
    # Preserve top CPU and top memory consumers, deduplicated, not an exhaustive inventory.
    picked={r['pid']:r for r in sorted(rows,key=lambda r:r['cpu_pct'],reverse=True)[:15]+sorted(rows,key=lambda r:r['rss_mb'],reverse=True)[:15]}
    out['processes']=sorted(picked.values(),key=lambda r:r['cpu_pct'],reverse=True)
    return out

def advanced():
    import re,shutil
    out={'interfaces':[],'disk_io':[],'processes':[],'sensors':[],'gpus':[]}
    try:
        t=time.monotonic(); a=advanced_snapshot();time.sleep(1);b=advanced_snapshot();out.update(advanced_rates(a,b,time.monotonic()-t,os.cpu_count() or 1,os.sysconf('SC_CLK_TCK')))
    except Exception:pass
    for hw in sorted(pathlib.Path('/sys/class/hwmon').glob('hwmon*'))[:32]:
        chip=safe(lambda:(hw/'name').read_text().strip(),'unknown')
        for f in sorted(hw.glob('temp*_input'))[:16]:
            try:
                v=float(f.read_text())/1000; label=safe(lambda:(hw/(f.stem.replace('_input','')+'_label')).read_text().strip(),f.stem)
                if -100<=v<=250 and len(out['sensors'])<64:out['sensors'].append(dict(name=(hw.name+' '+chip+' '+label)[:120],temp_c=v))
            except (OSError,ValueError):pass
    # PCI/DRM hardware as exposed to this OS, including VMs; do not install drivers.
    for card in sorted(pathlib.Path('/sys/class/drm').glob('card*'))[:32]:
        if not re.fullmatch(r'card\d+',card.name):continue
        dev=card/'device'
        if not dev.exists():continue
        vendor=safe(lambda:(dev/'vendor').read_text().strip(),'unknown'); device=safe(lambda:(dev/'device').read_text().strip(),'unknown')
        if vendor=='0x10de' and shutil.which('nvidia-smi'):continue
        out['gpus'].append(dict(name=card.name+' '+vendor+':'+device,util_pct=safe(lambda:float((dev/'gpu_busy_percent').read_text())),vram_mb=safe(lambda:float((dev/'mem_info_vram_used').read_text())/1048576),temp_c=None))
    if shutil.which('nvidia-smi'):
        try:
            text=run(['nvidia-smi','--query-gpu=index,name,utilization.gpu,memory.used,temperature.gpu','--format=csv,noheader,nounits'],4)
            for line in text.splitlines()[:16]:
                idx,name,u,m,t=[x.strip() for x in line.split(',')];out['gpus'].append(dict(name=(idx+' '+name)[:120],util_pct=safe(lambda:float(u)),vram_mb=safe(lambda:float(m)),temp_c=safe(lambda:float(t))))
        except Exception:pass
    return out

# HX OS REPORT: operating system for All Devices. Read only: /etc/os-release and, on Proxmox hosts, dpkg-query.
OS_RELEASE_KEYS={'ID':'id','NAME':'name','VERSION_ID':'version_id','PRETTY_NAME':'pretty'}
OS_PRODUCTS=(('pve-manager','Proxmox VE'),('proxmox-backup-server','Proxmox Backup Server'),('proxmox-datacenter-manager','Proxmox Datacenter Manager'))
def os_info(path='/etc/os-release'):
    import shlex
    clean=lambda v:''.join(c for c in v if c.isprintable()).strip()[:120]
    out={}
    for line in pathlib.Path(path).read_text(errors='replace').splitlines()[:200]:
        k,sep,v=line.strip().partition('=')
        if sep and k in OS_RELEASE_KEYS:
            v=clean(' '.join(safe(lambda:shlex.split(v),[])))
            if v:out[OS_RELEASE_KEYS[k]]=v
    raw=safe(lambda:subprocess.run(['dpkg-query','-W','-f','${Package} ${db:Status-Abbrev} ${Version}\n']+[p for p,_ in OS_PRODUCTS],capture_output=True,text=True,timeout=5,env=ENV).stdout,'')
    found={}
    for line in (raw or '').splitlines():
        p=line.split()
        if len(p)==3 and p[1]=='ii':found[p[0]]=clean(p[2])[:32]
    for pkg,name in OS_PRODUCTS:
        if found.get(pkg):out.update(product=name,product_version=found[pkg]);break
    return out

# HX CONFIG CHECKS 1.0: read-only configuration facts for the server's detection templates and baseline checks.
# A fixed list of settings, read from files, /proc and status commands; nothing is changed and no server-supplied
# text is run. Sent from the heartbeat at most once an hour and after an agent update.
FACTS_SYSCTL=('kernel.randomize_va_space','kernel.kptr_restrict','kernel.dmesg_restrict','kernel.yama.ptrace_scope','kernel.unprivileged_bpf_disabled',
 'kernel.unprivileged_userns_clone','fs.suid_dumpable','fs.protected_hardlinks','fs.protected_symlinks','net.ipv4.ip_forward','net.ipv4.tcp_syncookies',
 'net.ipv4.conf.all.accept_redirects','net.ipv4.conf.all.send_redirects','net.ipv4.conf.all.accept_source_route','net.ipv4.conf.all.rp_filter',
 'net.ipv4.conf.all.log_martians','net.ipv4.icmp_echo_ignore_broadcasts','net.ipv6.conf.all.accept_redirects','net.ipv6.conf.all.disable_ipv6')
FACTS_SSHD=('permitrootlogin','passwordauthentication','permitemptypasswords','kbdinteractiveauthentication','pubkeyauthentication','hostbasedauthentication',
 'ignorerhosts','x11forwarding','allowtcpforwarding','allowagentforwarding','maxauthtries','logingracetime','clientaliveinterval','clientalivecountmax',
 'maxsessions','maxstartups','usepam','loglevel','ciphers','macs','kexalgorithms','port')
FACTS_FILES=('/etc/passwd','/etc/shadow','/etc/group','/etc/gshadow','/etc/ssh/sshd_config','/etc/crontab','/etc/sudoers')
FACTS_MOUNTS=('/tmp','/dev/shm','/var/tmp','/home')
FACTS_MODULES=('cramfs','freevxfs','hfs','hfsplus','jffs2','squashfs','udf','usb_storage','dccp','sctp','rds','tipc')
FACTS_LOGIN=('PASS_MAX_DAYS','PASS_MIN_DAYS','PASS_WARN_AGE','UMASK','ENCRYPT_METHOD')
def facts_listen(proto):
    import re
    rc,out=pcmd(['ss','-H','-ln'+('t' if proto=='tcp' else 'u')+'p'],10)
    rows=[]
    for line in out.splitlines()[:400]:
        f=line.split()
        if len(f)<5:continue
        local=f[3];proc=''
        m=re.search(r'users:\(\("([^"]{1,60})"',line)
        if m:proc=m.group(1)
        rows.append(pt(local+' '+proc,120))
    return sorted(set(rows))[:300]
def facts_units(args):
    rc,out=pcmd(['systemctl']+args+['--type=service','--no-legend','--plain','--no-pager'],10)
    names=set()
    for l in out.splitlines():
        u=(l.split() or [''])[0]
        if u.endswith('.service'):names.add(pt(u[:-8],80))
    return sorted(names)[:400]
def facts():
    import platform
    f={}
    for k in FACTS_SYSCTL:
        v=safe(lambda k=k:pathlib.Path('/proc/sys/'+k.replace('.','/')).read_text().strip())
        if v is not None:f['sysctl.'+k]=pt(v,60)
    sshd=ptool('sshd')
    if sshd:
        rc,out=safe(lambda:pcmd([sshd,'-T'],10),(1,''))
        if rc==0:
            seen={}
            for line in out.splitlines():
                k,_,v=line.partition(' ')
                if k in FACTS_SSHD and k not in seen:seen[k]=v
            for k,v in seen.items():f['sshd.'+k]=pt(v,600)
    f['sshd.installed']=bool(sshd)
    if ptool('systemctl'):
        f['svc.running']=safe(lambda:facts_units(['list-units','--state=running']),[])
        f['svc.enabled']=safe(lambda:facts_units(['list-unit-files','--state=enabled']),[])
    if ptool('ss'):f['listen.tcp']=safe(lambda:facts_listen('tcp'),[]);f['listen.udp']=safe(lambda:facts_listen('udp'),[])
    for path in FACTS_FILES:
        try:
            st=os.stat(path);import pwd,grp
            f['file.'+path]=pt('%04o %s:%s'%(st.st_mode&0o7777,safe(lambda:pwd.getpwuid(st.st_uid).pw_name,str(st.st_uid)),safe(lambda:grp.getgrgid(st.st_gid).gr_name,str(st.st_gid))),80)
        except OSError:f['file.'+path]=None
    mounts={}
    for line in (safe(lambda:pathlib.Path('/proc/mounts').read_text(),'') or '').splitlines():
        x=line.split()
        if len(x)>=4 and x[1] in FACTS_MOUNTS:mounts[x[1]]=x[3]
    for mp in FACTS_MOUNTS:f['mount.'+mp]=pt(mounts[mp],200) if mp in mounts else None
    loaded={l.split()[0] for l in (safe(lambda:pathlib.Path('/proc/modules').read_text(),'') or '').splitlines() if l.split()}
    for m in FACTS_MODULES:f['module.'+m]=m in loaded
    for line in (safe(lambda:pathlib.Path('/etc/login.defs').read_text(errors='replace'),'') or '').splitlines():
        x=line.split()
        if len(x)>=2 and x[0] in FACTS_LOGIN:f['login.'+x[0]]=pt(x[1],40)
    empty=[]
    for line in (safe(lambda:pathlib.Path('/etc/shadow').read_text(errors='replace'),'') or '').splitlines():
        x=line.split(':')
        if len(x)>=2 and x[1]=='':empty.append(pt(x[0],64))
    f['accounts.empty_password']=sorted(empty)[:50]
    aa=safe(lambda:pathlib.Path('/sys/module/apparmor/parameters/enabled').read_text().strip())
    f['mac.apparmor']=aa=='Y' if aa is not None else None
    se=ptool('getenforce')
    if se:f['mac.selinux']=pt(safe(lambda:pcmd([se],5)[1],'').strip().lower(),20)
    f['kernel.release']=pt(platform.release(),80)
    return dict(mode='config',version=VERSION,facts=f)
def facts_send(key):
    stamp=BASE/'config.sent'
    if not posture_due(stamp):return
    r=facts();r.update(host=HOST,kind='linux',sampled=time.time());send(key,r)
    stamp.write_text(VERSION+' '+str(int(r['sampled'])))

# HX POSTURE 1.0: read-only security posture (firewall, disk encryption, Secure Boot, administrator accounts and
# automatic updates). Sent from the heartbeat at most once an hour and after an agent update. Nothing here changes
# the host: every command below only reads state.
POSTURE_EVERY=3600
POSTURE_MOUNTS=('/','/home','/var','/srv')
def pt(v,n=120): return ''.join(c for c in str(v) if c.isprintable()).strip()[:n]
def ptool(name):
    for d in ('/usr/sbin','/usr/bin','/sbin','/bin'):
        f=pathlib.Path(d)/name
        if f.is_file() and os.access(f,os.X_OK): return str(f)
    return None
def pcmd(args,timeout=10):
    x=subprocess.run(args,capture_output=True,text=True,timeout=timeout,env=ENV,stdin=subprocess.DEVNULL); return x.returncode,x.stdout
def posture_container():
    t=ptool('systemd-detect-virt')
    if t:
        rc,out=pcmd([t,'--container'],5); return rc==0 and out.strip() not in ('','none')
    return pathlib.Path('/run/.containerenv').exists() or pathlib.Path('/.dockerenv').exists()
def nft_input(data):
    # Whether traffic to this host that matches no rule is dropped: an input chain with policy drop, or one that ends
    # in an unconditional drop or reject (counter and log may come before it).
    chains={};rules={}
    for x in data:
        c=x.get('chain') if isinstance(x,dict) else None
        if isinstance(c,dict) and c.get('hook')=='input' and c.get('type','filter')=='filter':chains[(c.get('family'),c.get('table'),c.get('name'))]=c
        r=x.get('rule') if isinstance(x,dict) else None
        if isinstance(r,dict):rules.setdefault((r.get('family'),r.get('table'),r.get('chain')),[]).append(r)
    if not chains:return 'none',sum(len(v) for v in rules.values())
    drop=False
    for k,c in chains.items():
        if c.get('policy')=='drop':drop=True;continue
        last=(rules.get(k) or [{}])[-1].get('expr') or []
        names=[next(iter(e)) for e in last if isinstance(e,dict) and e]
        if names and names[-1] in ('drop','reject') and all(n in ('counter','log','drop','reject','limit') for n in names):drop=True
    return ('drop' if drop else 'accept'),sum(len(v) for v in rules.values())
def posture_firewall():
    fw=dict(ufw='absent',firewalld='absent',input='unknown',rules=0)
    t=ptool('ufw')
    if t:
        rc,out=pcmd([t,'status'])
        fw['ufw']='active' if 'Status: active' in out else 'inactive' if 'Status: inactive' in out else 'unknown'
    t=ptool('firewall-cmd')
    if t:
        rc,out=pcmd([t,'--state'])
        fw['firewalld']='running' if out.strip()=='running' else 'stopped'
    t=ptool('nft')
    if t:
        rc,out=pcmd([t,'-j','list','ruleset'],15)
        if rc==0:fw['input'],fw['rules']=nft_input(json.loads(out or '{}').get('nftables',[]))
    elif ptool('iptables'):
        rc,out=pcmd([ptool('iptables'),'-S','INPUT'])
        if rc==0:
            lines=out.splitlines();fw['rules']=sum(1 for l in lines if l.startswith('-A '))
            fw['input']='drop' if '-P INPUT DROP' in lines or (lines and lines[-1].split()[-1:] in (['DROP'],['REJECT']) and len(lines[-1].split())<=4) else 'accept'
    return fw
def block_types(source):
    rc,out=pcmd(['lsblk','-n','-s','-o','TYPE,FSTYPE',source])
    if rc!=0:return None
    return [l.split() for l in out.splitlines() if l.strip()]
def posture_volume(source,fstype):
    source=source.split('[')[0]
    if fstype=='zfs':
        t=ptool('zfs')
        if not t:return 'unknown'
        rc,out=pcmd([t,'get','-H','-o','value','encryption',source])
        v=out.strip();return 'unknown' if rc!=0 or not v else 'none' if v=='off' else 'zfs'
    if not source.startswith('/dev/'):return 'unknown'
    rows=block_types(source)
    if rows is None:return 'unknown'
    if any(r[0]=='crypt' for r in rows):return 'luks' if any(len(r)>1 and r[1]=='crypto_LUKS' for r in rows) else 'dm-crypt'
    return 'none'
def posture_encryption():
    out=[];seen=set()
    for mp in POSTURE_MOUNTS:
        rc,line=pcmd(['findmnt','-n','-o','SOURCE,FSTYPE','--mountpoint',mp])
        p=line.split()
        if rc!=0 or len(p)<2 or p[0] in seen:continue
        seen.add(p[0]);out.append([mp,posture_volume(p[0],p[1])])
    for line in safe(lambda:pathlib.Path('/proc/swaps').read_text().splitlines()[1:9],[]):
        dev=line.split()[0] if line.split() else ''
        if dev.startswith('/dev/zram'):continue
        if dev.startswith('/dev/'):out.append(['swap',posture_volume(dev,'swap')])
    return out
SECURE_BOOT_VAR='SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c'
def posture_secure_boot(efi='/sys/firmware/efi'):
    efi=pathlib.Path(efi)
    if not efi.is_dir():return 'bios'
    v=efi/'efivars'/SECURE_BOOT_VAR
    if not v.exists():return 'off'  # UEFI without the variable: Secure Boot is not available or not set up
    b=v.read_bytes();return 'on' if len(b)>=5 and b[4]==1 else 'off'
def sudoers_rules(paths):
    # Who sudo grants rights to, by name only. Lines are read as sudo does: comments, Defaults and aliases skipped.
    out={}
    for path in paths:
        text=safe(lambda:pathlib.Path(path).read_text(errors='replace'),'') or ''
        for line in text.replace('\\\n',' ').splitlines():
            line=line.strip()
            if not line or line[0] in '#@' or line.split()[0] in ('Defaults','User_Alias','Runas_Alias','Host_Alias','Cmnd_Alias','Cmd_Alias') or line.startswith('Defaults') or '=' not in line:continue
            who=line.split()[0]
            if who=='root':continue
            out[pt(who,64)]=out.get(pt(who,64),False) or 'NOPASSWD' in line
    return [[k,v] for k,v in sorted(out.items())][:100]
def posture_admins(etc='/etc'):
    etc=pathlib.Path(etc)
    passwd=[l.split(':') for l in (etc/'passwd').read_text(errors='replace').splitlines() if l.count(':')>=6]
    group=[l.split(':') for l in (etc/'group').read_text(errors='replace').splitlines() if l.count(':')>=3]
    groups={}
    for g in group:
        if g[0] in ('sudo','wheel','admin'):
            m=[x for x in g[3].split(',') if x]+[p[0] for p in passwd if p[3]==g[2]]
            groups[g[0]]=sorted({pt(x,64) for x in m})[:100]
    d=etc/'sudoers.d'
    files=[etc/'sudoers']+sorted(f for f in safe(lambda:list(d.iterdir()),[]) if f.is_file() and '.' not in f.name and not f.name.endswith('~'))
    return dict(groups=groups,uid0=sorted(pt(p[0],64) for p in passwd if p[2]=='0' and p[0]!='root')[:20],sudoers=sudoers_rules(files))
def posture_updates():
    if ptool('apt-config'):
        rc,st=pcmd(['dpkg-query','-W','-f','${db:Status-Abbrev}','unattended-upgrades'])
        installed=rc==0 and st.startswith('ii')
        rc,dump=pcmd(['apt-config','dump'])
        val=lambda k:next((l.split(' ',1)[1].strip().strip(';').strip('"') for l in dump.splitlines() if l.split(' ',1)[0]==k),'')
        uu,lists=val('APT::Periodic::Unattended-Upgrade'),val('APT::Periodic::Update-Package-Lists')
        rc,timer=pcmd(['systemctl','is-enabled','apt-daily-upgrade.timer'])
        timer=timer.strip()
        on=installed and uu not in ('','0') and lists not in ('','0') and timer in ('enabled','static','enabled-runtime')
        return dict(manager='apt',installed=installed,enabled=on,detail=pt('unattended-upgrades '+('installed' if installed else 'not installed')+', Unattended-Upgrade "'+(uu or 'unset')+'", Update-Package-Lists "'+(lists or 'unset')+'", apt-daily-upgrade.timer '+(timer or 'unknown'),200))
    if ptool('dnf'):
        state={}
        for t in ('dnf-automatic-install.timer','dnf-automatic.timer','dnf5-automatic.timer'):
            rc,out=pcmd(['systemctl','is-enabled',t]);state[t]=out.strip()
        conf=safe(lambda:pathlib.Path('/etc/dnf/automatic.conf').read_text(errors='replace'),'') or ''
        import re
        apply=bool(re.search(r'(?m)^\s*apply_updates\s*=\s*(yes|true|1)\s*$',conf))
        on=state['dnf-automatic-install.timer']=='enabled' or (apply and 'enabled' in (state['dnf-automatic.timer'],state['dnf5-automatic.timer']))
        installed=any(v not in ('','not-found') for v in state.values())
        return dict(manager='dnf',installed=installed,enabled=on,detail=pt(', '.join(k+' '+(v or 'unknown') for k,v in state.items())+', apply_updates '+('yes' if apply else 'no'),200))
    return dict(manager='other',installed=False,enabled=None,detail='No supported automatic update tool (APT or DNF)')
def posture():
    c=safe(posture_container,False)
    return dict(mode='posture',version=VERSION,container=bool(c),firewall=safe(posture_firewall),encryption=None if c else safe(posture_encryption),
                secure_boot='container' if c else safe(posture_secure_boot,'unknown'),admins=safe(posture_admins),updates=safe(posture_updates))
def posture_due(stamp):
    try:
        v,t=stamp.read_text().split()
        return v!=VERSION or not 0<=time.time()-float(t)<POSTURE_EVERY
    except Exception:return True
def posture_send(key):
    stamp=BASE/'posture.sent'
    if not posture_due(stamp):return
    r=posture();r.update(host=HOST,kind='linux',sampled=time.time());send(key,r)
    stamp.write_text(VERSION+' '+str(int(r['sampled'])))

def heartbeat():
    ntp=safe(lambda:run(['/usr/bin/timedatectl','show','-p','NTPSynchronized','--value'],3))
    checks={'Time synchronization':'healthy' if ntp=='yes' else 'warning' if ntp=='no' else 'unknown'}
    if IS_PVE:
        raw=safe(lambda:run(['zpool','list','-H','-o','name,health'],8))
        if raw:
            for l in raw.splitlines():
                n,h=l.split()[:2]; checks['ZFS '+n]='healthy' if h=='ONLINE' else 'critical'
        else: checks['ZFS pool health']='unknown'
        status=safe(lambda:run(['zpool','status','-x'],8)); checks['ZFS reported errors']='unknown' if status is None else 'healthy' if status=='all pools are healthy' else 'critical'
    # Optional SMART checks: explicit local device list, no disk auto-discovery or self-tests.
    cfg=safe(lambda:json.loads((BASE/'smart-devices.json').read_text()),[])
    import re
    if isinstance(cfg,list):
        for dev in cfg[:8]:
            if isinstance(dev,str) and re.fullmatch(r'/dev/(sd[a-z]+|nvme[0-9]+(?:n[0-9]+)?)',dev):
                def smart():
                    args=['smartctl','-H','-j']+(['-n','standby'] if '/sd' in dev else [])+[dev]
                    x=subprocess.run(args,capture_output=True,text=True,timeout=4); return json.loads(x.stdout).get('smart_status',{}).get('passed')
                v=safe(smart); checks['SMART '+dev]='healthy' if v is True else 'critical' if v is False else 'unknown'
    return dict(mode='heartbeat',version=VERSION,cpu=safe(cpu),memory=safe(memory),disks=safe(disks,{}),uptime=safe(lambda:float(pathlib.Path('/proc/uptime').read_text().split()[0])),services=services(),checks=checks,network=safe(network,{}),advanced=safe(advanced,{}),os=safe(os_info,{}),nics=safe(nics,[]))

def patch():
    r=dict(mode='patch',ok=False)
    pm=patch_manager()
    if not pm:
        # Distributions without a supported package manager: health, inventory and scripts only.
        try:patch_record([],False,'Operating system updates are managed for APT, DNF, Zypper, pacman and Portage distributions; this device has none of them')
        except Exception:pass
        return r
    try:
        rows=patch_scan(pm,True)
        lines=patch_lines(rows);r.update(ok=True,pending=len(lines),items=lines[:300],reboot=patch_reboot_pending())
        try:patch_record([],True,'',rows)
        except Exception:print('Patch inventory not recorded',file=sys.stderr)
    except Exception as e:
        msg=PATCH_TOOL[pm]+' scan unsuccessful'
        print(msg+':',type(e).__name__,str(e)[:200],file=sys.stderr)
        try:patch_record([],False,(msg+': '+str(e))[:300] if pm!='apt' else msg)
        except Exception:pass
    return r
# HX INVENTORY 1.0: installed packages, running kernel and hardware, sent after each patch scan (every 6 hours).
# Read-only. Matched on the server against vulnerability feeds; nothing here changes the host.
INVENTORY_MAX=8000
def inv_text(v,n=200):
    v=''.join(c for c in str(v) if c.isprintable()).strip(); return v[:n]
def inventory_packages():
    import re
    rows=[]
    if pathlib.Path('/usr/bin/dpkg-query').exists():
        raw=subprocess.run(['/usr/bin/dpkg-query','-W','-f','${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n'],capture_output=True,text=True,timeout=60,env=ENV).stdout
        for line in raw.splitlines():
            f=line.split('\t')
            if len(f)!=6 or not f[0].startswith('ii'):continue
            n,v,a,sn,sv=(inv_text(x,120) for x in f[1:])
            if not n or not v:continue
            row=[n,v,a]
            if sn and (sn!=n or sv!=v):row+= [sn,sv if sv!=v else '']
            rows.append(row)
        return 'dpkg',rows[:INVENTORY_MAX]
    if pathlib.Path('/usr/bin/rpm').exists():
        raw=subprocess.run(['/usr/bin/rpm','-qa','--qf','%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n'],capture_output=True,text=True,timeout=60,env=ENV).stdout
        for line in raw.splitlines():
            f=line.split('\t')
            if len(f)!=4:continue
            n,v,a,src=(inv_text(x,120) for x in f)
            if n.startswith('gpg-pubkey') or not v:continue
            v=v[2:] if v.startswith('0:') else v
            m=re.match(r'(.+)-[^-]+-[^-]+\.src\.rpm$',src)
            rows.append([n,v,a,m.group(1),''] if m and m.group(1)!=n else [n,v,a])
        return 'rpm',rows[:INVENTORY_MAX]
    # HX INVENTORY 1.1: pacman (Arch, Manjaro) and Portage (Gentoo), read without changing anything.
    pacman=ptool('pacman')
    if pacman:
        raw=subprocess.run([pacman,'-Q'],capture_output=True,text=True,timeout=60,env=ENV).stdout
        for line in raw.splitlines():
            f=line.split()
            if len(f)==2:rows.append([inv_text(f[0],120),inv_text(f[1],120),''])
        return 'pacman',[r for r in rows if r[0] and r[1]][:INVENTORY_MAX]
    vdb=pathlib.Path('/var/db/pkg')
    if ptool('emerge') and vdb.is_dir():
        for cat in sorted(vdb.iterdir()):
            if not cat.is_dir() or cat.name.startswith('.'):continue
            for pk in sorted(cat.iterdir()):
                m=re.fullmatch(PORTAGE_PF,pk.name)
                if not m or not pk.is_dir():continue
                arch=safe(lambda:(pk/'KEYWORDS').read_text(errors='replace').split()[0].lstrip('~'),'') if (pk/'KEYWORDS').is_file() else ''
                rows.append([inv_text(cat.name+'/'+m[1],120),inv_text(m[2],120),inv_text(arch or '',40)])
        return 'portage',rows[:INVENTORY_MAX]
    return 'none',rows
def inventory_hardware():
    import re
    dmi=pathlib.Path('/sys/class/dmi/id'); hw={}
    for key,name in (('sys_vendor','vendor'),('product_name','model'),('product_serial','serial'),('bios_version','bios')):
        v=safe(lambda:inv_text((dmi/key).read_text(errors='replace'),120))
        if v:hw[name]=v
    m=re.fullmatch(r'(\d{2})/(\d{2})/(\d{4})',safe(lambda:(dmi/'bios_date').read_text(errors='replace').strip(),'') or '')
    if m:hw['bios_date']='%s-%s-%s'%(m.group(3),m.group(1),m.group(2))   # firmware release date: a lower bound for hardware age
    for line in safe(lambda:pathlib.Path('/proc/cpuinfo').read_text(errors='replace').splitlines(),[]):
        if line.startswith('model name'):hw['cpu']=inv_text(line.split(':',1)[1],120);break
    hw['cores']=os.cpu_count()
    mem=safe(lambda:int(pathlib.Path('/proc/meminfo').read_text().split()[1]))
    if mem:hw['memory_mb']=mem//1024
    return hw
def inventory():
    o=safe(lambda:os_info(),{}) or {}
    rel={}
    for line in safe(lambda:pathlib.Path('/etc/os-release').read_text(errors='replace').splitlines()[:200],[]):
        k,sep,v=line.strip().partition('=')
        if sep and k in ('VERSION_CODENAME','ID_LIKE'):rel[k.lower()]=inv_text(v.strip('"\''),60)
    manager,packages=inventory_packages()
    return dict(mode='inventory',version=VERSION,manager=manager,packages=packages,truncated=len(packages)>=INVENTORY_MAX,
                kernel=inv_text(safe(lambda:os.uname().release,''),120),os={**{k:o[k] for k in ('id','version_id','name','pretty','product','product_version') if k in o},**rel},
                hardware=safe(inventory_hardware,{}))
# HX Command: committed payload only. No shell or supplied executable/arguments.
COMMAND_PUB='__HX_COMMAND_PEM_B64__'
def command_transport(key,obj):
    obj.update(host=HOST,kind='linux')
    raw=ssh_call(key,json.dumps(obj).encode(),6,65 if obj.get('mode')=='command_wait' else 15)
    if len(raw)>65536:raise ValueError('Command response too large')
    return json.loads(raw)
def verify_command(env,now):
    import base64,re,tempfile
    raw=base64.b64decode(env['manifest'],validate=True);sig=base64.b64decode(env['signature'],validate=True)
    if len(raw)>4096 or len(sig)!=384:raise ValueError('Command envelope invalid')
    with tempfile.TemporaryDirectory(dir=BASE,prefix='.command-') as td:
        p=pathlib.Path(td);(p/'pub').write_bytes(base64.b64decode(COMMAND_PUB,validate=True));(p/'sig').write_bytes(sig);(p/'manifest').write_bytes(raw)
        subprocess.run(['/usr/bin/openssl','dgst','-sha256','-verify',str(p/'pub'),'-signature',str(p/'sig'),str(p/'manifest')],check=True,capture_output=True,timeout=5)
    j=json.loads(raw)
    if set(j)!={'schema','id','host','kind','action','issued','expires'} or j['schema']!='hx-command-v1' or j['host']!=HOST or j['kind']!='linux' or not isinstance(j['id'],str) or not re.fullmatch('[0-9a-f]{32}',j['id']) or not valid_action(j['action']) or type(j['issued']) is not int or type(j['expires']) is not int or not (j['issued']<=now+30 and now<j['expires']<=j['issued']+120):raise ValueError('Invalid command target, action or lifetime')
    return j
FIXED_ACTIONS={'av_status','av_update','diagnostics','services','patch_scan','patch_inventory','patch_status','service_inventory','process_inventory','time_health','agent_status','agent_logs','force_update','heartbeat_now','pve_node_status'}
# Hosts marked as infrastructure in HX RMM Settings (protected_hosts), rendered into the payload when published.
PROTECTED_HOST=r'__HX_PROTECTED_RE__'
PROTECTED_SERVICE=r'(?i)(?:ssh|hyperx|hxrmm|hxagent|hxhelp|hxcommand|network|systemd|dbus|polkit|firewall|ufw|nft|corosync|pve|watchdog|docker|containerd|w32time|ntds|dns|netlogon|kdc|dfsr|lanman|eventlog|schedule|rpc|winrm|termservice|certsvc|defend|security|backup|crypt|lsass|samss|winlogon|mpssvc|bitlocker)'
# HX REMOTE EXTRAS 1.0.0: ask the person at the graphical desktop to allow a remote terminal; wake a device on this
# computer's own network. Both are fixed-format: no text from the server reaches a shell.
CONSENT_RE=r'consent_ask:([1-9][0-9]):([01]):([a-z][a-z0-9_.-]{1,31})'
WAKE_RE=r'wake_on_lan:([0-9a-f]{12}):((?:[0-9]{1,3}\.){3}[0-9]{1,3})'
def valid_action(action):
    import re
    if not isinstance(action,str):return False
    if action in FIXED_ACTIONS:return True
    if action.startswith('consent_ask:'):
        m=re.fullmatch(CONSENT_RE,action);return bool(m and 10<=int(m[1])<=90)
    if action.startswith('wake_on_lan:'):return bool(re.fullmatch(WAKE_RE,action))
    if action.startswith(('shell_open:','script_open:')):return bool(re.fullmatch(STREAM_OPEN_RE,action)) and not stream_disabled(action.split(':')[0][:-5])  # HX LINUX AGENT CHANNEL 1.0
    if action.startswith(('patch_install:','patch_reboot:')):return bool((re.fullmatch(PATCH_INSTALL_RE,action) or re.fullmatch(PATCH_REBOOT_RE,action)) and not re.match(PATCH_LIFECYCLE_HOST,HOST) and not IS_PVE)
    if action.startswith('pve_'):return IS_PVE and pve_wire(action) is not None
    if action.startswith('net_scan:'):return net_scan_wire(action) is not None
    if action.startswith(('av_scan:','av_file:')):return bool(re.fullmatch(AV_SCAN_RE,action) or re.fullmatch(AV_FILE_RE,action))  # HX ANTIVIRUS 1.0
    if action.startswith('av_isolate:'):return bool(re.fullmatch(AV_ISOLATE_RE,action)) and not IS_PVE and not re.match(PROTECTED_HOST,HOST)
    if action.startswith(('sw_install:','sw_remove:','sw_status:')):return sw_wire(action) is not None  # HX SOFTWARE 1.0
    if action=='relay_off' or action.startswith('relay_on:'):return relay_wire(action) is not None
    if action.startswith('process_stop:'):
        m=re.fullmatch(r'process_stop:([1-9][0-9]{0,9}):([a-f0-9]{64}):([A-Za-z0-9][A-Za-z0-9_.-]{0,79})',action)
        return bool(m and int(m[1])>1 and not re.match(PROTECTED_HOST,HOST) and not re.search(PROTECTED_SERVICE,m[3]) and not re.search(r'(?i)(?:init|bash|sh$|python|perl|ruby|node|java|sudo|login|cron|apt|dpkg|qemu|kvm|rsync)',m[3]))
    verb,sep,name=action.partition(':')
    return bool(sep and verb in ('service_start','service_stop','service_restart') and not re.match(PROTECTED_HOST,HOST) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.@-]{0,95}',name) and name.endswith('.service') and not re.search(PROTECTED_SERVICE,name))
def component_status():
    rows=[]
    for n in ('hxagent-heartbeat.service','hxagent-patch.service','hxagent-update.service','hxagent-command.service','hxagent-update.timer'):
        text=safe(lambda:run(['/usr/bin/systemctl','show',n,'-p','ActiveState','-p','SubState','-p','Result','-p','ExecMainStatus','-p','NextElapseUSecRealtime','-p','ExecMainExitTimestamp'],3))
        rows.append(dict(unit=n,properties=dict(line.split('=',1) for line in (text or '').splitlines() if '=' in line),observed=text is not None))
    return {'version':VERSION,'updates_disabled':(BASE/'updates.disabled').exists(),'components':rows,'retry':safe(lambda:json.loads((BASE/'update-retry.json').read_text()))}
def request_component(unit):
    if unit=='hxagent-update.service' and (BASE/'updates.disabled').exists():raise RuntimeError('Updates disabled')
    state=run(['/usr/bin/systemctl','show',unit,'-p','ActiveState','--value'],3)
    if state in ('active','activating','reloading','deactivating'):return {'request':'already active','component':unit}
    subprocess.run(['/usr/bin/systemctl','start','--no-block',unit],check=True,timeout=10,capture_output=True)
    return {'request':'accepted','component':unit,'completion':'Request accepted; inspect agent status / Fleet for completion'}
def process_identity(pid):
    import hashlib
    p=pathlib.Path('/proc')/str(pid)
    stat=(p/'stat').read_text().rsplit(')',1)[1].split()
    status=(p/'status').read_text().splitlines()
    uids=[int(x) for x in next(l for l in status if l.startswith('Uid:')).split()[1:]]
    # Exclude privileged processes and system-managed services. Only non-root user processes.
    if min(uids)<1000:raise ValueError('Privileged or system process')
    cgroup=(p/'cgroup').read_text()
    if '/system.slice/' in cgroup or '/init.scope' in cgroup:raise ValueError('System-managed process')
    exe=os.readlink(p/'exe');name=pathlib.Path(exe).name
    boot=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    digest=hashlib.sha256(json.dumps([boot,pid,stat[19],uids,exe],separators=(',',':')).encode()).hexdigest()
    return name,digest

def stop_process(action):
    import signal,select
    if not valid_action(action):raise ValueError('Process action prohibited')
    _,rawpid,identity,name=action.split(':');pid=int(rawpid)
    if not hasattr(os,'pidfd_open') or not hasattr(signal,'pidfd_send_signal'):raise RuntimeError('Safe process handles unavailable')
    fd=os.pidfd_open(pid)
    try:
        poller=select.poll();poller.register(fd,select.POLLIN)
        if poller.poll(0):raise ProcessLookupError('Process exited')
        if process_identity(pid)!=(name,identity):raise ValueError('Process identity changed; refresh inventory')
        signal.pidfd_send_signal(fd,signal.SIGTERM)
        exited=bool(poller.poll(3000))
        return {'pid':pid,'executable':name,'request':'SIGTERM sent','exited':exited,'completion':'Exited' if exited else 'Still running; no forced kill performed'}
    finally:os.close(fd)

# HX NODE MAINTENANCE 1.10.0: Proxmox VE node actions for HX RMM rolling node maintenance. Proxmox VE hosts only.
# Every change is a signed ticket that the server issues only while a maintenance run is waiting to send it.
PVE_WIRES=(('plan',r'pve_plan:([0-9a-f]{32})'),('upgrade',r'pve_upgrade:([0-9a-f]{32})'),('reboot',r'pve_reboot:([0-9a-f]{32})'),
           ('maint',r'pve_maint:([0-9a-f]{32}):(on|off)'),('guest',r'pve_guest:([0-9a-f]{32}):([1-9][0-9]{2,8}):(shutdown|start)'))
PVE_SERVICES=('pve-cluster','corosync','pvedaemon','pveproxy','pvestatd','pve-ha-lrm','pve-ha-crm')
def pve_wire(action):
    import re
    for name,rx in PVE_WIRES:
        m=re.fullmatch(rx,action)
        if m:return name,m.groups()
    return None
def pve_node():return socket.gethostname().split('.')[0]
def pve_apt_plan(text):
    import re
    found=re.findall(r'^\s*(\d+) upgraded, (\d+) newly installed, (\d+) to remove and (\d+) not upgraded\.\s*$',text,re.M)
    if len(found)!=1:raise RuntimeError('APT simulation summary missing or ambiguous')
    up,new,rm,held=map(int,found[0])
    if rm or re.search(r'^\s*Remv\s',text,re.M):raise RuntimeError('APT proposes package removals; review the node by hand')
    if bool(up or new)!=bool(re.search(r'^\s*Inst\s',text,re.M)):raise RuntimeError('APT simulation lines disagree with its summary')
    return dict(upgraded=up,installed=new,held=held,changes=up+new)
def pve_op_last():
    try:last=json.loads((BASE/'pve-op.json').read_text())
    except (OSError,ValueError):return None
    if last.get('state')=='running' and not pve_op_locked() and time.time()-(last.get('started') or 0)>120:last.update(state='failed',error='Stopped unexpectedly')
    return last
def pve_op_locked():
    import fcntl
    with (BASE/'pve-op.lock').open('a+b') as f:
        try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return True
        fcntl.flock(f,fcntl.LOCK_UN);return False
def pve_node_status():
    import re
    out=dict(agent_version=VERSION,is_pve=IS_PVE,node=pve_node(),boot_id=safe(lambda:pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()),
             boot_epoch=patch_boot_epoch(),reboot_required=patch_reboot_pending(),kernel=os.uname().release,op=pve_op_last())
    if not IS_PVE:return out
    out['pveversion']=safe(lambda:run(['/usr/bin/pveversion'],20),'')[:200]
    out['services']={n:(safe(lambda n=n:subprocess.run(['/usr/bin/systemctl','is-active',n+'.service'],capture_output=True,text=True,timeout=10).stdout.strip(),'unknown') or 'unknown') for n in PVE_SERVICES}
    pools=safe(lambda:run(['/usr/sbin/zpool','list','-H','-o','name'],20).split(),None) if pathlib.Path('/usr/sbin/zpool').exists() else []
    out['zfs']=None if pools is None else ('none' if not pools else safe(lambda:run(['/usr/sbin/zpool','status','-x'],30),'unknown')[:400])
    out['dpkg_audit']=safe(lambda:subprocess.run(['/usr/bin/dpkg','--audit'],capture_output=True,text=True,timeout=60,env=ENV).stdout.strip(),'unknown')[:400]
    q=safe(lambda:run(['/usr/bin/pvecm','status'],20),'')
    out['quorate']=bool(re.search(r'^Quorate:\s+Yes\s*$',q,re.M))
    return out
def pve_action(action):
    if action=='pve_node_status':return pve_node_status()
    w=pve_wire(action)
    if not IS_PVE or not w:raise ValueError('Node maintenance action prohibited')
    name,g=w;run_id=g[0]
    if name in ('plan','upgrade'):
        if pve_op_locked():raise RuntimeError('A node maintenance step is still running')
        atomic_json(BASE/'pve-op.json',dict(run=run_id,op=name,state='running',started=int(time.time()),ended=None,error=None,agent_version=VERSION))
        subprocess.run(['/usr/bin/systemd-run','--quiet','--collect','--unit=hx-pve-%s-%s'%(name,run_id[:12]),'--description=HX RMM node maintenance '+name,
                        '/usr/bin/python3',str(BASE/'agent.py'),'pveop',name,run_id],check=True,timeout=20,capture_output=True)
        return dict(started=name,run=run_id)
    if name=='maint':
        p=subprocess.run(['/usr/sbin/ha-manager','crm-command','node-maintenance','enable' if g[1]=='on' else 'disable',pve_node()],capture_output=True,text=True,timeout=60,env=ENV)
        if p.returncode!=0:raise RuntimeError('ha-manager: '+(p.stderr or p.stdout).strip()[-300:])
        return dict(maintenance=g[1],node=pve_node())
    if name=='reboot':
        if pve_op_locked():raise RuntimeError('A node maintenance step is still running')
        p=subprocess.run(['/usr/bin/systemd-run','--quiet','--collect','--on-active=10','--unit=hx-pve-reboot-'+run_id[:12],'--description=HX RMM node maintenance restart','/usr/bin/systemctl','reboot'],timeout=20,capture_output=True,text=True)
        if p.returncode!=0 and 'already' not in (p.stderr or '').lower():raise RuntimeError('Restart could not be scheduled')
        return dict(reboot='scheduled',delay_seconds=10,boot_epoch=patch_boot_epoch())
    vmid=g[1];tool='/usr/sbin/qm' if pathlib.Path('/etc/pve/qemu-server/%s.conf'%vmid).exists() else '/usr/sbin/pct' if pathlib.Path('/etc/pve/lxc/%s.conf'%vmid).exists() else None
    if not tool:raise RuntimeError('Guest %s is not on this node'%vmid)
    args=[tool,'shutdown',vmid,'--timeout','170'] if g[2]=='shutdown' else [tool,'start',vmid]
    if tool.endswith('/qm') and g[2]=='shutdown':args+=['--forceStop','0']
    subprocess.run(['/usr/bin/systemd-run','--quiet','--collect','--unit=hx-pve-guest-%s-%s'%(vmid,run_id[:8]),'--description=HX RMM node maintenance guest '+g[2]]+args,check=True,timeout=20,capture_output=True)
    return dict(guest=int(vmid),request=g[2])
def pve_op_run(name,run_id):
    import fcntl
    with (BASE/'pve-op.lock').open('a+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        st=dict(run=run_id,op=name,state='running',started=int(time.time()),ended=None,error=None,agent_version=VERSION)
        atomic_json(BASE/'pve-op.json',st)
        try:
            if name=='plan':
                p=subprocess.run(['/usr/bin/apt-get','-o','APT::Update::Error-Mode=any','update'],capture_output=True,text=True,timeout=600,env=ENV)
                if p.returncode!=0:raise RuntimeError('apt-get update failed: '+(p.stderr or p.stdout)[-400:])
                p=subprocess.run(['/usr/bin/apt-get','-s','dist-upgrade'],capture_output=True,text=True,timeout=180,env=ENV)
                if p.returncode!=0:raise RuntimeError('APT simulation failed: '+(p.stderr or p.stdout)[-400:])
                st['plan']=pve_apt_plan(p.stdout);st['plan']['reboot_required']=patch_reboot_pending();st['output']=p.stdout[-6000:]
            else:
                p=subprocess.run(['/usr/bin/apt-get','-y','--no-remove','-o','Dpkg::Options::=--force-confdef','-o','Dpkg::Options::=--force-confold','dist-upgrade'],
                                 capture_output=True,text=True,timeout=5400,env={**ENV,'NEEDRESTART_MODE':'a'})
                st['output']=(p.stdout+p.stderr)[-6000:]
                if p.returncode!=0:raise RuntimeError('apt-get dist-upgrade failed (%d)'%p.returncode)
                audit=subprocess.run(['/usr/bin/dpkg','--audit'],capture_output=True,text=True,timeout=60,env=ENV).stdout.strip()
                if audit:raise RuntimeError('dpkg audit not clean after the upgrade: '+audit[:300])
                st['reboot_required']=patch_reboot_pending()
            st.update(state='done',ended=int(time.time()))
        except Exception as e:
            st.update(state='failed',ended=int(time.time()),error=str(e)[:600])
        atomic_json(BASE/'pve-op.json',st)

def consent_sessions():
    import re
    rows=[]
    for line in run(['/usr/bin/loginctl','list-sessions','--no-legend'],5).splitlines():
        sid=(line.split() or [''])[0]
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,32}',sid):continue
        p=dict(l.split('=',1) for l in run(['/usr/bin/loginctl','show-session',sid,'-p','Type','-p','Active','-p','Name','-p','User','-p','Display','-p','Remote','-p','LockedHint','-p','Class'],5).splitlines() if '=' in l)
        if p.get('Type') in ('x11','wayland') and p.get('Active')=='yes' and p.get('Remote')!='yes' and p.get('Class','user')=='user' and re.fullmatch(r'[a-z_][a-z0-9_.-]{0,31}',p.get('Name','')) and p.get('User','').isdigit():rows.append(p)
    return rows
def consent_ask(action):
    import re,signal
    m=re.fullmatch(CONSENT_RE,action);seconds=int(m[1]);recorded=m[2]=='1';who=m[3]
    rows=safe(consent_sessions,[])
    if not rows:return {'answer':'nobody'}
    p=rows[0]
    if p.get('LockedHint')=='yes':return {'answer':'nobody','user':p['Name']}
    tool=next((t for t in ('/usr/bin/zenity','/usr/bin/kdialog') if os.path.exists(t)),None)
    if not tool:return {'answer':'unavailable','user':p['Name']}
    uid=int(p['User']);runtime=f'/run/user/{uid}'
    import pwd
    env={'PATH':'/usr/bin:/bin','HOME':pwd.getpwuid(uid).pw_dir,'XDG_RUNTIME_DIR':runtime,'DBUS_SESSION_BUS_ADDRESS':f'unix:path={runtime}/bus','DISPLAY':p.get('Display') or ':0','LANG':os.environ.get('LANG','C.UTF-8')}
    if p['Type']=='wayland':
        sock=sorted(x.name for x in pathlib.Path(runtime).glob('wayland-*') if not x.name.endswith('.lock'))
        if sock:env['WAYLAND_DISPLAY']=sock[0]
    text=who+' (HX RMM) wants to open a root terminal on this computer.'+(' The session will be recorded.' if recorded else '')+'\n\nAllow the remote session?'
    title='HX remote session request'
    args=[tool,'--question','--title='+title,'--text='+text,'--ok-label=Allow','--cancel-label=Deny','--default-cancel','--timeout='+str(seconds)] if tool.endswith('zenity') else [tool,'--title',title,'--yes-label','Allow','--no-label','Deny','--yesno',text]
    proc=subprocess.Popen(['/usr/sbin/runuser','-u',p['Name'],'--','/usr/bin/env','-i',*[k+'='+v for k,v in env.items()],*args],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,start_new_session=True)
    try:_,err=proc.communicate(timeout=seconds+3)
    except subprocess.TimeoutExpired:
        try:os.killpg(proc.pid,signal.SIGTERM)
        except ProcessLookupError:pass
        proc.wait(5);return {'answer':'timeout','user':p['Name']}
    err=(err or b'').decode(errors='replace').lower()
    if proc.returncode==0:return {'answer':'allowed','user':p['Name']}
    if proc.returncode==5:return {'answer':'timeout','user':p['Name']}
    # Deny, closing the window, and a dialog that could not open all refuse: never start a session on a doubt.
    if proc.returncode==1:return {'answer':'declined','user':p['Name']}
    return {'answer':'unavailable','user':p['Name'],'error':err.strip()[:160]}
def wake_on_lan(action):
    import ipaddress,re
    m=re.fullmatch(WAKE_RE,action);mac=bytes.fromhex(m[1]);target=ipaddress.IPv4Address(m[2])
    # Only the broadcast address of a network this computer is on: never a unicast or a foreign network.
    nets=[ipaddress.IPv4Interface(c).network for n in nics() for c in n['ipv4']]
    if not any(target==net.broadcast_address and 8<=net.prefixlen<=30 for net in nets):raise ValueError('Broadcast address is not on a local network')
    packet=b'\xff'*6+mac*16
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1)
        for port in (9,7):s.sendto(packet,(str(target),port))
    return {'sent':True,'mac':':'.join(m[1][i:i+2] for i in range(0,12,2)),'broadcast':str(target),'packets':2}
# HX NETWORK DISCOVERY 1.0: read-only scan of one private IPv4 network (at most 256 addresses) for HX RMM's
# Network devices page. One ICMP echo per address (two rounds), TCP connections to the listed ports (closed again at
# once, nothing is sent), the kernel's ARP table for MAC addresses, and reverse DNS names. Nothing is changed and no
# credentials are tried.
NET_SCAN_RE=r'net_scan:([0-9a-f]{32}):((?:[0-9]{1,3}\.){3}[0-9]{1,3})/(2[4-9]|3[0-2]):((?:[1-9][0-9]{0,4})(?:,[1-9][0-9]{0,4}){0,15})?'
NET_SCAN_PRIVATE=('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')
NET_SCAN_LIMIT=30000
def net_scan_wire(action):
    import ipaddress,re
    m=re.fullmatch(NET_SCAN_RE,action)
    if not m:return None
    try:net=ipaddress.IPv4Network(m[2]+'/'+m[3],strict=True)
    except ValueError:return None
    ports=[int(x) for x in m[4].split(',')] if m[4] else []
    if not any(net.subnet_of(ipaddress.IPv4Network(p)) for p in NET_SCAN_PRIVATE) or any(not 1<=x<=65535 for x in ports) or len(set(ports))!=len(ports):return None
    return net,ports
def net_scan_targets(net):
    return [str(a) for a in (net.hosts() if net.prefixlen<31 else net)]
def net_scan_ping(targets,rounds=2,wait=1.5):
    """{address: round-trip ms} of the addresses that answered an ICMP echo."""
    import secrets,select,socket,struct
    def checksum(b):
        if len(b)%2:b+=b'\0'
        v=sum(struct.unpack('!%dH'%(len(b)//2),b));v=(v>>16)+(v&0xffff);v+=v>>16;return ~v&0xffff
    try:s=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP);raw=True
    except PermissionError:s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM,socket.IPPROTO_ICMP);raw=False
    ident=secrets.randbelow(65536);index={a:i for i,a in enumerate(targets)};sent={};found={}
    with s:
        s.setblocking(False)
        for _ in range(rounds):
            for a in targets:
                if a in found:continue
                seq=index[a]&0xffff;payload=b'HX-RMM-scan'
                pkt=struct.pack('!BBHHH',8,0,checksum(struct.pack('!BBHHH',8,0,0,ident,seq)+payload),ident,seq)+payload
                try:s.sendto(pkt,(a,0));sent[a]=time.monotonic()
                except OSError:pass
                time.sleep(0.002)
            end=time.monotonic()+wait
            while time.monotonic()<end:
                if not select.select([s],[],[],max(0,end-time.monotonic()))[0]:continue
                try:data,(src,_)=s.recvfrom(2048)
                except OSError:continue
                if raw:data=data[(data[0]&0x0f)*4:]
                if len(data)>=8 and data[0]==0 and src in sent and src not in found:
                    rid,seq=struct.unpack('!HH',data[4:8])
                    if seq==index[src]&0xffff and (rid==ident or not raw):found[src]=round((time.monotonic()-sent[src])*1000,1)
    return found
def net_scan_ports(targets,ports,timeout=0.6):
    """{address: [open ports]}: a TCP connection that completes is closed again without sending anything."""
    import concurrent.futures,socket
    def probe(job):
        a,p=job
        try:
            with socket.create_connection((a,p),timeout=timeout):return a,p
        except OSError:return None
    out={}
    if not ports:return out
    with concurrent.futures.ThreadPoolExecutor(max_workers=128) as pool:
        for r in pool.map(probe,[(a,p) for a in targets for p in ports]):
            if r:out.setdefault(r[0],[]).append(r[1])
    return {a:sorted(v) for a,v in out.items()}
def net_scan_arp(net,path='/proc/net/arp'):
    """{address: MAC} of the complete entries of the kernel's ARP table inside the network."""
    import ipaddress,re
    out={}
    for line in pathlib.Path(path).read_text().splitlines()[1:]:
        f=line.split()
        if len(f)<6 or not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}',f[3].lower()) or f[3]=='00:00:00:00:00:00':continue
        try:
            if int(f[2],16)&2 and ipaddress.IPv4Address(f[0]) in net:out[f[0]]=f[3].lower()
        except ValueError:continue
    return out
def net_scan_names(addresses,limit=20):
    import concurrent.futures,socket
    out={}
    if not addresses:return out
    pool=concurrent.futures.ThreadPoolExecutor(max_workers=32)
    jobs={pool.submit(socket.gethostbyaddr,a):a for a in addresses}
    try:
        for f in concurrent.futures.as_completed(jobs,timeout=limit):
            try:out[jobs[f]]=inv_text(f.result()[0],120).rstrip('.').lower()
            except Exception:pass
    except concurrent.futures.TimeoutError:pass
    pool.shutdown(wait=False,cancel_futures=True)
    return out
def net_scan_own():
    import ipaddress
    out=[]
    for line in (safe(lambda:run(['/usr/sbin/ip','-4','-o','addr','show'],5)) or safe(lambda:run(['/usr/bin/ip','-4','-o','addr','show'],5)) or '').splitlines():
        f=line.split()
        if 'inet' in f:
            try:out.append(str(ipaddress.IPv4Interface(f[f.index('inet')+1]).ip))
            except (ValueError,IndexError):pass
    return out
def net_scan_gateways(net,path='/proc/net/route'):
    """HX NETWORK MAP 1.0: the default gateways of this device that are inside the network, for the network map."""
    import ipaddress,socket,struct
    out=[]
    for line in pathlib.Path(path).read_text().splitlines()[1:]:
        f=line.split()
        try:
            if len(f)<4 or f[1]!='00000000' or not int(f[3],16)&2:continue
            a=socket.inet_ntoa(struct.pack('<L',int(f[2],16)))
            if ipaddress.IPv4Address(a) in net and a not in out:out.append(a)
        except (ValueError,struct.error,OSError):continue
    return out
def net_scan_pack(rows,meta):
    """Fit the result into the command channel: drop names, then rows, and say so."""
    out=dict(meta,hosts=rows,truncated=False)
    if len(json.dumps(out,sort_keys=True))<=NET_SCAN_LIMIT:return out
    out['hosts']=[[r[0],r[1],'',r[3],r[4]] for r in rows];out['truncated']=True
    while out['hosts'] and len(json.dumps(out,sort_keys=True))>NET_SCAN_LIMIT:out['hosts']=out['hosts'][:-8]
    return out
def net_scan(action):
    w=net_scan_wire(action)
    if not w:raise ValueError('Invalid network scan')
    net,ports=w;begin=time.monotonic();targets=net_scan_targets(net)
    rtt=net_scan_ping(targets);opened=net_scan_ports(targets,ports)
    arp=safe(lambda:net_scan_arp(net),{});own=[a for a in net_scan_own() if a in targets]
    alive=sorted(set(rtt)|set(opened)|set(arp)|set(own),key=lambda a:tuple(map(int,a.split('.'))))
    names=net_scan_names(alive)
    rows=[[a,arp.get(a,''),names.get(a,''),rtt.get(a),opened.get(a,[])] for a in alive]
    return net_scan_pack(rows,{'network':str(net),'ports':ports,'scanned':len(targets),'own':own,'gateways':safe(lambda:net_scan_gateways(net),[]),'seconds':round(time.monotonic()-begin,1),'columns':['address','mac','name','ms','ports']})

# ---------------------------------------------------------------------------------------------- HX LINUX AGENT CHANNEL 1.0
# Remote terminal, Script Library and device tools without an SSH login to this device. A signed, single-use
# shell_open:<token> or script_open:<token> ticket makes the agent open one more SSH connection to the server, over its
# own enrolled key (the same way it reports), that presents the token; the server hands that stream to the Remote
# broker. Nothing listens on this device and the server never logs in to it.
#   shell   a root login shell on a pseudo-terminal. Server: b'HXSHELL1\n', then frames 0 = keyboard bytes,
#           1 = size (cols, rows as two big-endian 16-bit numbers), 2 = close. Agent: the terminal's output, raw.
#   script  as on a Mac: server 3 = {"size","timeout","sha256"}, 0 = script bytes, 2 = stop; agent 0 = output,
#           4 = {"state","code","message"} once the script ended.
# Turn them off on the device with: touch /opt/hxagent/remote-shell.disabled (or scripts.disabled)
STREAM_OPEN_RE=r'(?:shell|script)_open:([0-9a-f]{32})'
STREAM_SLOTS=4; SHELL_MAX_SECONDS=2*3600+300
SCRIPT_MAX=12*1024*1024   # device tools upload files of up to 8 MB inside the program
STREAM_PATH='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
def stream_disabled(kind):
    return (BASE/('remote-shell.disabled' if kind=='shell' else 'scripts.disabled')).exists()
def frame(kind,payload=b''):
    import struct
    return struct.pack('>BH',kind,len(payload))+payload
def read_exact(f,n):
    b=b''
    while len(b)<n:
        c=f.read(n-len(b))
        if not c:raise EOFError('Stream closed')
        b+=c
    return b
def read_frame(f):
    import struct
    k,n=struct.unpack('>BH',read_exact(f,3));return k,read_exact(f,n)
def stream_slot():
    import fcntl
    d=BASE/'streams';d.mkdir(mode=0o700,exist_ok=True)
    for i in range(STREAM_SLOTS):
        f=(d/('slot-%d.lock'%i)).open('a+b')
        try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);return f
        except BlockingIOError:f.close()
    raise RuntimeError('Remote session limit reached on this device')
def stream_dir():
    return '/root' if os.path.isdir('/root') and os.access('/root',os.X_OK) else '/'

def stream_env():
    return {'PATH':STREAM_PATH,'HOME':'/root','USER':'root','LOGNAME':'root','SHELL':'/bin/bash','LANG':'C.UTF-8','TERM':'xterm-256color','TMPDIR':'/tmp'}
def stream_connect(kind,token):
    """An SSH connection to the server that presents the ticket's token; returns the ssh process (pipes)."""
    e=endpoints()[0]
    p=subprocess.Popen(ssh_args(BASE/'id_ed25519',e),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,close_fds=True,bufsize=0)
    p.stdin.write(json.dumps(dict(mode='shell_attach',host=HOST,kind='linux',token=token,agent_version=VERSION)).encode()+b'\n');p.stdin.flush()
    return p
def script_receive(f):
    """The script the broker sends: header frame, then exactly SIZE bytes whose SHA-256 it named."""
    import hashlib,re
    if read_exact(f,10)!=b'HXSCRIPT1\n':raise ValueError('Unexpected stream')
    k,raw=read_frame(f);h=json.loads(raw)
    if (k!=3 or not isinstance(h,dict) or set(h)!={'size','timeout','sha256'} or type(h['size']) is not int or not 0<h['size']<=SCRIPT_MAX
            or type(h['timeout']) is not int or not 30<=h['timeout']<=43200 or not isinstance(h['sha256'],str) or not re.fullmatch('[0-9a-f]{64}',h['sha256'])):
        raise ValueError('Invalid script header')
    body=bytearray()
    while len(body)<h['size']:
        k,part=read_frame(f)
        if k!=0 or len(body)+len(part)>h['size']:raise ValueError('Invalid script body')
        body+=part
    if hashlib.sha256(body).hexdigest()!=h['sha256']:raise ValueError('Script checksum mismatch')
    return bytes(body),h['timeout']
def kill_group(pid):
    import signal
    for sig in (signal.SIGTERM,signal.SIGKILL):
        try:os.killpg(pid,sig)
        except (ProcessLookupError,PermissionError):return
        time.sleep(2)
def script_execute(body,limit,send,stopped):
    """Run BODY with /bin/bash as root in its own session; SEND(bytes) gets the output. Returns (state, exit code).
    The script reaches bash through a pipe, never a file: a password a tool sets is not written to the disk."""
    import threading
    rd,wr=os.pipe()
    try:
        p=subprocess.Popen(['/bin/bash','/dev/fd/%d'%rd],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,cwd=stream_dir(),env=stream_env(),start_new_session=True,close_fds=True,pass_fds=(rd,))
    except BaseException:
        os.close(wr);raise
    finally:
        os.close(rd)
    def feed():
        try:
            view=memoryview(body)
            while view:view=view[os.write(wr,view[:65536]):]
        except OSError:pass
        finally:os.close(wr)
    def pump():
        while True:
            b=os.read(p.stdout.fileno(),16384)
            if not b:break
            try:send(b)
            except OSError:pass
    threading.Thread(target=feed,daemon=True).start()
    t=threading.Thread(target=pump,daemon=True);t.start()
    end=time.monotonic()+limit;why=None
    while p.poll() is None:
        why='cancelled' if stopped.is_set() else 'timeout' if time.monotonic()>end else None
        if why:kill_group(p.pid);break
        time.sleep(0.2)
    p.wait();t.join(5);p.stdout.close()
    kill_group(p.pid)   # anything the script left running in its session
    return (why or 'done'),(None if why else p.returncode)
def script_stream(token):
    import threading
    os.umask(0o077)   # what a script creates is private unless it says otherwise, as over SSH
    slot=stream_slot()
    try:
        p=stream_connect('script',token);lock=threading.Lock();stopped=threading.Event()
        def send(b,kind=0):
            with lock:
                for i in range(0,max(len(b),1),60000):p.stdin.write(frame(kind,b[i:i+60000]))
                p.stdin.flush()
        try:
            body,limit=script_receive(p.stdout)
            def watch():
                try:
                    while read_frame(p.stdout)[0]!=2:pass
                except Exception:pass
                stopped.set()
            threading.Thread(target=watch,daemon=True).start()
            print('Script session',token[:8],'started',file=sys.stderr,flush=True)
            state,code=script_execute(body,limit,send,stopped)
            send(json.dumps(dict(state=state,code=code,message={'timeout':'Stopped after the time limit','cancelled':'Stopped'}.get(state,''))).encode(),4)
            print('Script session',token[:8],state,code,file=sys.stderr,flush=True)
        except Exception as ex:
            try:send(json.dumps(dict(state='error',code=None,message=''.join(c for c in str(ex) if c.isprintable())[:200])).encode(),4)
            except Exception:pass
            raise
        finally:
            try:p.stdin.close()
            except OSError:pass
            try:p.wait(15)
            except subprocess.TimeoutExpired:p.kill()
    finally:
        slot.close()
def shell_stream(token):
    """A root login shell on a pseudo-terminal, joined to the stream until either side closes it."""
    import fcntl,pty,select,struct,termios,threading
    slot=stream_slot()
    try:
        p=stream_connect('shell',token)
        line=b''
        while not line.endswith(b'\n'):
            c=p.stdout.read(1)
            if not c or len(line)>16:raise RuntimeError('The server did not accept the session')
            line+=c
        if line!=b'HXSHELL1\n':raise RuntimeError('Unexpected stream')
        pid,master=pty.fork()
        if pid==0:
            try:
                os.chdir(stream_dir())
                os.execve('/bin/bash',['-bash','--login'],stream_env())
            finally:os._exit(127)
        print('Shell session',token[:8],'started',file=sys.stderr,flush=True)
        done=threading.Event();end=time.monotonic()+SHELL_MAX_SECONDS
        def size(cols,rows):
            if 20<=cols<=400 and 5<=rows<=160:fcntl.ioctl(master,termios.TIOCSWINSZ,struct.pack('HHHH',rows,cols,0,0))
        size(100,28)
        def keyboard():
            try:
                while True:
                    k,b=read_frame(p.stdout)
                    if k==0:
                        while b:b=b[os.write(master,b):]
                    elif k==1 and len(b)==4:size(*struct.unpack('>HH',b))
                    else:break
            except (OSError,EOFError,ValueError):pass
            done.set()
        threading.Thread(target=keyboard,daemon=True).start()
        try:
            while not done.is_set() and time.monotonic()<end:
                r,_,_=select.select([master],[],[],1)
                if not r:continue
                try:b=os.read(master,16384)
                except OSError:break       # the shell exited
                if not b:break
                p.stdin.write(b);p.stdin.flush()
        except (OSError,ValueError):pass
        finally:
            try:os.killpg(pid,1)           # hang up the shell and what it started in its session
            except (ProcessLookupError,PermissionError):pass
            kill_group(pid)
            try:os.waitpid(pid,0)
            except ChildProcessError:pass
            os.close(master)
            try:p.stdin.close()
            except OSError:pass
            try:p.wait(15)
            except subprocess.TimeoutExpired:p.kill()
            print('Shell session',token[:8],'ended',file=sys.stderr,flush=True)
    finally:
        slot.close()
def stream_open(action):
    import re
    m=re.fullmatch(STREAM_OPEN_RE,action);kind=action.split(':')[0][:-5]
    if not m:raise ValueError('Invalid session ticket')
    if stream_disabled(kind):raise RuntimeError(('Remote shell' if kind=='shell' else 'Scripts')+' turned off on this device')
    # Detached from the command channel (its own session), so a restart of the channel never stops the session.
    with open('/var/log/hxagent.log','ab') as log:
        subprocess.Popen([sys.executable,'-E','-s',str(BASE/'agent.py'),'stream',kind,m[1]],stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=True,close_fds=True,cwd=str(BASE),env=ENV)
    return {kind:'started','identity':'root'}

def command_action(action,r):
    if action.startswith(('shell_open:','script_open:')):return stream_open(action)  # HX LINUX AGENT CHANNEL 1.0
    if action.startswith('av_'):return av_command(action)  # HX ANTIVIRUS 1.0
    if action.startswith('consent_ask:'):return consent_ask(action)
    if action.startswith('wake_on_lan:'):return wake_on_lan(action)
    if action=='pve_node_status' or action.startswith('pve_'):return pve_action(action)
    if action.startswith('net_scan:'):return net_scan(action)
    if action.startswith('sw_status:'):return sw_status(action)
    if action.startswith(('sw_install:','sw_remove:')):return sw_start(action)
    if action=='relay_off' or action.startswith('relay_on:'):return relay_action(action)
    if action=='patch_inventory':return patch_inventory()
    if action=='patch_status':return patch_status()
    if action.startswith('patch_install:'):return patch_install(action)
    if action.startswith('patch_reboot:'):return patch_reboot(action)
    if action.startswith('process_stop:'):return stop_process(action)
    if action=='service_inventory':
        lines=run(['/usr/bin/systemctl','list-units','--type=service','--all','--no-legend','--no-pager','--plain'],12).splitlines()
        rows=[]
        for line in lines:
            parts=line.split(None,4)
            if len(parts)>=4:rows.append(dict(name=parts[0][:96],load=parts[1][:24],state=parts[2][:24],substate=parts[3][:24]))
        return {'services':rows[:180],'total':len(rows),'truncated':len(rows)>180,'scope':'Loaded systemd service units'}
    if action=='process_inventory':
        lines=run(['/usr/bin/ps','-eo','pid=,pcpu=,rss=,comm=','--sort=-rss'],10).splitlines();rows=[]
        for line in lines[:100]:
            parts=line.split(None,3)
            if len(parts)==4:
                row=dict(pid=int(parts[0]),cpu_percent_lifetime=float(parts[1]),rss_kib=int(parts[2]),name=parts[3][:80])
                identity=safe(lambda:process_identity(row['pid']))
                if identity and valid_action(f'process_stop:{row["pid"]}:{identity[1]}:{identity[0]}'):row.update(executable=identity[0],identity=identity[1])
                rows.append(row)
        return {'processes':rows,'total':len(lines),'truncated':len(lines)>100,'scope':'Top 100 by RSS; CPU is lifetime average, not interval usage'}
    if action=='time_health':
        t=safe(lambda:run(['/usr/bin/timedatectl','show','-p','NTPSynchronized','-p','NTP','-p','Timezone'],5)); details=safe(lambda:run(['/usr/bin/timedatectl','timesync-status'],5))
        chrony=safe(lambda:run(['/usr/bin/chronyc','tracking'],5)) if pathlib.Path('/usr/bin/chronyc').exists() else None
        return {'system_time_epoch':time.time(),'time_status':t,'timesyncd':details,'chrony':chrony,'note':'Provider output; null means unavailable, not synchronized'}
    if action=='agent_status':return component_status()
    if action=='agent_logs':
        # Only fixed agent unit status and recent known updater outcomes, no arbitrary log paths.
        raw=run(['/usr/bin/journalctl','-u','hxagent-update.service','-n','40','--no-pager','-o','short-iso'],10)
        rows=[]
        for line in raw.splitlines():
            for prefix in ('Agent updated to','New release available; agent busy','Update failed; current agent retained','Updates disabled','Enrollment incomplete'):
                if prefix in line:rows.append(line[:line.index(prefix)]+prefix+(line[line.index(prefix)+len(prefix):][:30] if prefix=='Agent updated to' else ''));break
        return {'update_events':rows[-25:],'components':component_status(),'scope':'Recognized updater outcomes; unrecognized messages omitted'}
    if action=='heartbeat_now':return request_component('hxagent-heartbeat.service')
    if action=='force_update':return {'request':'deferred until command lock released'}
    if ':' in action and valid_action(action):
        verb,name=action.split(':',1);state=run(['/usr/bin/systemctl','show',name,'-p','Id','-p','LoadState'],4)
        properties=dict(l.split('=',1) for l in state.splitlines() if '=' in l)
        if properties.get('Id')!=name or properties.get('LoadState')!='loaded':raise RuntimeError('Service not loaded or alias')
        subprocess.run(['/usr/bin/systemctl',verb.removeprefix('service_'),'--no-block','--',name],check=True,timeout=10,capture_output=True)
        return {'service':name,'operation':verb,'request':'accepted','completion':'Check service inventory for actual state'}
    if action=='diagnostics':
        if not 0<=time.time()-r.get('sampled',0)<=240:raise ValueError('Heartbeat cache stale')
        return {k:r.get(k) for k in ('sampled','cpu','memory','uptime','disks','network','checks')}
    if action=='services':return {'services':services()}
    if action=='patch_scan':
        state=run(['/usr/bin/systemctl','show','hxagent-patch.service','-p','ActiveState','--value'])
        if state in ('active','activating','reloading','deactivating'):return {'scan':'already running or transitioning','completion':'See patch compliance after scan'}
        subprocess.run(['/usr/bin/systemctl','start','--no-block','hxagent-patch.service'],check=True,timeout=10,capture_output=True)
        return {'scan':'requested','completion':'Request accepted, not a completed scan'}
    raise ValueError('Unsupported action')
def atomic_json(path,obj):
    import tempfile
    with tempfile.NamedTemporaryFile(mode='w',dir=BASE,prefix='.command-data-',delete=False) as f:
        json.dump(obj,f,allow_nan=False);f.flush();os.fsync(f.fileno());tmp=f.name
    os.replace(tmp,path)

# HX PATCH CENTER 1.8.0: Linux patch management (APT, DNF, Zypper and pacman: exact package versions, signed tickets only)
PATCH_LIST_MAX=120; PATCH_INSTALL_MAX=100
PATCH_INSTALL_RE=r'patch_install:([0-9a-f]{32}):r([01]):([0-9a-f]{32}(?:,[0-9a-f]{32}){0,99})'
PATCH_REBOOT_RE=r'patch_reboot:([0-9a-f]{32})'
# Proxmox VE nodes are never patched through Patch Center (cluster and HA need a rolling, evacuating sequence).
PATCH_LIFECYCLE_HOST=r'(?!)'
PATCH_REBOOT_PKG=(r'^(?:linux-(?:image|modules)|proxmox-kernel|pve-kernel|libc6$|systemd$|dbus$|libssl|openssl$|intel-microcode|amd64-microcode|'
                  r'kernel(?:-core|-default|-modules(?:-core)?)?$|glibc$|openssl-libs$|libopenssl|dbus-1$|dbus-broker$|microcode_ctl$|ucode-(?:intel|amd)$|'
                  r'linux(?:-lts|-zen|-hardened)?$|(?:intel|amd)-ucode$|linux-firmware$|'
                  r'sys-kernel/(?:gentoo-kernel(?:-bin)?|gentoo-sources|vanilla-kernel|linux-firmware)$|sys-libs/glibc$|sys-apps/systemd$|sys-apps/dbus$|'
                  r'dev-libs/openssl$|sys-firmware/intel-microcode$)')
PATCH_LINE=r'([a-z0-9][a-z0-9+.-]*)/(\S+) (\S+) (\S+) \[upgradable from: (\S+)\]'
def patch_id(name,version):
    import hashlib
    return hashlib.sha256((name+'='+version).encode()).hexdigest()[:32]
def patch_boot_epoch():
    for line in pathlib.Path('/proc/stat').read_text().splitlines():
        if line.startswith('btime '):return int(line.split()[1])
    return None
def patch_reboot_pending():
    # APT writes /run/reboot-required and libzypp /run/reboot-needed; DNF, Zypper and pacman installs leave a mark for the
    # current boot (patch_mark_reboot); on Arch an upgraded kernel removes the running kernel's modules.
    if pathlib.Path('/run/reboot-required').exists() or pathlib.Path('/run/reboot-needed').exists():return True
    try:
        if json.loads((BASE/'patch-reboot.json').read_text()).get('boot')==patch_boot_epoch():return True
    except (OSError,ValueError,AttributeError):pass
    if not pathlib.Path('/usr/bin/pacman').is_file():return False
    mods=pathlib.Path('/usr/lib/modules')   # containers have no kernel of their own: no modules, nothing to compare
    return bool(safe(lambda:mods.is_dir() and any(mods.iterdir()) and not (mods/os.uname().release).exists(),False))
def patch_disabled():return (BASE/'patches.disabled').exists()
def patch_rows(lines):
    import re
    rows=[]
    for line in lines:
        m=re.fullmatch(PATCH_LINE,line.strip())
        if not m:continue
        name,archives,new,arch,old=m.groups();sec='security' in archives.lower()
        rows.append(dict(i=patch_id(name,new),k='',t=(name+' '+old+' -> '+new)[:100],c='Security Updates' if sec else 'Updates',s='Security' if sec else '',m=0,
                         r=1 if re.match(PATCH_REBOOT_PKG,name) else 0,d=0,p=0,name=name,version=new,current=old,archive=archives[:80],arch=arch,pm='apt'))
    rows.sort(key=lambda x:(x['c']!='Security Updates',x['name']))
    return rows
def patch_record(lines,ok,error='',rows=None):
    rows=(patch_rows(lines) if rows is None else rows) if ok else []
    atomic_json(BASE/'patch-inventory.json',dict(available=True,ok=ok,scanned=int(time.time()),total=len(rows),error=error[:300],rows=rows))
    apps_record()
def patch_locked():
    import fcntl
    with (BASE/'patch-install.lock').open('a+b') as f:
        try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return True
        fcntl.flock(f,fcntl.LOCK_UN);return False
def patch_inventory():
    out=dict(available=False,agent_version=VERSION,reboot_pending=patch_reboot_pending(),boot_epoch=patch_boot_epoch(),disabled=patch_disabled())
    try:inv=json.loads((BASE/'patch-inventory.json').read_text())
    except (OSError,ValueError):return out
    rows=inv.get('rows') or []
    out.update(available=True,ok=inv.get('ok') is True,scanned=inv.get('scanned'),total=len(rows),truncated=len(rows)>PATCH_LIST_MAX,error=inv.get('error') or '',
               updates=[{k:x[k] for k in ('i','k','t','c','s','m','r','d','p')} for x in rows[:PATCH_LIST_MAX]])
    out['updates']+=[dict({k:x.get(k) for k in ('i','k','t','c','s','m','r','d','p','src')},app=app_key(x),v=x.get('version') or '') for x in apps_rows()[:APP_MAX]]
    out['apps']=apps_state()
    return out
def patch_last():
    try:last=json.loads((BASE/'patch-install.json').read_text())
    except (OSError,ValueError):return None
    if last.get('state') in ('starting','running') and not patch_locked() and time.time()-(last.get('started') or 0)>120:
        last.update(state='interrupted',phase='done',error=last.get('error') or 'Installer stopped unexpectedly')
    return last
def patch_status():
    last=patch_last()
    return dict(agent_version=VERSION,running=patch_locked() or bool(last and last.get('state') in ('starting','running')),reboot_pending=patch_reboot_pending(),boot_epoch=patch_boot_epoch(),disabled=patch_disabled(),last=last)
def patch_install(action):
    import re
    m=re.fullmatch(PATCH_INSTALL_RE,action)
    if not m or re.match(PATCH_LIFECYCLE_HOST,HOST) or IS_PVE:raise ValueError('Patch action prohibited')
    if patch_disabled():raise RuntimeError('Patching disabled on this endpoint')
    if patch_status()['running']:raise RuntimeError('A patch installation is still running')
    dep,reboot,ids=m[1],m[2],m[3].split(',')
    try:rows={x['i']:x for x in json.loads((BASE/'patch-inventory.json').read_text()).get('rows') or []}
    except (OSError,ValueError):rows={}
    apps={x['i']:x for x in apps_rows()}
    items=[dict(id=i,name=rows[i]['name'],version=rows[i]['version'],title=rows[i]['t'],pm=rows[i].get('pm') or 'apt',arch=rows[i].get('arch') or '',**({'pkgs':rows[i]['pkgs']} if rows[i].get('pkgs') else {})) if i in rows else dict(apps[i],id=i,title=apps[i]['t']) if i in apps else dict(id=i) for i in ids]
    atomic_json(BASE/'patch-plan.json',dict(deployment=dep,reboot='if_required' if reboot=='1' else 'never',items=items))
    atomic_json(BASE/'patch-install.json',dict(deployment=dep,state='starting',phase='starting',started=int(time.time()),reboot_policy='if_required' if reboot=='1' else 'never',requested=len(ids),results=[],agent_version=VERSION))
    subprocess.run(['/usr/bin/systemd-run','--quiet','--collect','--unit=hx-patch-install-'+dep[:12],'--description=HX Patch Center install '+dep[:8],
                    '/usr/bin/python3',str(BASE/'agent.py'),'patchinstall',dep],check=True,timeout=20,capture_output=True)
    return dict(install='started',deployment=dep,updates=len(ids),reboot_policy='if_required' if reboot=='1' else 'never')
def patch_reboot(action):
    import re
    m=re.fullmatch(PATCH_REBOOT_RE,action)
    if not m or re.match(PATCH_LIFECYCLE_HOST,HOST) or IS_PVE:raise ValueError('Patch action prohibited')
    if patch_disabled():raise RuntimeError('Patching disabled on this endpoint')
    if patch_locked():raise RuntimeError('A patch installation is still running')
    unit='hx-patch-reboot-'+m[1][:12]
    p=subprocess.run(['/usr/bin/systemd-run','--quiet','--collect','--on-active=10','--unit='+unit,'--description=HX Patch Center restart','/usr/bin/systemctl','reboot'],timeout=20,capture_output=True,text=True)
    if p.returncode!=0 and 'already' not in (p.stderr or '').lower():raise RuntimeError('Restart could not be scheduled')
    return dict(reboot='scheduled' if p.returncode==0 else 'already_scheduled',delay_seconds=10,boot_epoch=patch_boot_epoch())
def patch_installed(name):
    p=subprocess.run(['/usr/bin/dpkg-query','-W','-f=${Status}\t${Version}',name],capture_output=True,text=True,timeout=20,env=ENV)
    if p.returncode!=0:return None
    status,_,version=p.stdout.partition('\t')
    return version if status.endswith(' installed') else None
def patch_ge(a,b):return subprocess.run(['/usr/bin/dpkg','--compare-versions',a,'ge',b],timeout=10).returncode==0
# HX OS PATCHING 2.0: operating system updates beyond APT. The same scan, approvals, rings and signed install tickets
# drive every package manager the agent supports: APT (Debian, Ubuntu, Mint, Pop!_OS), DNF (RHEL, CentOS Stream,
# AlmaLinux, Rocky Linux, Fedora; dnf 4 and dnf5), Zypper (openSUSE, SLES) and pacman (Arch Linux, Manjaro). The scan
# only reads; an install names exact versions, is simulated first, and is refused when it would remove a package.
# pacman: Arch does not support partial upgrades, so the scan uses its own copy of the sync databases (as checkupdates
# does) and an install must cover every pending update of that scan; it then upgrades to exactly those versions.
PATCH_TOOL={'apt':'APT','dnf':'DNF','zypper':'Zypper','pacman':'pacman','portage':'Portage'}
PATCH_PKG=r'[A-Za-z0-9_+][A-Za-z0-9._+-]{0,127}'
PATCH_EVR=r'(?:[0-9]{1,10}:)?[A-Za-z0-9._+~^]{1,64}(?:-[A-Za-z0-9._+~^]{1,64})?'
PATCH_ARCH=r'(?:x86_64|aarch64|noarch|i[3-6]86|ppc64le|s390x|armv7hl|armv7h|riscv64|any)'
PATCH_SEC_CMDS=(('updateinfo','list','--updates','--security'),('advisory','list','--updates','--security'))
def pacman_db():return BASE/'pacman-db'
def patch_manager():
    for pm,tool in (('apt','apt-get'),('dnf','dnf'),('zypper','zypper'),('pacman','pacman'),('portage','emerge')):
        if ptool(tool):return pm
    return None
def patch_tool_run(args,timeout,ok=(0,)):
    p=subprocess.run(args,capture_output=True,text=True,timeout=timeout,env=ENV,stdin=subprocess.DEVNULL)
    if p.returncode not in ok:raise RuntimeError(((p.stderr or p.stdout).strip().splitlines() or ['exit '+str(p.returncode)])[-1][:200])
    return p.stdout
def rpm_vercmp(a,b):
    """rpm's rpmvercmp (with ~ and ^), also right for pacman's versions."""
    import re
    if a==b:return 0
    i=j=0;al=lambda c:c.isascii() and c.isalnum()
    while i<len(a) or j<len(b):
        while i<len(a) and not al(a[i]) and a[i] not in '~^':i+=1
        while j<len(b) and not al(b[j]) and b[j] not in '~^':j+=1
        x=a[i] if i<len(a) else '';y=b[j] if j<len(b) else ''
        if x=='~' or y=='~':
            if x!='~':return 1
            if y!='~':return -1
            i+=1;j+=1;continue
        if x=='^' or y=='^':
            if not x:return -1
            if not y:return 1
            if x!='^':return 1
            if y!='^':return -1
            i+=1;j+=1;continue
        if not (x and y):break
        pat=r'[0-9]+' if x.isdigit() else r'[A-Za-z]+'
        m=re.match(pat,a[i:]);n=re.match(pat,b[j:])
        if not n:return 1 if x.isdigit() else -1
        s,t=m.group(),n.group();i+=len(s);j+=len(t)
        if x.isdigit():
            s,t=s.lstrip('0'),t.lstrip('0')
            if len(s)!=len(t):return 1 if len(s)>len(t) else -1
        if s!=t:return 1 if s>t else -1
    if i>=len(a) and j>=len(b):return 0
    return -1 if i>=len(a) else 1
def evr_cmp(a,b):
    """Compare [epoch:]version[-release] the way rpm and pacman do."""
    def split(v):
        e,sep,rest=v.partition(':')
        if not sep or not e.isdigit():e,rest='0',v
        ver,_,rel=rest.rpartition('-') if '-' in rest else (rest,'','')
        return int(e),ver,rel
    (e1,v1,r1),(e2,v2,r2)=split(a),split(b)
    if e1!=e2:return 1 if e1>e2 else -1
    c=rpm_vercmp(v1,v2)
    if c or not r1 or not r2:return c
    return rpm_vercmp(r1,r2)
def patch_row(pm,name,new,old,arch='',archive='',sec=False):
    import re
    key=name+'.'+arch if pm=='dnf' else name
    return dict(i=patch_id(key,new),k='',t=(name+' '+old+' -> '+new)[:100],c='Security Updates' if sec else 'Updates',s='Security' if sec else '',m=0,
                r=1 if re.match(PATCH_REBOOT_PKG,name) else 0,d=0,p=0,name=name,version=new,current=old,archive=archive[:80],arch=arch,pm=pm)
def patch_lines(rows):
    """The compliance list lines, in APT's format for every package manager (a pacman system upgrade: one per package)."""
    out=[]
    for x in rows:
        for n,old,new in x.get('pkgs') or [[x['name'],x.get('current') or '',x['version']]]:
            out.append((n+'/'+(x.get('archive') or x.get('pm') or 'updates')+' '+new+' '+(x.get('arch') or 'all')+' [upgradable from: '+old+']')[:400])
    return out
def rpm_installed():
    """name.arch -> newest installed [epoch:]version-release."""
    out={}
    for line in patch_tool_run(['/usr/bin/rpm','-qa','--qf','%{NAME}\t%{ARCH}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n'],120).splitlines():
        f=line.split('\t')
        if len(f)!=3 or f[0]=='gpg-pubkey':continue
        v=f[2][2:] if f[2].startswith('0:') else f[2];k=f[0]+'.'+f[1]
        if k not in out or evr_cmp(v,out[k])>0:out[k]=v
    return out
def dnf_upgrades(text,installed,security):
    import re
    rows=[];seen=set()
    for line in text.splitlines():
        f=line.strip().split('\t')
        if len(f)!=6:continue
        name,epoch,ver,rel,arch,repo=f
        new=('' if epoch in ('','0','(none)') else epoch+':')+ver+'-'+rel
        if not re.fullmatch(PATCH_PKG,name) or not re.fullmatch(PATCH_ARCH,arch) or not re.fullmatch(PATCH_EVR,new) or (name,arch) in seen:continue
        cur=installed.get(name+'.'+arch)
        if cur is None or evr_cmp(new,cur)<=0:continue
        seen.add((name,arch));rows.append(patch_row('dnf',name,new,cur,arch,app_text(repo,60),name+'.'+arch in security))
    return rows
def dnf_security(text):
    """name.arch of every package an applicable security advisory updates (dnf updateinfo / dnf5 advisory list)."""
    import re
    out=set()
    for tok in text.split():
        m=re.fullmatch(r'('+PATCH_PKG+r')-(?:[0-9]+:)?[^-:\s]+-[^-\s]+\.('+PATCH_ARCH+r')',tok)
        if m:out.add(m[1]+'.'+m[2])
    return out
def dnf_scan(refresh):
    dnf=ptool('dnf')
    if refresh:patch_tool_run([dnf,'-q','-y','makecache'],900)
    # Real tab and newline characters: dnf5 does not expand "\\t". dnf5 knows %{repoid} too; %{repo_id} is the fallback.
    qf='%{name}\t%{epoch}\t%{version}\t%{release}\t%{arch}\t%{REPO}\n'
    for tag in ('repoid','repo_id'):
        p=subprocess.run([dnf,'-q','repoquery','--upgrades','--latest-limit','1','--qf',qf.replace('REPO',tag)],capture_output=True,text=True,timeout=600,env=ENV,stdin=subprocess.DEVNULL)
        if p.returncode==0 and '%{' not in p.stdout:break
    if p.returncode!=0:raise RuntimeError(((p.stderr or p.stdout).strip().splitlines() or ['exit '+str(p.returncode)])[-1][:200])
    sec=set()
    for args in PATCH_SEC_CMDS:
        s=subprocess.run([dnf,'-q',*args],capture_output=True,text=True,timeout=300,env=ENV,stdin=subprocess.DEVNULL)
        if s.returncode==0:sec=dnf_security(s.stdout);break
    return dnf_upgrades(p.stdout,rpm_installed(),sec)
def zypper_upgrades(xml,installed,security):
    import re,xml.etree.ElementTree as ET
    rows=[];seen=set()
    for u in ET.fromstring(xml).iter('update'):
        if u.get('kind','package')!='package':continue
        name,new,arch=u.get('name') or '',u.get('edition') or '',u.get('arch') or ''
        if not re.fullmatch(PATCH_PKG,name) or not re.fullmatch(PATCH_ARCH,arch) or not re.fullmatch(PATCH_EVR,new) or name in seen:continue
        cur=installed.get(name+'.'+arch) or u.get('edition-old') or ''
        src=u.find('source');repo=(src.get('alias') if src is not None else '') or ''
        seen.add(name);rows.append(patch_row('zypper',name,new,cur,arch,app_text(repo,60),name in security))
    return rows
def zypper_block(text,what):
    """Package names zypper lists under "The following N packages are going to be <what>:"."""
    import re
    m=re.search(r'The following (?:[0-9]+ )?(?:NEW )?packages? (?:is|are) going to be '+what+r':\n(.*?)(?:\n\s*\n|\Z)',text,re.S)
    return m[1].split() if m else []
def zypper_scan(refresh):
    z=ptool('zypper');base=[z,'--non-interactive','--no-color']
    if refresh:patch_tool_run(base+['--quiet','refresh'],900)
    xml=patch_tool_run(base+['--no-refresh','--xmlout','list-updates','--type','package'],600,(0,100,101,102,103))
    sec=set()
    # The packages the needed security patches would upgrade (a dry run changes nothing).
    try:sec=set(zypper_block(patch_tool_run(base+['--no-refresh','patch','--category','security','--dry-run'],300,(0,100,101,102,103)),'upgraded'))
    except Exception:pass
    return zypper_upgrades(xml,rpm_installed(),sec)
def pacman_dbpath():
    p=subprocess.run(['/usr/bin/pacman-conf','DBPath'],capture_output=True,text=True,timeout=20,env=ENV) if pathlib.Path('/usr/bin/pacman-conf').is_file() else None
    d=(p.stdout.strip() if p and p.returncode==0 else '') or '/var/lib/pacman/'
    return pathlib.Path(d)
def pacman_upgrades(text,security):
    """Arch does not support partial upgrades, so pacman's pending updates are one row: the whole system upgrade, with
    the exact package versions in it. Approving it approves exactly that set; a later scan with other versions is a new row."""
    import hashlib,re
    pkgs=[]
    for line in text.splitlines():
        m=re.fullmatch(r'('+PATCH_PKG+r') (\S+) -> (\S+)',line.strip())   # "[ignored]" lines (IgnorePkg) do not match
        if m and re.fullmatch(PATCH_EVR,m[3]):pkgs.append([m[1],app_text(m[2],64),m[3]])
    if not pkgs:return []
    pkgs.sort();digest=hashlib.sha256('\n'.join(n+'='+v for n,_,v in pkgs).encode()).hexdigest()[:16]
    sec=[n for n,_,_ in pkgs if n in security];boot=[n for n,_,_ in pkgs if re.match(PATCH_REBOOT_PKG,n)]
    lead=sec+[n for n in boot if n not in sec]+[n for n,_,_ in pkgs if n not in sec and n not in boot]
    t='System upgrade, %d package%s: %s'%(len(pkgs),'' if len(pkgs)==1 else 's',', '.join(lead[:6])+(', ...' if len(lead)>6 else ''))
    row=patch_row('pacman','system-upgrade',digest,'','','',bool(sec))
    row.update(t=t[:100],r=1 if boot else 0,current='',pkgs=pkgs[:4000])
    return [row]
def pacman_pending(refresh):
    """'name old -> new' lines from a private copy of the sync databases; the system's own databases are untouched."""
    pacman=ptool('pacman');db=pacman_db();real=pacman_dbpath()
    db.mkdir(mode=0o700,exist_ok=True)
    local=db/'local'
    if not local.is_symlink() or os.readlink(local)!=str(real/'local'):
        local.unlink(missing_ok=True);local.symlink_to(real/'local')
    if refresh:patch_tool_run([pacman,'-Sy','--dbpath',str(db),'--logfile','/dev/null','--noconfirm'],900)
    return patch_tool_run([pacman,'-Qu','--dbpath',str(db)],120,(0,1))   # exit 1: nothing to upgrade
def pacman_scan(refresh):
    text=pacman_pending(refresh);sec=set()
    if pathlib.Path('/usr/bin/arch-audit').is_file():
        try:sec=set(patch_tool_run(['/usr/bin/arch-audit','--upgradable','--format','%n'],120,(0,1)).split())
        except Exception:pass
    return pacman_upgrades(text,sec)
# HX OS PATCHING 2.1: Gentoo (Portage). The scan asks emerge what an update of @world would do (--pretend changes
# nothing) and lists each package it would upgrade with the exact new version; security comes from glsa-check. An
# install emerges exactly the approved versions (=category/package-version, --oneshot so @world is not changed), is
# simulated first, and is refused when it would uninstall or block a package. Gentoo builds from source, so an install
# may take hours: the time limit is longer than on binary distributions.
PORTAGE_PF=r'([A-Za-z0-9_+][A-Za-z0-9_+-]*?)-([0-9][0-9.]*[a-z]?(?:_(?:alpha|beta|pre|rc|p)[0-9]*)*(?:-r[0-9]+)?)'
PORTAGE_CPV=r'([A-Za-z0-9_+][A-Za-z0-9_+.-]{0,63}/[A-Za-z0-9_+][A-Za-z0-9_+-]{0,95}?)-([0-9][0-9.]*[a-z]?(?:_(?:alpha|beta|pre|rc|p)[0-9]*)*(?:-r[0-9]+)?)'
PORTAGE_ATOM=r'[A-Za-z0-9_+][A-Za-z0-9_+.-]{0,63}/[A-Za-z0-9_+][A-Za-z0-9_+-]{0,95}'
PORTAGE_VER=r'[0-9][0-9.]*[a-z]?(?:_(?:alpha|beta|pre|rc|p)[0-9]*)*(?:-r[0-9]+)?'
PORTAGE_TIMEOUT=5*3600+1800   # under Patch Center's 6-hour run limit
def portage_env():return {**ENV,'NOCOLOR':'true'}
def portage_plan(text):
    """emerge --pretend output -> ([(atom, new, old or '', flags)], problems): what it would merge, and anything it would
    uninstall or that blocks the merge."""
    import re
    out=[];bad=[]
    for line in text.splitlines():
        line=line.strip()
        m=re.match(r'\[(ebuild|binary)\s+([A-Za-z~#*% ]{1,12})\]\s+'+PORTAGE_CPV+r'(?:::\S+)?(?:\s+\[([^\]]{1,80})\])?',line)
        if m:
            old=(m[5] or '').split('::')[0]
            out.append((m[3],m[4],old if re.fullmatch(PORTAGE_VER,old) else '',m[2]))
            continue
        if re.match(r'\[(?:uninstall|blocks\s+B)',line):bad.append(line[:120])
    return out,bad
def portage_security():
    """Packages (category/name) that an applicable GLSA names (glsa-check, from app-portage/gentoolkit), when installed."""
    import re
    g=ptool('glsa-check')
    if not g:return set()
    p=subprocess.run([g,'--list','affected','--nocolor'],capture_output=True,text=True,timeout=600,env=portage_env(),stdin=subprocess.DEVNULL)
    atoms=set()
    for grp in re.findall(r'\(\s*([^()]*?)\s*\)\s*$',p.stdout,re.M):atoms.update(a for a in grp.split() if re.fullmatch(PORTAGE_ATOM,a))
    return atoms
def portage_scan(refresh):
    em=ptool('emerge')
    if refresh:
        sync=ptool('emaint')
        patch_tool_run([sync,'sync','--auto'] if sync else [em,'--sync','--quiet'],1800)
    p=subprocess.run([em,'--pretend','--update','--deep','--newuse','--with-bdeps=y','--quiet','--color=n','--nospinner','@world'],
                     capture_output=True,text=True,timeout=1800,env=portage_env(),stdin=subprocess.DEVNULL)
    plan,bad=portage_plan(p.stdout)
    if p.returncode!=0 and not plan:raise RuntimeError(((p.stderr or p.stdout).strip().splitlines() or ['emerge exit '+str(p.returncode)])[-1][:200])
    sec=portage_security()
    rows=[patch_row('portage',a,new,old,'','gentoo',a in sec) for a,new,old,flags in plan if old and 'U' in flags]
    return rows
def apt_scan(refresh):
    if refresh:subprocess.run(['apt-get','-o','APT::Update::Error-Mode=any','-o','Acquire::Retries=1','update'],env=ENV,timeout=900,check=True,stdout=subprocess.DEVNULL)
    return patch_rows([x[:400] for x in run(['apt','list','--upgradable'],90).splitlines() if '[upgradable from:' in x])
def patch_scan(pm,refresh=False):
    rows={'apt':apt_scan,'dnf':dnf_scan,'zypper':zypper_scan,'pacman':pacman_scan,'portage':portage_scan}[pm](refresh)
    rows.sort(key=lambda x:(x['c']!='Security Updates',x['name'],x.get('arch') or ''))
    return rows
def patch_have(x):
    """True when the approved version (or a newer one) of the package is installed; None when it is not installed at all."""
    pm=x.get('pm') or 'apt'
    if pm=='apt':
        cur=patch_installed(x['name'])
        return None if cur is None else patch_ge(cur,x['version'])
    if pm=='portage':
        q=ptool('portageq')
        if not q:return None
        p=subprocess.run([q,'has_version','/','>='+x['name']+'-'+x['version']],capture_output=True,text=True,timeout=60,env=ENV)
        if p.returncode==0:return True
        p=subprocess.run([q,'has_version','/',x['name']],capture_output=True,text=True,timeout=60,env=ENV)
        return False if p.returncode==0 else None
    if pm in ('dnf','zypper'):
        p=subprocess.run(['/usr/bin/rpm','-q','--qf','%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n',x['name']+('.'+x['arch'] if x.get('arch') else '')],capture_output=True,text=True,timeout=20,env=ENV)
        have=[v[2:] if v.startswith('0:') else v for v in p.stdout.split()] if p.returncode==0 else []
    else:
        pkgs=x.get('pkgs') or []
        if not pkgs:return None
        p=subprocess.run([ptool('pacman') or '/usr/bin/pacman','-Q'],capture_output=True,text=True,timeout=60,env=ENV)
        q=dict(l.split()[:2] for l in p.stdout.splitlines() if len(l.split())==2)
        return all(n in q and evr_cmp(q[n],v)>=0 for n,_,v in pkgs)
    if not have:return None
    return any(evr_cmp(v,x['version'])>=0 for v in have)
def patch_mark_reboot():
    try:atomic_json(BASE/'patch-reboot.json',dict(boot=patch_boot_epoch(),at=int(time.time())))
    except Exception:pass
def dnf_removals(text):
    """Packages a dnf transaction (printed by --assumeno) would remove; old kernels that installonly_limit retires are fine."""
    import re
    out=[];inside=False
    for line in text.splitlines():
        if re.match(r'^Removing[^:]*:\s*$',line):inside=True;continue
        if inside and line.startswith(' ') and line.strip():
            n=line.split()[0]
            if not re.match(r'kernel(?:-[a-z-]+)?$',n):out.append(n)
            continue
        if not line.startswith(' ') or not line.strip():inside=False
    return out
def patch_os_install(pm,todo,st):
    """Install the approved operating system updates; failures go to st['error']. Results are read back afterwards."""
    import re
    last=lambda p:((p.stderr or p.stdout).strip().splitlines() or [''])[-1][:200]
    if pm=='apt':
        spec=[x['name']+'='+x['version'] for x in todo]
        opts=['-o','Dpkg::Options::=--force-confdef','-o','Dpkg::Options::=--force-confold','-o','APT::Get::Upgrade-Allow-New=false']
        env={**ENV,'NEEDRESTART_MODE':'a','APT_LISTCHANGES_FRONTEND':'none'}
        sim=subprocess.run(['/usr/bin/apt-get','-s','install','--only-upgrade','--no-install-recommends',*spec],capture_output=True,text=True,timeout=600,env=env)
        removes=[l.split()[1] for l in sim.stdout.splitlines() if l.startswith('Remv ')]
        if sim.returncode!=0:st['error']='APT could not plan the upgrade (a version may no longer be available; scan again): '+last(sim)
        elif removes:st['error']='Refused: the upgrade would remove '+', '.join(removes[:8])
        else:
            st['phase']='installing';atomic_json(BASE/'patch-install.json',st)
            p=subprocess.run(['/usr/bin/apt-get','-y','-q','install','--only-upgrade','--no-install-recommends',*opts,*spec],capture_output=True,text=True,timeout=5400,env=env)
            if p.returncode!=0:st['error']='apt-get exit '+str(p.returncode)+': '+last(p)
        return
    if pm=='portage':
        for x in todo:
            if not re.fullmatch(PORTAGE_ATOM,x.get('name') or '') or not re.fullmatch(PORTAGE_VER,x.get('version') or ''):st['error']='Refused: invalid inventory row';return
        em=ptool('emerge');spec=['='+x['name']+'-'+x['version'] for x in todo]
        base=[em,'--oneshot','--color=n','--nospinner']
        sim=subprocess.run(base+['--pretend','--quiet',*spec],capture_output=True,text=True,timeout=1800,env=portage_env(),stdin=subprocess.DEVNULL)
        plan,bad=portage_plan(sim.stdout)
        if sim.returncode!=0 or not plan:st['error']='Portage could not plan the update (a version may no longer be available; scan again): '+last(sim);return
        if bad:st['error']='Refused: the update would uninstall or block '+'; '.join(bad[:4]);return
        st['phase']='installing';atomic_json(BASE/'patch-install.json',st)
        p=subprocess.run(base+['--quiet-build=y',*spec],capture_output=True,text=True,timeout=PORTAGE_TIMEOUT,env=portage_env(),stdin=subprocess.DEVNULL)
        if p.returncode!=0:st['error']='emerge exit '+str(p.returncode)+': '+last(p)
        if any(re.match(PATCH_REBOOT_PKG,a) for a,_,_,_ in plan):patch_mark_reboot()
        return
    for x in todo:
        if not re.fullmatch(PATCH_PKG,x.get('name') or '') or not re.fullmatch(PATCH_EVR,x.get('version') or '') or (x.get('arch') and not re.fullmatch(PATCH_ARCH,x['arch'])) or \
           not all(isinstance(k,list) and len(k)==3 and re.fullmatch(PATCH_PKG,str(k[0])) and re.fullmatch(PATCH_EVR,str(k[2])) for k in x.get('pkgs') or []):
            st['error']='Refused: invalid inventory row';return
    if pm=='dnf':
        dnf=ptool('dnf');spec=[x['name']+'-'+x['version']+('.'+x['arch'] if x.get('arch') else '') for x in todo]
        opts=['--setopt=install_weak_deps=False','--setopt=clean_requirements_on_remove=False']
        sim=subprocess.run([dnf,'upgrade','--assumeno',*opts,*spec],capture_output=True,text=True,timeout=900,env=ENV,stdin=subprocess.DEVNULL)
        out=sim.stdout+'\n'+sim.stderr;removes=dnf_removals(sim.stdout)
        if re.search(r'(?m)^(?:No match for argument|Error:|Problem|Failed to resolve)',out) or 'Nothing to do' in out:
            st['error']='DNF could not plan the upgrade (a version may no longer be available; scan again): '+last(sim)
        elif removes:st['error']='Refused: the upgrade would remove '+', '.join(removes[:8])
        else:
            p=subprocess.run([dnf,'-y','upgrade',*opts,*spec],capture_output=True,text=True,timeout=5400,env=ENV,stdin=subprocess.DEVNULL)
            if p.returncode!=0:st['error']='dnf exit '+str(p.returncode)+': '+last(p)
            nr=subprocess.run([dnf,'-q','-C','needs-restarting','-r'],capture_output=True,text=True,timeout=120,env=ENV,stdin=subprocess.DEVNULL)
            if nr.returncode==1 and 'eboot is required' in nr.stdout:patch_mark_reboot()   # anything else (no plugin, an error) says nothing
        return
    if pm=='zypper':
        z=ptool('zypper');spec=[x['name']+'='+x['version'] for x in todo]
        base=[z,'--non-interactive','--no-color','install','--no-recommends','--auto-agree-with-licenses']
        sim=subprocess.run(base+['--dry-run',*spec],capture_output=True,text=True,timeout=900,env=ENV,stdin=subprocess.DEVNULL)
        if sim.returncode not in (0,100,101,102,103):st['error']='Zypper could not plan the upgrade (a version may no longer be available; scan again): '+last(sim)
        elif zypper_block(sim.stdout,'REMOVED'):st['error']='Refused: the upgrade would remove '+', '.join(zypper_block(sim.stdout,'REMOVED')[:8])
        else:
            p=subprocess.run(base+[*spec],capture_output=True,text=True,timeout=5400,env=ENV,stdin=subprocess.DEVNULL)
            if p.returncode not in (0,100,101,102,103):st['error']='zypper exit '+str(p.returncode)+': '+last(p)
            if p.returncode==102:patch_mark_reboot()   # ZYPPER_EXIT_INF_REBOOT_NEEDED
        return
    if pm=='pacman':
        pacman=ptool('pacman')
        if len(todo)!=1 or not todo[0].get('pkgs'):st['error']='Refused: invalid inventory row';return
        want={n:v for n,_,v in todo[0]['pkgs']}
        now=pacman_upgrades(pacman_pending(False),set())
        if not now or now[0]['version']!=todo[0]['version']:st['error']='The pending updates changed since the approval; scan again and approve the new system upgrade';return
        # Make the scan's sync databases the system's (what "pacman -Sy" does), so -Su installs exactly what was approved.
        import shutil
        real=pacman_dbpath()/'sync';real.mkdir(parents=True,exist_ok=True)
        for f in (pacman_db()/'sync').iterdir():
            if f.is_file() and re.fullmatch(r'[A-Za-z0-9._-]+\.db(?:\.sig)?',f.name):
                tmp=real/('.hx-'+f.name);shutil.copyfile(f,tmp);os.chmod(tmp,0o644);os.replace(tmp,real/f.name)
        plan=subprocess.run([pacman,'-Su','--print','--print-format','%n %v','--noconfirm'],capture_output=True,text=True,timeout=600,env=ENV,stdin=subprocess.DEVNULL)
        if plan.returncode!=0:st['error']='pacman could not plan the upgrade: '+last(plan);return
        inst={x.split()[0] for x in patch_tool_run([pacman,'-Qq'],120).splitlines() if x.strip()}
        other=[l for l in plan.stdout.splitlines() if len(l.split())==2 and l.split()[0] in inst and want.get(l.split()[0])!=l.split()[1]]
        if other:st['error']='Refused: the upgrade would also change '+', '.join(l.split()[0] for l in other[:8])+'; scan again';return
        p=subprocess.run([pacman,'-Su','--noconfirm','--noprogressbar'],capture_output=True,text=True,timeout=5400,env=ENV,stdin=subprocess.DEVNULL)
        if p.returncode!=0:st['error']='pacman exit '+str(p.returncode)+': '+last(p)
        return
def patch_refresh():
    """A fresh inventory after an install, from the metadata the scan already fetched."""
    pm=patch_manager()
    if pm=='apt':
        lines=[x[:400] for x in run(['apt','list','--upgradable'],90).splitlines() if '[upgradable from:' in x];patch_record(lines,True)
    elif pm:patch_record([],True,'',patch_scan(pm,False))
# HX THIRD-PARTY APPS 1.0: Flatpak and Snap updates in Patch Center (classification "Applications").
# The patch scan only lists them (read-only). An upgrade runs only from a signed patch_install ticket that names the
# update IDs an administrator approved in Patch Center; the agent installs exactly the approved commit or revision.
# Only the system-wide Flatpak installation is covered (per-user installations belong to their users).
APP_MAX=80; FLATPAK='/usr/bin/flatpak'; SNAP='/usr/bin/snap'
APP_FLATPAK_REF=r'(?:app|runtime)/[A-Za-z0-9_][A-Za-z0-9._-]{0,254}/[A-Za-z0-9_]{1,16}/[A-Za-z0-9._-]{1,64}'
APP_SNAP_NAME=r'[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?'
def app_text(v,n):
    import re
    return re.sub(r'[^\x20-\x7e]','?',str(v or '')).strip()[:n]
def app_id(src,key,target):
    import hashlib
    return hashlib.sha256((src+'|'+key+'@'+target).encode()).hexdigest()[:32]
def app_out(args,timeout):
    p=subprocess.run(args,capture_output=True,text=True,timeout=timeout,env=ENV,stdin=subprocess.DEVNULL)
    if p.returncode!=0:raise RuntimeError(((p.stderr or p.stdout).strip().splitlines() or ['exit '+str(p.returncode)])[-1][:200])
    return p.stdout
def app_cols(line,n):
    f=line.split('\t') if '\t' in line else line.split(None,n-1)
    return [x.strip() for x in f]+['']*(n-len(f))
def flatpak_installed():
    out={}
    for line in app_out([FLATPAK,'list','--system','--columns=ref,version'],60).splitlines():
        ref,ver=app_cols(line,2)[:2]
        out[ref]=ver
    return out
def flatpak_updates(text,installed):
    import re
    rows=[]
    for line in text.splitlines():
        ref,commit,origin,ver,name=app_cols(line,5)[:5]
        if not re.fullmatch(APP_FLATPAK_REF,ref) or not re.fullmatch(r'[0-9a-f]{64}',commit):continue
        label=name or ref.split('/')[1];cur=installed.get(ref) or 'installed';new=ver or commit[:12]
        rows.append(dict(i=app_id('flatpak',ref,commit),k='',t=app_text(f'{label} {cur} -> {new} (Flatpak)',110),c='Applications',s='',m=0,r=0,d=0,p=0,
                         src='flatpak',ref=ref,commit=commit,origin=app_text(origin,60),version=app_text(new,60),current=app_text(cur,60)))
    return rows
def snap_list():
    out={}
    for line in app_out([SNAP,'list'],60).splitlines()[1:]:
        f=line.split()
        if len(f)>=3:out[f[0]]=(f[1],f[2])
    return out
def snap_updates(text,installed):
    import re
    rows=[]
    for line in text.splitlines():
        f=line.split()
        if len(f)<3 or f[0]=='Name' or not re.fullmatch(APP_SNAP_NAME,f[0]) or not re.fullmatch(r'[0-9]{1,9}',f[2]):continue
        name,ver,rev=f[0],f[1],f[2];cur=(installed.get(name) or ('installed',''))[0]
        rows.append(dict(i=app_id('snap',name,rev),k='',t=app_text(f'{name} {cur} -> {ver} (Snap, revision {rev})',110),c='Applications',s='',m=0,r=0,d=0,p=0,
                         src='snap',name=name,revision=rev,version=app_text(ver,60),current=app_text(cur,60)))
    return rows
def snap_pending():
    p=subprocess.run([SNAP,'refresh','--list'],capture_output=True,text=True,timeout=300,env=ENV,stdin=subprocess.DEVNULL)
    if p.returncode!=0:raise RuntimeError(((p.stderr or p.stdout).strip().splitlines() or ['exit '+str(p.returncode)])[-1][:200])
    return p.stdout  # "All snaps up to date." goes to stderr with an empty list
def apps_scan():
    rows=[];sources={};errors=[]
    if pathlib.Path(FLATPAK).is_file():
        try:rows+=flatpak_updates(app_out([FLATPAK,'remote-ls','--system','--updates','--columns=ref,commit,origin,version,name'],600),flatpak_installed());sources['flatpak']=True
        except Exception as e:errors.append('Flatpak: '+app_text(str(e) or type(e).__name__,150));sources['flatpak']=False
    if pathlib.Path(SNAP).is_file() and pathlib.Path('/run/snapd.socket').exists():
        try:rows+=snap_updates(snap_pending(),snap_list());sources['snap']=True
        except Exception as e:errors.append('Snap: '+app_text(str(e) or type(e).__name__,150));sources['snap']=False
    seen=set();rows=[x for x in rows if not (x['i'] in seen or seen.add(x['i']))]
    rows.sort(key=lambda x:(x['src'],x['t']))
    return dict(scanned=int(time.time()),sources=sources,error='; '.join(errors)[:300],total=len(rows),rows=rows[:APP_MAX])
def apps_record():
    try:atomic_json(BASE/'app-inventory.json',apps_scan())
    except Exception as e:print('Application inventory not recorded:',type(e).__name__,file=sys.stderr)
def apps_rows():
    try:return [x for x in json.loads((BASE/'app-inventory.json').read_text()).get('rows') or [] if isinstance(x,dict) and x.get('src') in ('flatpak','snap')]
    except (OSError,ValueError,AttributeError):return []
def app_key(x):
    """HX APP CATALOG 1.0: the package an update belongs to, for the App catalog: the Flatpak application or runtime ID
    (org.example.Editor from app/org.example.Editor/x86_64/stable) or the Snap name."""
    if x.get('src')=='flatpak':return (str(x.get('ref') or '').split('/')+['',''])[1]
    return str(x.get('name') or '') if x.get('src')=='snap' else ''
def apps_state():
    try:a=json.loads((BASE/'app-inventory.json').read_text())
    except (OSError,ValueError):return dict(scanned=0,sources={},error='')
    return dict(scanned=a.get('scanned') or 0,sources=a.get('sources') or {},error=a.get('error') or '',total=a.get('total') or 0)
def app_install(x):
    """One approved Flatpak or Snap upgrade, exactly the commit or revision that was approved. Returns (result, message)."""
    import re
    if x.get('src')=='flatpak':
        ref,commit=x.get('ref',''),x.get('commit','')
        if not re.fullmatch(APP_FLATPAK_REF,ref) or not re.fullmatch(r'[0-9a-f]{64}',commit):return 'failed','invalid inventory row'
        have=lambda:subprocess.run([FLATPAK,'info','--system','--show-commit',ref],capture_output=True,text=True,timeout=60,env=ENV).stdout.strip()
        if have()==commit:return 'not_applicable','already at the approved commit'
        p=subprocess.run([FLATPAK,'update','--system','--noninteractive','-y','--commit='+commit,ref],capture_output=True,text=True,timeout=3600,env=ENV,stdin=subprocess.DEVNULL)
        if have()==commit:return 'succeeded',''
        return 'failed','flatpak exit '+str(p.returncode)+': '+app_text(((p.stderr or p.stdout).strip().splitlines() or [''])[-1],150)
    if x.get('src')=='snap':
        name,rev=x.get('name',''),x.get('revision','')
        if not re.fullmatch(APP_SNAP_NAME,name) or not re.fullmatch(r'[0-9]{1,9}',rev):return 'failed','invalid inventory row'
        if (snap_list().get(name) or ('',''))[1]==rev:return 'not_applicable','already at the approved revision'
        offered={r['name']:r['revision'] for r in snap_updates(snap_pending(),{})}
        # snap refresh always takes the newest revision of the tracked channel: refuse when that is not the approved one.
        if offered.get(name)!=rev:return 'failed','the store now offers '+('revision '+offered[name] if name in offered else 'no update')+'; scan again and approve it'
        p=subprocess.run([SNAP,'refresh',name],capture_output=True,text=True,timeout=3600,env=ENV,stdin=subprocess.DEVNULL)
        if (snap_list().get(name) or ('',''))[1]==rev:return 'succeeded',''
        return 'failed','snap exit '+str(p.returncode)+': '+app_text(((p.stderr or p.stdout).strip().splitlines() or [''])[-1],150)
    return 'failed','unknown source'
def patch_install_run(dep):
    import fcntl,re
    with (BASE/'patch-install.lock').open('a+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        plan=json.loads((BASE/'patch-plan.json').read_text())
        if plan.get('deployment')!=dep:raise RuntimeError('Plan does not match this deployment')
        st=dict(deployment=dep,state='running',phase='installing',started=int(time.time()),ended=None,reboot_policy=plan['reboot'],requested=len(plan['items']),results=[],
                reboot_required=False,reboot='none',error=None,agent_version=VERSION)
        atomic_json(BASE/'patch-install.json',st)
        results={};todo=[]
        for x in plan['items']:
            if x.get('src'):continue  # Flatpak and Snap: after the operating system updates, below
            have=patch_have(x) if x.get('name') else None
            if have is not False:
                results[x['id']]=dict(id=x['id'],kb='',title=x.get('title') or '',result='not_applicable',hresult=0,reboot=False)
            else:todo.append(x)
        if todo:
            pm=todo[0].get('pm') or 'apt'
            if pm!=patch_manager() or any((x.get('pm') or 'apt')!=pm for x in todo):st['error']='Refused: the approved updates belong to another package manager; scan again'
            else:
                st['phase']='installing';atomic_json(BASE/'patch-install.json',st)
                try:patch_os_install(pm,todo,st)
                except Exception as e:st['error']=PATCH_TOOL.get(pm,pm)+' install failed: '+(str(e) or type(e).__name__)[:200]
            installed=[]
            for x in todo:
                ok=patch_have(x) is True;installed+=[x] if ok else []
                results[x['id']]=dict(id=x['id'],kb='',title=x.get('title') or '',result='succeeded' if ok else 'failed',hresult=0,reboot=False)
            if pm!='apt' and any(re.match(PATCH_REBOOT_PKG,x['name']) for x in installed):patch_mark_reboot()
        for x in plan['items']:
            if not x.get('src'):continue
            st['phase']='installing';atomic_json(BASE/'patch-install.json',st)
            try:res,msg=app_install(x)
            except Exception as e:res,msg='failed',type(e).__name__
            results[x['id']]=dict(id=x['id'],kb='',title=x.get('title') or '',result=res,hresult=0,reboot=False)
            if res=='failed':st['error']=((st.get('error')+'; ') if st.get('error') else '')+(x.get('title') or x['id'])[:60]+': '+msg;st['error']=st['error'][:600]
        st['results']=[results[x['id']] for x in plan['items']]
        good=sum(r['result']=='succeeded' for r in st['results']);bad=sum(r['result']=='failed' for r in st['results'])
        st['state']='failed' if bad and not good else 'partial' if bad else 'succeeded'
        st['reboot_required']=patch_reboot_pending();st['ended']=int(time.time());st['phase']='done'
        if st['reboot_required'] and plan['reboot']=='if_required':
            p=subprocess.run(['/usr/bin/systemd-run','--quiet','--collect','--on-active=10','--unit=hx-patch-reboot-'+dep[:12],'--description=HX Patch Center restart','/usr/bin/systemctl','reboot'],timeout=20,capture_output=True)
            st['reboot']='scheduled' if p.returncode==0 else 'failed';st['reboot_at']=st['ended']+10
        elif st['reboot_required']:st['reboot']='required'
        atomic_json(BASE/'patch-install.json',st)
        # A fresh inventory so Patch Center sees what is left.
        try:patch_refresh()
        except Exception:pass

NEXT_UPDATE_SIGNAL=0.0
FALLBACK_CONFIGURED=False
VERSION_PATTERN=r'(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})'
def newer_release(v):
    import re
    return isinstance(v,str) and re.fullmatch(VERSION_PATTERN,v) and tuple(map(int,v.split('.')))>tuple(map(int,VERSION.split('.')))
def configure_update_fallback():
    global FALLBACK_CONFIGURED
    if FALLBACK_CONFIGURED:return
    timer=pathlib.Path('/etc/systemd/system/hxagent-update.timer')
    service=pathlib.Path('/etc/systemd/system/hxagent-update.service')
    expected_timer="[Unit]\nDescription=HX RMM Agent update cadence\n[Timer]\nOnCalendar=*-*-* *:*:00\nAccuracySec=1s\nPersistent=false\n[Install]\nWantedBy=timers.target\n"
    expected_service="[Unit]\nDescription=HX RMM Agent signed update check\nAfter=network-online.target\n[Service]\nType=oneshot\nExecStart=/usr/bin/python3 /opt/hxagent/update.py\nTimeoutStartSec=300\nUMask=0077\n"
    if timer.read_text()!=expected_timer or service.read_text()!=expected_service:raise RuntimeError('Existing updater unit differs; retaining schedule')
    d=timer.with_name(timer.name+'.d');d.mkdir(mode=0o755,exist_ok=True)
    drop=d/'90-hx-release-watch.conf';content="[Timer]\nOnCalendar=\nOnCalendar=*-*-* *:00/2:00\n"
    if drop.exists() and drop.read_text() not in (content,content.replace('00/2:00','00/15:00')):raise RuntimeError('Existing fallback configuration differs')
    if drop.exists() and drop.read_text()==content:FALLBACK_CONFIGURED=True;return
    temp=drop.with_suffix('.tmp');temp.write_text(content);os.chmod(temp,0o644);os.replace(temp,drop)
    subprocess.run(['/usr/bin/systemctl','daemon-reload'],check=True,timeout=20,capture_output=True)
    # Restart timer only, never stop an active update service.
    subprocess.run(['/usr/bin/systemctl','restart','hxagent-update.timer'],check=True,timeout=20,capture_output=True)
    FALLBACK_CONFIGURED=True

def handle_release_hint(response,expected):
    global NEXT_UPDATE_SIGNAL
    import hashlib
    if response.get('release_watch') is not True:return
    if expected is None or hashlib.sha256((BASE/'agent.py').read_bytes()).digest()!=expected:return
    if (BASE/'updates.disabled').exists():return
    target=response.get('update_available')
    if newer_release(target) and time.monotonic()>=NEXT_UPDATE_SIGNAL:
        NEXT_UPDATE_SIGNAL=time.monotonic()+20
        try:
            result=request_component('hxagent-update.service');atomic_json(BASE/'update-retry.json',dict(target=target,attempt_epoch=time.time(),**result))
        except Exception as e:
            atomic_json(BASE/'update-retry.json',dict(target=target,attempt_epoch=time.time(),request='failed',error=type(e).__name__));raise
        print('Stable release notification:',target,flush=True)
    if not FALLBACK_CONFIGURED:
        try:configure_update_fallback()
        except Exception as e:print('Retaining existing update schedule:',type(e).__name__,file=sys.stderr,flush=True)

def handle_tls(response):
    # The server's current certificate for its HTTPS update channel, sent over the authenticated SSH channel when
    # its certificate is not publicly trusted ('' once it is). update.py trusts it next to the public CAs.
    import hashlib,ssl
    t=response.get('tls')
    if not isinstance(t,dict) or not isinstance(t.get('pem'),str) or not isinstance(t.get('sha256'),str):return
    if t['pem']:
        der=ssl.PEM_cert_to_DER_cert(t['pem'])
        if len(der)>16384 or hashlib.sha256(der).hexdigest().upper()!=t['sha256']:raise ValueError('Certificate hint invalid')
    new={'pem':t['pem'],'sha256':t['sha256']};path=BASE/'tls.json'
    try:
        if json.loads(path.read_text())==new:return
    except (OSError,ValueError):pass
    atomic_json(path,new);print('Server certificate trust updated',flush=True)

def handle_servers(response):
    # HX ENDPOINTS 1.0: the ordered server addresses (see endpoints()), only from the authenticated channel.
    s=response.get('servers')
    if not isinstance(s,list) or not 1<=len(s)<=6:return
    new={'servers':[]}
    for e in s:
        if not isinstance(e,dict) or not endpoint_ok(e.get('host'),e.get('port')):raise ValueError('Server list invalid')
        new['servers'].append({'host':e['host'],'port':e['port']})
    try:
        if json.loads(SERVERS.read_text())==new:return
    except (OSError,ValueError):pass
    atomic_json(SERVERS,new);print('Server addresses updated:',', '.join('%s:%d'%(e['host'],e['port']) for e in new['servers']),flush=True)

# HX SOFTWARE 1.0: install or remove one APT package from a signed sw_install / sw_remove ticket (Software page).
# The ticket names the operation, the source and the package, and for an install optionally the exact version. Nothing
# else from the server reaches apt-get, never through a shell. The work runs in its own systemd unit and writes
# software-<deployment>.json; the server reads it with sw_status tickets. Protected packages (the agent, SSH, the package
# manager, the operating system's core) are never removed, and a change that would remove any other package, or an
# essential or required one, is refused. Proxmox VE nodes and hosts marked as infrastructure are left alone.
SW_RE=r'sw_(install|remove):([0-9a-f]{32}):(winget|choco|apt):([A-Za-z0-9][A-Za-z0-9._+-]{0,127})(?:=([A-Za-z0-9][A-Za-z0-9._+~:-]{0,63}))?'
SW_STATUS_RE=r'sw_status:([0-9a-f]{32})'
SW_APT=r'[a-z0-9][a-z0-9+.-]{1,62}'
SW_PROTECTED=(r'(?i)(?:hyperx|hxrmm|hxagent|openssh|^ssh|sudo|systemd|^apt|dpkg|^python3?(?:\.[0-9]+)?(?:-minimal)?$|^libc6|'
              r'^linux-(?:image|headers|modules|base)|^grub|^shim|^init|^bash$|coreutils|util-linux|proxmox|^pve|ceph|'
              r'corosync|zfs|^docker|containerd|netplan|ifupdown|network-manager|^openssl$|ca-certificates|^chocolatey$|'
              r'^Microsoft\.(?:Windows|VCLibs|UI\.Xaml|DesktopAppInstaller|WinGet|PowerShell|DotNet|AppInstaller)|defender)')
SW_KEEP=14*86400
def sw_wire(action):
    """(operation, deployment, source, package, version) of a valid ticket for this agent, or None."""
    import re
    if not isinstance(action,str):return None
    m=re.fullmatch(SW_STATUS_RE,action)
    if m:return ('status',m[1],'','','')
    m=re.fullmatch(SW_RE,action)
    if not m or m[3]!='apt' or not re.fullmatch(SW_APT,m[4]):return None
    if m[1]=='remove' and (m[5] or re.search(SW_PROTECTED,m[4])):return None
    return (m[1],m[2],m[3],m[4],m[5] or '')
def sw_path(dep):return BASE/('software-'+dep+'.json')
def sw_locked():
    import fcntl
    with (BASE/'software.lock').open('a+b') as f:
        try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return True
        fcntl.flock(f,fcntl.LOCK_UN);return False
def sw_refuse(msg):return {'started':False,'state':'refused','message':msg}
def sw_start(action):
    import re
    w=sw_wire(action)
    if not w or w[0]=='status':raise ValueError('Software action prohibited')
    op,dep,src,pkg,ver=w
    if re.match(PROTECTED_HOST,HOST):return sw_refuse('This device is marked as infrastructure in HX RMM Settings')
    if IS_PVE:return sw_refuse('Proxmox VE node: change its packages on the node itself')
    if (BASE/'software.disabled').exists():return sw_refuse('Software deployment is turned off on this device (software.disabled in the agent folder)')
    if not pathlib.Path('/usr/bin/apt-get').is_file():return sw_refuse('APT is not available on this device')
    if sw_path(dep).exists():return {'started':True,'deployment':dep,'note':'already started'}
    if sw_locked() or patch_status()['running']:return sw_refuse('Another installation is running on this device; deploy again later')
    for p in BASE.glob('software-*.json'):
        if p.is_file() and not p.is_symlink() and time.time()-p.stat().st_mtime>SW_KEEP:p.unlink()
    atomic_json(sw_path(dep),dict(deployment=dep,operation=op,source=src,package=pkg,version=ver,state='running',message='Starting',started=int(time.time()),agent_version=VERSION))
    subprocess.run(['/usr/bin/systemd-run','--quiet','--collect','--unit=hx-software-'+dep[:12],'--description=HX RMM software '+op+' '+dep[:8],
                    '/usr/bin/python3',str(BASE/'agent.py'),'software',action],check=True,timeout=20,capture_output=True)
    return {'started':True,'deployment':dep,'operation':op,'package':pkg}
def sw_status(action):
    w=sw_wire(action)
    if not w or w[0]!='status':raise ValueError('Software action prohibited')
    try:st=json.loads(sw_path(w[1]).read_text())
    except (OSError,ValueError):return {'state':'missing','deployment':w[1]}
    if st.get('state')=='running' and not sw_locked() and time.time()-(st.get('started') or 0)>120:
        st.update(state='failed',message='The installer stopped unexpectedly')
    return {k:st.get(k) for k in ('deployment','operation','source','package','state','message','version','reboot_required','exit','started','ended') if k in st}
def sw_last(p):return app_text(((p.stderr or p.stdout).strip().splitlines() or [''])[-1],200)
def sw_removed(text):return sorted({l.split()[1].split(':')[0] for l in text.splitlines() if l.startswith('Remv ') and len(l.split())>1})
def sw_apply(op,pkg,ver):
    """The APT change itself. Returns (state, message, extra)."""
    env={**ENV,'NEEDRESTART_MODE':'a','APT_LISTCHANGES_FRONTEND':'none'}
    opts=['-o','Dpkg::Options::=--force-confdef','-o','Dpkg::Options::=--force-confold']
    cur=patch_installed(pkg)
    if op=='install':
        if cur is not None and (not ver or cur==ver):return 'not_applicable','Already installed ('+cur+')',{'version':cur}
        spec=pkg+('='+ver if ver else '')
        subprocess.run(['/usr/bin/apt-get','-q','update'],capture_output=True,text=True,timeout=600,env=env,stdin=subprocess.DEVNULL)
        sim=subprocess.run(['/usr/bin/apt-get','-s','install','--no-install-recommends',spec],capture_output=True,text=True,timeout=600,env=env,stdin=subprocess.DEVNULL)
        if sim.returncode!=0:return 'failed','APT cannot install '+spec+': '+sw_last(sim),{}
        gone=sw_removed(sim.stdout)
        if gone:return 'refused','Refused: installing '+pkg+' would remove '+', '.join(gone[:8]),{}
        p=subprocess.run(['/usr/bin/apt-get','-y','-q','install','--no-install-recommends',*opts,spec],capture_output=True,text=True,timeout=5400,env=env,stdin=subprocess.DEVNULL)
        new=patch_installed(pkg)
        if new is not None and (not ver or new==ver):return 'succeeded','Installed '+new,{'version':new,'exit':p.returncode}
        return 'failed','apt-get exit '+str(p.returncode)+': '+sw_last(p),{'exit':p.returncode}
    if cur is None:return 'not_applicable','Not installed',{}
    ess,_,prio=subprocess.run(['/usr/bin/dpkg-query','-W','-f=${Essential}|${Priority}',pkg],capture_output=True,text=True,timeout=20,env=env).stdout.strip().partition('|')
    if ess=='yes' or prio in ('required','important'):return 'refused','Refused: '+pkg+' is an essential or required package',{}
    sim=subprocess.run(['/usr/bin/apt-get','-s','remove',pkg],capture_output=True,text=True,timeout=600,env=env,stdin=subprocess.DEVNULL)
    if sim.returncode!=0:return 'failed','APT cannot remove '+pkg+': '+sw_last(sim),{}
    also=[x for x in sw_removed(sim.stdout) if x!=pkg]
    if also:return 'refused','Refused: removing '+pkg+' would also remove '+', '.join(also[:8]),{}
    p=subprocess.run(['/usr/bin/apt-get','-y','-q','remove',*opts,pkg],capture_output=True,text=True,timeout=3600,env=env,stdin=subprocess.DEVNULL)
    if patch_installed(pkg) is None:return 'succeeded','Removed '+pkg+' '+cur,{'exit':p.returncode}
    return 'failed','apt-get exit '+str(p.returncode)+': '+sw_last(p),{'exit':p.returncode}
def sw_run(action):
    import fcntl
    w=sw_wire(action)
    if not w or w[0]=='status':raise ValueError('Software action prohibited')
    op,dep,src,pkg,ver=w
    with (BASE/'software.lock').open('a+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        st=json.loads(sw_path(dep).read_text())
        if st.get('deployment')!=dep or st.get('package')!=pkg or st.get('operation')!=op or st.get('state')!='running':raise RuntimeError('Plan does not match this deployment')
        st.update(message=('Installing ' if op=='install' else 'Removing ')+pkg);atomic_json(sw_path(dep),st)
        try:state,msg,extra=sw_apply(op,pkg,ver)
        except Exception as e:state,msg,extra='failed',type(e).__name__+': '+app_text(str(e),150),{}
        st.update(extra,state=state,message=msg[:300],ended=int(time.time()),reboot_required=patch_reboot_pending())
        atomic_json(sw_path(dep),st)
        print('Software',op,pkg,ver,state,msg[:200],flush=True)

# HX RELAY 1.0: optional site relay. An administrator turns it on with a signed relay_on job; this agent then listens on
# the given port for agents from the given site networks and carries each connection, unread, over one outbound TLS
# link to the server (__HX_OPS_URL__/agents/relay/link), where it reaches the server's SSH port. The relay proves who it
# is by signing the server's nonce with this agent's own key. relay_off stops and removes it.
RELAY_RE=r'relay_on:([1-9][0-9]{0,4}):((?:[0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}(?:,(?:[0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}){0,7})'
RELAY_UNIT="""[Unit]
Description=HX RMM Agent site relay
After=network-online.target
[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/hxagent/agent.py relay
Restart=always
RestartSec=5
UMask=0077
[Install]
WantedBy=multi-user.target
"""
RELAY_HELLO,RELAY_AUTH,RELAY_READY,RELAY_OPEN,RELAY_DATA,RELAY_CLOSE,RELAY_PING,RELAY_PONG=range(1,9)
def relay_wire(action):
    import ipaddress,re
    if action=='relay_off':return {}
    m=re.fullmatch(RELAY_RE,action or '')
    if not m or not 1024<=int(m[1])<=65535:return None
    try:nets=[ipaddress.IPv4Network(n,strict=True) for n in m[2].split(',')]
    except ValueError:return None
    if not all(n.is_private and n.prefixlen>=8 for n in nets):return None
    return {'port':int(m[1]),'networks':[str(n) for n in nets]}
def relay_action(action):
    cfg=relay_wire(action)
    if cfg is None:raise ValueError('Invalid relay action')
    unit=pathlib.Path('/etc/systemd/system/hxagent-relay.service')
    if not cfg:
        subprocess.run(['/usr/bin/systemctl','disable','--now','hxagent-relay.service'],timeout=30,capture_output=True)
        (BASE/'relay.json').unlink(missing_ok=True)
        return {'relay':'off'}
    atomic_json(BASE/'relay.json',cfg)
    if unit.exists() and unit.read_text()!=RELAY_UNIT:raise RuntimeError('Existing relay unit differs; not overwritten')
    if not unit.exists():
        with unit.open('x') as f:f.write(RELAY_UNIT)
        os.chmod(unit,0o644)
    subprocess.run(['/usr/bin/systemctl','daemon-reload'],check=True,timeout=20,capture_output=True)
    subprocess.run(['/usr/bin/systemctl','enable','hxagent-relay.service'],check=True,timeout=20,capture_output=True)
    subprocess.run(['/usr/bin/systemctl','restart','--no-block','hxagent-relay.service'],check=True,timeout=20,capture_output=True)
    return {'relay':'on','port':cfg['port'],'networks':cfg['networks']}
def relay_frame(kind,sid=0,payload=b''):
    import struct
    if isinstance(payload,dict):payload=json.dumps(payload,separators=(',',':')).encode()
    return struct.pack('>BIH',kind,sid,len(payload))+payload
def relay_read(sock):
    import struct
    def exact(n):
        b=b''
        while len(b)<n:
            c=sock.recv(n-len(b))
            if not c:raise ConnectionError('Link closed')
            b+=c
        return b
    kind,sid,n=struct.unpack('>BIH',exact(7))
    if not 1<=kind<=8 or n>32768:raise ValueError('Invalid frame')
    return kind,sid,exact(n) if n else b''
def relay_tls():
    import base64,ssl
    c=ssl.create_default_context();pem=''
    try:
        d=json.loads((BASE/'tls.json').read_text())
        if isinstance(d,dict) and isinstance(d.get('pem'),str):pem=d['pem']
    except (OSError,ValueError):pass
    if not pem and '__HX_TLS_PEM_B64__':pem=base64.b64decode('__HX_TLS_PEM_B64__').decode('ascii')
    if pem:c.load_verify_locations(cadata=pem);c.verify_flags|=getattr(ssl,'VERIFY_X509_PARTIAL_CHAIN',0x80000)
    return c
def relay_link(key,connect=None):
    """Open the TLS link, upgrade it and prove this agent's identity. Returns the socket."""
    import socket as S,urllib.parse
    u=urllib.parse.urlsplit('__HX_OPS_URL__');host=u.hostname;port=u.port or 443
    raw=(connect or S.create_connection)((host,port),15)
    s=relay_tls().wrap_socket(raw,server_hostname=host) if connect is None else raw
    s.settimeout(30)
    s.sendall(('GET /agents/relay/link HTTP/1.1\r\nHost: %s\r\nUpgrade: hx-relay-1\r\nConnection: Upgrade\r\nX-HX-Relay: %s\r\n\r\n'%(u.netloc,HOST)).encode())
    head=b''
    while not head.endswith(b'\r\n\r\n'):
        c=s.recv(1)
        if not c or len(head)>8192:raise ConnectionError('No upgrade')
        head+=c
    if not head.startswith(b'HTTP/1.1 101'):raise ConnectionError('Relay refused: '+head.split(b'\r\n',1)[0].decode('latin-1')[:80])
    kind,_,payload=relay_read(s)
    if kind!=RELAY_HELLO:raise ValueError('Expected hello')
    nonce=json.loads(payload)['nonce']
    if not isinstance(nonce,str) or len(nonce)!=32:raise ValueError('Invalid nonce')
    sig=subprocess.run(['ssh-keygen','-Y','sign','-f',str(key),'-n','hyperx-relay'],input=('hyperx-relay-1\n%s\n%s\n'%(HOST,nonce)).encode(),capture_output=True,check=True,timeout=15).stdout.decode()
    s.sendall(relay_frame(RELAY_AUTH,0,{'signature':sig}))
    kind,_,payload=relay_read(s)
    if kind!=RELAY_READY:raise ConnectionError('Relay not accepted')
    return s,json.loads(payload)
def relay_serve(cfg,key,connect=None,listener=None,stop=None):
    """One link's life: accept site agents, carry their connections, until the link drops."""
    import ipaddress,select,socket as S,threading
    nets=[ipaddress.IPv4Network(n) for n in cfg['networks']]
    link,info=relay_link(key,connect);link.settimeout(None);wl=threading.Lock();streams={};nxt=[1];last=[time.monotonic()]
    def tx(kind,sid=0,payload=b''):
        with wl:link.sendall(relay_frame(kind,sid,payload))
    ls=listener
    if ls is None:
        ls=S.socket(S.AF_INET,S.SOCK_STREAM);ls.setsockopt(S.SOL_SOCKET,S.SO_REUSEADDR,1);ls.bind(('0.0.0.0',cfg['port']));ls.listen(64)
    print('Relay linked; listening on port',cfg['port'],'for',', '.join(cfg['networks']),flush=True)
    def pump(sid,c):
        try:
            while True:
                b=c.recv(32768)
                if not b:break
                tx(RELAY_DATA,sid,b)
        except OSError:pass
        finally:
            if streams.pop(sid,None) is not None:
                try:tx(RELAY_CLOSE,sid)
                except OSError:pass
            c.close()
    def accept():
        while stop is None or not stop.is_set():
            try:c,addr=ls.accept()
            except OSError:return
            if not any(ipaddress.ip_address(addr[0]) in n for n in nets) or len(streams)>=info.get('max_streams',256):c.close();continue
            sid=nxt[0];nxt[0]=nxt[0]%0xFFFFFFFE+1;streams[sid]=c;c.settimeout(60)
            try:tx(RELAY_OPEN,sid,{'client':addr[0]})
            except OSError:c.close();return
            threading.Thread(target=pump,args=(sid,c),daemon=True).start()
    def ping():
        while stop is None or not stop.is_set():
            time.sleep(info.get('ping',20))
            try:tx(RELAY_PING)
            except OSError:return
    threading.Thread(target=accept,daemon=True).start();threading.Thread(target=ping,daemon=True).start()
    try:
        while stop is None or not stop.is_set():
            kind,sid,payload=relay_read(link)
            if kind==RELAY_DATA:
                c=streams.get(sid)
                if c is not None:
                    try:c.sendall(payload)
                    except OSError:streams.pop(sid,None);c.close();tx(RELAY_CLOSE,sid)
            elif kind==RELAY_CLOSE:
                c=streams.pop(sid,None)
                if c is not None:
                    try:c.shutdown(S.SHUT_RDWR)
                    except OSError:pass
                    c.close()
    finally:
        if listener is None:ls.close()
        for c in list(streams.values()):c.close()
        link.close()
def relay_main():
    key=BASE/'id_ed25519'
    while True:
        try:cfg=json.loads((BASE/'relay.json').read_text())
        except (OSError,ValueError):print('Relay is not turned on',flush=True);time.sleep(60);continue
        try:relay_serve(cfg,key)
        except Exception as e:print('Relay link:',type(e).__name__,str(e)[:120],file=sys.stderr,flush=True)
        time.sleep(5)

def command_cycle(key,r=None,expected=None):
    if pathlib.Path(__file__).resolve()!=BASE/'agent.py' or (BASE/'commands.disabled').exists():return
    import fcntl,re,hashlib
    with (BASE/'command.lock').open('a+b') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return
        pending=BASE/'command-result.json';seen=BASE/'command-seen';seen.mkdir(mode=0o700,exist_ok=True)
        if pending.exists():
            old=json.loads(pending.read_text());reply=command_transport(key,old)
            if reply.get('ok') is not True:raise RuntimeError('Prior result not acknowledged')
            pending.unlink()
        now=time.time()
        for p in seen.iterdir():
            if p.is_file() and not p.is_symlink() and now-p.stat().st_mtime>86400:p.unlink()
        request={'mode':'command_wait','agent_version':VERSION,'software_capable':True,'av_capable':True,'shell_capable':not stream_disabled('shell'),'script_capable':not stream_disabled('script'),'watch_updates':time.monotonic()>=NEXT_UPDATE_SIGNAL and not (BASE/'updates.disabled').exists()}
        response=command_transport(key,request);env=response.get('job');handle_tls(response)
        try:handle_servers(response)
        except Exception as e:print('Server list not updated:',type(e).__name__,file=sys.stderr,flush=True)
        if env is None:handle_release_hint(response,expected)
        if env is None:return
        jid=response.get('id')
        if not isinstance(jid,str) or not re.fullmatch('[0-9a-f]{32}',jid):raise ValueError('Invalid delivery ID')
        stage='verify'; accepted=False
        try:
            verified_at=time.time();j=verify_command(env,verified_at)
            if j['id']!=jid:raise ValueError('Delivery ID mismatch')
            stage='update_lock'
            with (BASE/'update.lock').open('a+b') as update:
                fcntl.flock(update,fcntl.LOCK_SH|fcntl.LOCK_NB)
                if (BASE/'commands.disabled').exists() or (expected and hashlib.sha256((BASE/'agent.py').read_bytes()).digest()!=expected):raise RuntimeError('Agent changed or commands disabled')
                stage='receipt';receipt=seen/jid
                with receipt.open('x') as f:f.write(str(time.time()));f.flush();os.fsync(f.fileno())
                fd=os.open(seen,os.O_DIRECTORY)
                try:os.fsync(fd)
                finally:os.close(fd)
                stage='accept'
                if command_transport(key,{'mode':'command_accept','id':jid}).get('ok') is not True:raise RuntimeError('Acceptance rejected')
                accepted=True;stage='execute'
                if j['action']=='diagnostics' and r is None:r=json.loads((BASE/'command-heartbeat.json').read_text())
                data=command_action(j['action'],r or {})
                if j['action']=='time_health':data['command_clock_difference_seconds']=verified_at-j['issued'];data['clock_note']='Relative receipt time includes transport delay and timestamp rounding'
                result={'mode':'command_result','id':jid,'state':'completed','data':data}
            if j['action']=='force_update':result['data']=request_component('hxagent-update.service')
        except FileExistsError:
            # Existing receipt means prior execution may be uncertain; do not overwrite its outcome.
            raise
        except Exception as e:
            result={'mode':'command_result','id':jid,'state':'failed','data':{'stage':stage,'error':type(e).__name__,'execution_started':accepted}}
        if len(json.dumps(result['data'],ensure_ascii=True,allow_nan=False,sort_keys=True))>32000:result={'mode':'command_result','id':jid,'state':'failed','data':{'stage':'result_size','error':'Result too large','execution_started':accepted}}
        atomic_json(pending,result)
        if command_transport(key,result).get('ok') is True:pending.unlink()
        else:raise RuntimeError('Result not acknowledged')

COMMAND_UNIT="""[Unit]
Description=HX RMM Agent command channel
After=network-online.target
[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/hxagent/agent.py command
Restart=always
RestartSec=2
UMask=0077
[Install]
WantedBy=multi-user.target
"""
def ensure_command_worker(r):
    if pathlib.Path(__file__).resolve()!=BASE/'agent.py':return
    if not (BASE/'updates.disabled').exists():
        try:configure_update_fallback()
        except Exception as e:print('Recovery schedule unchanged:',type(e).__name__,file=sys.stderr)
    atomic_json(BASE/'command-heartbeat.json',{k:r.get(k) for k in ('sampled','cpu','memory','uptime','disks','network','checks','services')})
    unit=pathlib.Path('/etc/systemd/system/hxagent-command.service')
    if not unit.exists():
        with unit.open('x') as f:f.write(COMMAND_UNIT)
        os.chmod(unit,0o644)
        subprocess.run(['/usr/bin/systemctl','daemon-reload'],check=True,timeout=20)
    if unit.read_text()!=COMMAND_UNIT:raise RuntimeError('Existing command unit differs; not overwritten')
    if subprocess.run(['/usr/bin/systemctl','is-enabled','--quiet','hxagent-command.service'],timeout=5).returncode!=0:
        subprocess.run(['/usr/bin/systemctl','enable','hxagent-command.service'],check=True,timeout=20,capture_output=True)
    if subprocess.run(['/usr/bin/systemctl','is-active','--quiet','hxagent-command.service'],timeout=5).returncode!=0:
        subprocess.run(['/usr/bin/systemctl','start','--no-block','hxagent-command.service'],check=True,timeout=10,capture_output=True)

def command_worker():
    import hashlib
    if pathlib.Path(__file__).resolve()!=BASE/'agent.py':return
    expected=hashlib.sha256((BASE/'agent.py').read_bytes()).digest();key=BASE/'id_ed25519'
    while hashlib.sha256((BASE/'agent.py').read_bytes()).digest()==expected:
        if (BASE/'commands.disabled').exists():time.sleep(5);continue
        try:command_cycle(key,expected=expected)
        except Exception as e:print('Command channel:',type(e).__name__,file=sys.stderr,flush=True);time.sleep(3)
        time.sleep(.2)

# Native Remote: expiring, source-restricted authorization for the dedicated broker.
REMOTE_PUBLIC_KEY='__HX_REMOTE_PUBLIC_KEY__'
REMOTE_COMMENT='hyperx-native-managed-v1'
REMOTE_AUTH_DIR=pathlib.Path('/root/.ssh')
def remote_key(v):
    import base64,struct
    a=v.split(' ') if isinstance(v,str) else []
    if len(a)!=2 or a[0]!='ssh-ed25519':raise ValueError('Invalid managed public key')
    b=base64.b64decode(a[1],validate=True)
    if len(b)!=51 or b[:19]!=struct.pack('>I',11)+b'ssh-ed25519'+struct.pack('>I',32):raise ValueError('Invalid managed key blob')
    return 'ssh-ed25519 '+base64.b64encode(b).decode()
PVE_AUTH_TARGET=pathlib.Path('/etc/pve/priv/authorized_keys')
PVE_TOOL=pathlib.Path('/usr/bin/pveversion')
def authorization_filename(directory):
    # Only the two intended cluster nodes and the documented Proxmox symlink qualify.
    import stat
    directory=pathlib.Path(directory)
    if directory.exists() or directory.is_symlink():
        st=directory.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o022:
            raise ValueError('Unsafe SSH directory')
    primary=directory/'authorized_keys'
    if primary.is_symlink():
        if not PVE_TOOL.is_file():
            raise ValueError('Unrecognized authorized_keys symlink')
        link=pathlib.Path(os.readlink(primary))
        # Normalize the link text without traversing the cluster filesystem.
        if pathlib.Path(os.path.normpath(directory/link))!=PVE_AUTH_TARGET:
            raise ValueError('Unexpected Proxmox authorized_keys target')
        return 'authorized_keys2'
    return 'authorized_keys'
def effective_authorization(vals,filename):
    paths=set(vals.get('authorizedkeysfile',[''])[0].split())
    if not paths & {'.ssh/'+filename,'/root/.ssh/'+filename,'%h/.ssh/'+filename}:
        raise ValueError('Node-local '+filename+' not enabled in effective SSH policy')
def managed_authorization(directory, line, filename='authorized_keys'):
    if filename not in ('authorized_keys','authorized_keys2'):raise ValueError('Invalid SSH authorization file')
    # Refuse symlinks and non-root-writable paths; preserve all unrelated entries.
    import stat,tempfile
    directory=pathlib.Path(directory); directory.mkdir(mode=0o700,exist_ok=True)
    st=directory.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o022:raise ValueError('Unsafe SSH directory')
    path=directory/filename; previous=None; original=''
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'r',encoding='utf-8') as f:
            previous=os.fstat(f.fileno())
            if not stat.S_ISREG(previous.st_mode) or previous.st_uid!=os.geteuid() or previous.st_nlink!=1 or previous.st_mode&0o022:raise ValueError('Unsafe authorized_keys')
            original=f.read(1048577)
        if len(original)>1048576:raise ValueError('authorized_keys too large')
    except FileNotFoundError:pass
    # Only remove exactly our own managed records, not other user-managed keys.
    lines=[x for x in original.splitlines(keepends=True) if not (x.rstrip('\r\n').endswith(' '+REMOTE_COMMENT) and x.startswith('restrict,pty,from="__HX_SERVER_IP__",expiry-time="'))]
    text=''.join(lines)
    if line is not None:text+=('' if not text or text.endswith('\n') else '\n')+line+'\n'
    if text==original:return
    fd,tmp=tempfile.mkstemp(dir=directory,prefix='.hx-remote-')
    try:
        with os.fdopen(fd,'w') as f:f.write(text);f.flush();os.fchmod(f.fileno(),0o600);os.fsync(f.fileno())
        try:current=path.lstat()
        except FileNotFoundError:current=None
        def version(s):return None if s is None else (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if version(current)!=version(previous):raise ValueError('authorized_keys changed concurrently')
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def remote_provision(key):
    import datetime,fcntl,re
    if pathlib.Path(__file__).resolve()!=BASE/'agent.py' or os.geteuid()!=0:return
    directory=REMOTE_AUTH_DIR
    with (BASE/'remote-ssh.lock').open('a+b') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return
        filename=authorization_filename(directory)
        if (BASE/'remote-ssh.disabled').exists():
            managed_authorization(directory,None,filename)
            command_transport(key,dict(mode='remote_trust',phase='request',agent_version=VERSION,disabled=True));return
        # Respect existing sshd policy. Never enable SSH or override root login/authentication settings.
        config=run(['/usr/sbin/sshd','-T','-C','user=root,host=__HX_SERVER__,addr=__HX_SERVER_IP__'],5)
        vals={}
        for row in config.splitlines():
            k,_,v=row.partition(' ');vals.setdefault(k,[]).append(v)
        if vals.get('permitrootlogin',[''])[0] not in ('yes','prohibit-password','without-password') or vals.get('pubkeyauthentication',[''])[0]!='yes' or vals.get('authenticationmethods',['any'])[0] not in ('any','publickey'):raise ValueError('Existing SSH policy does not permit direct key-based root login')
        if vals.get('permittty',[''])[0]!='yes' or vals.get('forcecommand',['none'])[0]!='none':raise ValueError('Existing SSH policy does not permit an interactive terminal')
        effective_authorization(vals,filename)
        if '/etc/ssh/ssh_host_ed25519_key' not in vals.get('hostkey',[]):raise ValueError('No configured Ed25519 host key')
        hostkey=remote_key(' '.join(run(['/usr/bin/ssh-keygen','-y','-f','/etc/ssh/ssh_host_ed25519_key'],5).split()[:2]))
        request=dict(mode='remote_trust',phase='request',agent_version=VERSION,host_key=hostkey)
        r=command_transport(key,request.copy())
        if r.get('allowed') is not True:
            managed_authorization(directory,None,filename);return
        pub=remote_key(REMOTE_PUBLIC_KEY);expiry=r.get('expires');token=r.get('token')
        if r.get('public_key')!=pub or type(expiry) is not int or not time.time()+60<=expiry<=time.time()+630 or not isinstance(token,str) or not re.fullmatch('[0-9a-f]{32}',token):raise ValueError('Invalid remote authorization lease')
        timestamp=datetime.datetime.fromtimestamp(expiry,datetime.timezone.utc).strftime('%Y%m%d%H%M%SZ')
        if (BASE/'remote-ssh.disabled').exists():return
        managed_authorization(directory,'restrict,pty,from="__HX_SERVER_IP__",expiry-time="'+timestamp+'" '+pub+' '+REMOTE_COMMENT,filename)
        request.update(phase='installed',token=token)
        if command_transport(key,request).get('ok') is not True:raise ValueError('Remote lease not acknowledged')
        print('Native SSH managed lease renewed in '+filename,flush=True)

# HX HELP 1.0.0: the HX Help app for the person signed in at the desktop. Installed only while the server says an
# administrator turned it on (mode help_status, at most every 5 minutes or when the app asks). The app runs as that
# person and only drops files in HELP_DIR/outbox (sticky, write-only: nobody can list or read other people's files);
# this agent names the account from each file's owner, never from the file's contents, sends the request and gives
# each account only its own requests and answers (HELP_DIR/status/<uid>.json, readable by that account alone).
HELP_DIR=pathlib.Path('/var/lib/hxhelp'); HELP_APP=pathlib.Path('/opt/hxhelp'); HELP_DESKTOP=pathlib.Path('/usr/share/applications/hxhelp.desktop')
HELP_SOURCE='__HX_HELP_LINUX_B64__'
HELP_EVERY=300; HELP_FILE_MAX=1100000; HELP_PER_RUN=5
def help_status_fetch(key,force=False):
    path=BASE/'help-status.json'
    try:
        old=json.loads(path.read_text())
        if not force and 0<=time.time()-path.stat().st_mtime<HELP_EVERY and isinstance(old,dict):return old
    except (OSError,ValueError):old=None
    try:raw=ssh_call(key,json.dumps(dict(mode='help_status',host=HOST,kind='linux')).encode(),timeout=30)
    except subprocess.CalledProcessError as e:
        if e.returncode==255:raise
        raw=b'{"schema":1,"enabled":false}'   # a server without help requests: ask again in 5 minutes
    d=json.loads(raw.decode('utf-8'))
    if not isinstance(d,dict) or type(d.get('enabled')) is not bool:raise ValueError('Invalid help status')
    atomic_json(path,d);return d
def help_dir(path,mode,owner=0):
    try:st=os.lstat(path)
    except FileNotFoundError:os.mkdir(path,mode);st=os.lstat(path)
    import stat as S
    if not S.S_ISDIR(st.st_mode) or st.st_uid!=owner:raise ValueError('Unsafe help folder '+str(path))
    if S.S_IMODE(st.st_mode)!=mode:os.chmod(path,mode)
def help_write(path,data,mode=0o644,uid=0):
    import tempfile
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.hx-')
    try:
        with os.fdopen(fd,'wb') as f:f.write(data);os.fchmod(f.fileno(),mode);os.fchown(f.fileno(),uid,-1)
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def help_install(cfg):
    import base64,hashlib
    help_dir(HELP_DIR,0o755);help_dir(HELP_DIR/'outbox',0o1733);help_dir(HELP_DIR/'status',0o711);help_dir(HELP_APP,0o755)
    help_write(HELP_DIR/'settings.json',json.dumps(dict(cfg,enabled=True)).encode())
    if HELP_SOURCE.startswith('__'):return   # unrendered source (tests)
    app=base64.b64decode(HELP_SOURCE);target=HELP_APP/'hxhelp'
    if not target.is_file() or hashlib.sha256(target.read_bytes()).digest()!=hashlib.sha256(app).digest():help_write(target,app,0o755)
    desktop=b'[Desktop Entry]\nType=Application\nName=Request IT help\nComment=Send a help request to IT support and read the answers\nExec=/opt/hxhelp/hxhelp\nIcon=help-browser\nTerminal=false\nCategories=Utility;\n'
    if HELP_DESKTOP.parent.is_dir() and (not HELP_DESKTOP.is_file() or HELP_DESKTOP.read_bytes()!=desktop):help_write(HELP_DESKTOP,desktop)
def help_remove():
    import shutil
    HELP_DESKTOP.unlink(missing_ok=True)
    for p in (HELP_APP,HELP_DIR):
        if p.is_dir() and not p.is_symlink():shutil.rmtree(p,ignore_errors=True)
    (BASE/'help-sent.json').unlink(missing_ok=True)
def help_device():
    d={}
    o=safe(os_info,{}) or {}
    if o.get('pretty'):d['os']=o['pretty'][:120]
    ips=[]
    for n in safe(nics,[]) or []:ips+=[x.split('/')[0] for x in n.get('ipv4',[])]
    if ips:d['ip']=ips[:8]
    up=safe(lambda:float(pathlib.Path('/proc/uptime').read_text().split()[0]))
    if up is not None:d['uptime']=int(up)
    return d
def help_take(entry):
    """(uid, parsed JSON, stable id) of one dropped file, or None (the file is unusable and removed)."""
    import hashlib,re,stat as S
    path=HELP_DIR/'outbox'/entry
    try:fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except OSError:return None
    try:
        st=os.fstat(fd)
        if not S.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_size>HELP_FILE_MAX:raise ValueError('Unusable help file')
        with os.fdopen(fd,'rb') as f:fd=None;raw=f.read(HELP_FILE_MAX+1)
        d=json.loads(raw.decode('utf-8'))
        if not isinstance(d,dict):raise ValueError('Invalid help file')
        rid=hashlib.sha256(('%s:%d:%d:%d:%s'%(HOST,st.st_uid,st.st_ino,st.st_mtime_ns,entry)).encode()).hexdigest()[:32]
        return st.st_uid,d,rid
    except (OSError,ValueError,UnicodeDecodeError):
        path.unlink(missing_ok=True);return None
    finally:
        if fd is not None:os.close(fd)
def help_report(uid,d,rid):
    import pwd,re
    try:user=pwd.getpwuid(uid).pw_name
    except KeyError:user='uid %d'%uid
    pick=lambda k,n:(d.get(k) if isinstance(d.get(k),str) else '')[:n]
    r=dict(mode='help',host=HOST,kind='linux',version=VERSION,id=rid,user=user,sid='uid:%d'%uid,subject=pick('subject',120) or 'Help request',message=pick('message',4000),
           urgency=d.get('urgency') if d.get('urgency') in ('low','normal','high') else 'normal',device=help_device(),sampled=time.time())
    c=d.get('contact') if isinstance(d.get('contact'),dict) else {}
    r['contact']={k:c[k][:n] for k,n in (('phone',40),('email',120)) if isinstance(c.get(k),str) and c[k].strip()}
    if r['contact'].get('email') and not re.fullmatch(r'[^@\s]{1,64}@[^@\s]{1,120}',r['contact']['email']):del r['contact']['email']
    if isinstance(d.get('session'),str) and re.fullmatch(r'[a-z0-9-]{1,20}',d['session']):r['device']['session']=d['session']
    shot=d.get('screenshot')
    if isinstance(shot,dict) and shot.get('type') in ('png','jpeg') and isinstance(shot.get('data'),str) and len(shot['data'])<=960000:r['screenshot']={'type':shot['type'],'data':shot['data']}
    return r
def help_collect(key,cfg):
    """Send what people dropped. True when a refresh was asked for or a request was sent."""
    import re
    out=HELP_DIR/'outbox';asked=False;sent=0;per={}
    try:names=sorted(os.listdir(out))
    except OSError:return False
    for name in names:
        if re.fullmatch(r'refresh-[0-9a-f]{32}\.json',name):
            (out/name).unlink(missing_ok=True);asked=True;continue
        if name.startswith('.new-'):
            try:
                if time.time()-os.lstat(out/name).st_mtime>3600:(out/name).unlink(missing_ok=True)   # left behind by a closed app
            except OSError:pass
            continue
        if not re.fullmatch(r'[0-9a-f]{32}\.json',name):(out/name).unlink(missing_ok=True);continue
        if sent>=HELP_PER_RUN:break
        got=help_take(name)
        if not got:continue
        uid,d,rid=got
        if per.get(uid,0)>=2:continue   # two a minute per person; the rest wait for the next run
        r=help_report(uid,d,rid)
        if cfg.get('screenshots') is not True:r.pop('screenshot',None)
        try:send(key,r)
        except subprocess.CalledProcessError as e:
            if e.returncode==255:raise   # server not reachable: the file stays and is sent next minute
            print('Help request refused by the server; dropped',file=sys.stderr)
        (out/name).unlink(missing_ok=True);sent+=1;per[uid]=per.get(uid,0)+1;asked=True
    return asked
def help_publish(st):
    """Give each account its own requests (status/<uid>.json, that account only)."""
    import re
    by={}
    for r in st.get('requests') or []:
        if isinstance(r,dict) and isinstance(r.get('sid'),str) and re.fullmatch(r'uid:[0-9]{1,10}',r['sid']):by.setdefault(int(r['sid'][4:]),[]).append({k:v for k,v in r.items() if k!='sid'})
    folder=HELP_DIR/'status';keep=set()
    for uid,rows in by.items():
        p=folder/('%d.json'%uid);data=json.dumps(dict(requests=rows,published=st.get('published'))).encode();keep.add(p.name)
        try:
            if p.read_bytes()==data:continue
        except OSError:pass
        help_write(p,data,0o400,uid)
    for p in folder.glob('*.json'):
        if p.name not in keep:p.unlink(missing_ok=True)
def help_cycle(key):
    st=help_status_fetch(key)
    if st.get('enabled') is not True:
        if HELP_DIR.exists() or HELP_DESKTOP.exists():help_remove()
        return
    cfg=st.get('settings') if isinstance(st.get('settings'),dict) else {}
    help_install(cfg)
    if help_collect(key,cfg):st=help_status_fetch(key,True)
    help_publish(st)

# HX ANTIVIRUS 1.0: HX Anti-Virus, the protection engine built into this agent. It runs only while the server turns
# it on for this device (mode av_status), as hxagent-av.service ("agent.py av"): real-time file scanning (inotify),
# known-bad programs refused before they start (fanotify execution permission events), behaviour rules on new
# processes (proc connector), ransomware canaries, quick and full scans ("agent.py avscan" at low priority), an
# encrypted quarantine and network isolation (an nftables table that leaves only the HX RMM servers and DNS).
# Detections go to the server as mode "av" reports. Signatures and rules come from the server; nothing is downloaded
# from anywhere else. Local release of an isolation (console access): python3 /opt/hxagent/agent.py avrelease
AV=BASE/'av'; AV_UNIT='hxagent-av.service'
AV_SCAN_RE=r'av_scan:([0-9a-f]{32}):(quick|full)'
AV_FILE_RE=r'av_file:([0-9a-f]{32}):(quarantine|restore|delete|kill):([0-9a-f]{32})'
AV_ISOLATE_RE=r'av_isolate:([0-9a-f]{32}):(on|off)'
AV_LOCAL_FS=('ext2','ext3','ext4','xfs','btrfs','zfs','f2fs','jfs','reiserfs','tmpfs','vfat','exfat','ntfs','ntfs3','bcachefs')
AV_QUICK=('/tmp','/var/tmp','/dev/shm','/home','/root','/etc/cron.d','/etc/cron.daily','/etc/cron.hourly','/etc/cron.weekly','/var/spool/cron',
          '/etc/systemd/system','/etc/init.d','/etc/profile.d','/usr/local/bin','/usr/local/sbin','/var/www','/srv','/opt','/etc/ld.so.preload')
AV_SKIP=('/proc','/sys','/dev','/run','/var/lib/docker/overlay2','/var/lib/containers/storage/overlay','/snap',*AGENT_DIRS)
AV_SYSTEM=('/bin/','/sbin/','/usr/bin/','/usr/sbin/','/lib/','/lib64/','/lib32/','/usr/lib/','/usr/lib64/','/usr/lib32/','/usr/libexec/','/boot/','/etc/')
AV_TEMP=('/tmp/','/var/tmp/','/dev/shm/')
AV_EXT=('.sh','.py','.pl','.rb','.php','.phtml','.php5','.php7','.phar','.inc','.jsp','.jspx','.asp','.aspx','.ashx','.js','.jar','.war','.so','.elf',
        '.bin','.run','.exe','.dll','.scr','.ps1','.bat','.cmd','.vbs','.hta','.txt','.html','.htm','.service','.timer','.desktop','.deb','.rpm','.appimage')
AV_RULE_READ=16*1048576   # content rules look at the first 16 MB of a file
# Checks the engine makes on every new process besides the server's behaviour rules: (name, severity, ATT&CK technique)
PROC_CHECKS={'temp-exec':('Program started from a temporary folder','medium','T1204.002'),'deleted-exec':('Program running after its file was deleted','high','T1070.004'),
             'known-bad':('Known malware running','critical','T1204'),'canary':('Ransomware canary changed','high','T1486'),
             'canary-burst':('Several ransomware canaries changed (ransomware likely)','critical','T1486')}
AV_KEY=None
def av_now():return time.time()
def av_dirs():
    for d in (AV,AV/'events',AV/'spool',AV/'quarantine',AV/'requests',AV/'scans'):d.mkdir(mode=0o700,exist_ok=True)
def av_load(name,default=None):
    try:return json.loads((AV/name).read_text())
    except (OSError,ValueError):return default
def av_save(name,obj):
    import tempfile
    AV.mkdir(mode=0o700,exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w',dir=AV,prefix='.av-',delete=False) as f:
        json.dump(obj,f,allow_nan=False,separators=(',',':'));f.flush();os.fsync(f.fileno());tmp=f.name
    os.replace(tmp,AV/name)
def av_contact():
    try:AV.mkdir(mode=0o700,exist_ok=True);(AV/'contact').write_text(str(int(time.time())))
    except OSError:pass
def av_policy():
    p=av_load('policy.json',{}) or {}
    return p.get('policy') if p.get('enabled') is True and isinstance(p.get('policy'),dict) else None
def av_fetch(key):
    have=(av_load('signatures.json',{}) or {}).get('revision','')
    raw=ssh_call(key,json.dumps({'mode':'av_status','host':HOST,'kind':'linux','have':have if isinstance(have,str) else ''}).encode(),10,180)
    d=json.loads(raw.decode('utf-8'));av_contact()
    if not isinstance(d,dict):raise ValueError('Invalid answer')
    if d.get('enabled') is True:
        b=d.pop('bundle',None)
        if isinstance(b,dict) and isinstance(b.get('hashes'),dict) and isinstance(b.get('revision'),str):av_save('signatures.json',b)
        av_save('policy.json',{'enabled':True,'policy':d.get('policy') if isinstance(d.get('policy'),dict) else {},'signatures':d.get('signatures'),'fetched':int(time.time())})
    else:av_save('policy.json',{'enabled':False,'fetched':int(time.time())})
    return d
def av_text(v,n):return ''.join(c if c.isprintable() else '?' for c in str(v))[:n]
def av_user(uid):
    import pwd
    try:return pwd.getpwuid(uid).pw_name
    except (KeyError,TypeError):return '' if uid is None else 'uid '+str(uid)
def av_excluded(path,pol):
    return any(path==x or path.startswith(x.rstrip('/')+'/') for x in pol.get('exclude_paths',[]) if isinstance(x,str) and x.startswith('/'))

class AvSigs:
    """The server's bundle, compiled for this platform, plus this device's own allow list (restored files)."""
    def __init__(self,b):
        import re
        b=b or {};self.rev=str(b.get('revision',''));self.names=[x for x in b.get('names',[]) if isinstance(x,list) and len(x)==2]
        self.hashes={h:i for h,i in (b.get('hashes') or {}).items() if isinstance(h,str) and len(h)==64 and type(i) is int and 0<=i<len(self.names)}
        self.allow=set(x for x in b.get('allow',[]) if isinstance(x,str))|set((av_load('allow-local.json',{}) or {}).get('sha256',[]))
        self.rules=[];self.behaviors=[]
        for r in b.get('rules',[]):
            try:
                if 'linux' not in r.get('platforms',[]):continue
                alts=[]
                for s in r['strings']:
                    if 'h' in s:alts.append(([bytes.fromhex(s['h'])],False))
                    else:
                        t=s['t'].lower() if s.get('i') else s['t']
                        alts.append(([t.encode('utf-8')]+([t.encode('utf-16-le')] if s.get('w') else []),bool(s.get('i'))))
                self.rules.append(dict(id=r['id'],name=r['name'],severity=r['severity'],min=int(r.get('min',1)),ext=tuple(r.get('ext') or ()),max=int(r['max_kb'])*1024 if r.get('max_kb') else None,alts=alts,
                                       nocase=any(a[1] for a in alts)))
            except (KeyError,TypeError,ValueError):continue
        for r in b.get('behaviors',[]):
            try:
                if r.get('platform')!='linux':continue
                self.behaviors.append(dict(r,rx=re.compile(r['pattern'])))
            except (KeyError,TypeError,re.error):continue
    def bad(self,sha):
        if sha in self.allow or sha not in self.hashes:return None
        n=self.names[self.hashes[sha]];return {'rule':'hash','name':av_text(n[0],160),'severity':n[1] if n[1] in ('low','medium','high','critical') else 'high'}
    def content(self,data,path,size):
        low=None;p=path.lower()
        for r in self.rules:
            if r['ext'] and not p.endswith(r['ext']):continue
            if r['max'] is not None and size>r['max']:continue
            if r['nocase'] and low is None:low=data.lower()
            n=0
            for pats,nc in r['alts']:
                hay=low if nc else data
                if any(x in hay for x in pats):
                    n+=1
                    if n>=r['min']:return {'rule':r['id'],'name':r['name'],'severity':r['severity']}
        return None

def av_hash_fd(fd,limit,keep=0):
    import hashlib
    h=hashlib.sha256();head=bytearray();off=0
    while True:
        b=os.pread(fd,1048576,off)
        if not b:break
        h.update(b);off+=len(b)
        if keep and len(head)<keep:head+=b[:keep-len(head)]
        if off>limit:return None,None
    return h.hexdigest(),bytes(head)
AV_CACHE={}
def av_check_file(path,sigs,pol,content=True):
    """None, or (sha256, size, verdict-or-None, uid). Never follows a symlink; regular files only."""
    import stat
    try:st=os.lstat(path)
    except OSError:return None
    if not stat.S_ISREG(st.st_mode) or st.st_size==0:return None
    limit=int(pol.get('max_file_mb',64))*1048576
    if st.st_size>limit or av_excluded(path,pol):return None
    key=(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,sigs.rev,content)
    if key in AV_CACHE:return AV_CACHE[key]
    try:fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|getattr(os,'O_NOATIME',0))
    except PermissionError:
        try:fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        except OSError:return None
    except OSError:return None
    try:sha,head=av_hash_fd(fd,limit,AV_RULE_READ if content and sigs.rules else 0)
    finally:os.close(fd)
    if sha is None:return None
    v=sigs.bad(sha)
    if v is None and content and head and sha not in sigs.allow:v=sigs.content(head,path,st.st_size)
    out=(sha,st.st_size,v,st.st_uid)
    if len(AV_CACHE)>50000:AV_CACHE.clear()
    AV_CACHE[key]=out
    return out

def av_event(type_,severity,rule,name,**kw):
    import secrets
    av_dirs();e=dict(id=secrets.token_hex(16),at=round(time.time(),3),type=type_,severity=severity,rule=rule,name=av_text(name,160),action='alerted')
    for k,v in kw.items():
        if v is not None:e[k]=v
    for k,n in (('path',1024),('process',260),('cmdline',2000),('user',120),('detail',500)):
        if k in e:e[k]=av_text(e[k],n)
    local={k:e[k] for k in e}
    pub={k:e[k] for k in e if k not in ('pstart','exe_dev')}
    (AV/'events'/(e['id']+'.json')).write_text(json.dumps(local));(AV/'spool'/(e['id']+'.json')).write_text(json.dumps(pub))
    return e
def av_update_event(e):
    av_dirs();(AV/'events'/(e['id']+'.json')).write_text(json.dumps(e))
    sp=AV/'spool'/(e['id']+'.json')
    if sp.exists():sp.write_text(json.dumps({k:e[k] for k in e if k not in ('pstart','exe_dev')}))
def av_xor(data):
    import hashlib
    global AV_KEY
    if AV_KEY is None:AV_KEY=hashlib.sha256(b'HyperX Anti-Virus quarantine 1').digest()
    n=len(data)
    if not n:return b''
    ks=(AV_KEY*(n//32+1))[:n]
    return (int.from_bytes(data,'little')^int.from_bytes(ks,'little')).to_bytes(n,'little')
# Files the engine reads, moves or deletes are reached through folder handles opened without following links, so a
# local user cannot swap a folder for a symlink between the check and the change (and turn a quarantine or a restore
# into a delete or a write of a root-owned file). A path is taken only in its plain form: absolute, no '.', '..' or '//'.
AV_NOKILL=('systemd','init','sshd','sshd-session','systemd-journald','systemd-logind','systemd-udevd','dbus-daemon','dbus-broker','agetty','login','cron','crond')
AV_CRITICAL_NAMES=('/usr/bin/python3','/usr/sbin/sshd','/usr/bin/sshd','/usr/lib/openssh/sshd-session','/bin/bash','/usr/bin/bash','/bin/sh','/usr/bin/sh','/bin/dash',
                   '/usr/bin/dash','/lib/systemd/systemd','/usr/lib/systemd/systemd','/sbin/init','/usr/sbin/init','/usr/bin/sudo','/usr/bin/su','/usr/bin/ssh',
                   '/usr/bin/apt-get','/usr/bin/dpkg','/usr/bin/dnf','/usr/bin/rpm','/usr/sbin/nft','/usr/bin/nice','/usr/bin/ionice','/usr/bin/env')
AV_CRITICAL=None
def av_critical():
    """The real paths of the programs the agent, the system and remote access need. The engine never blocks, kills,
    quarantines or deletes them: a bad hash or rule raises an alert for a person instead."""
    global AV_CRITICAL
    if AV_CRITICAL is None:
        out=set()
        for p in AV_CRITICAL_NAMES+(sys.executable,):
            try:out.add(os.path.realpath(p))
            except (OSError,ValueError):pass
        AV_CRITICAL=frozenset(out)
    return AV_CRITICAL
def av_protected(path):
    """True for files the engine only reports: system folders, the agent's own files, and critical programs."""
    p=str(path or '').replace(' (deleted)','')
    if not p.startswith('/'):return True
    if p.startswith(AV_SYSTEM) or p.startswith(tuple(d+'/' for d in AGENT_DIRS)) or p in av_critical():return True
    try:return os.path.realpath(p) in av_critical()
    except (OSError,ValueError):return True
def av_plain(path):
    if not isinstance(path,str) or not path.startswith('/') or '\x00' in path or os.path.normpath(path)!=path or path=='/':raise ValueError('Not a plain absolute path')
    return path
def av_open_dir(path,create=False):
    """A handle on folder path, walked from / one name at a time without following any link. Raises if a part is a link."""
    fl=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
    fd=os.open('/',fl)
    try:
        for part in [x for x in path.split('/') if x]:
            try:nfd=os.open(part,fl,dir_fd=fd)
            except OSError as e:
                import errno
                if e.errno in (errno.ELOOP,errno.ENOTDIR):raise ValueError('A folder in the path is a link or not a folder: refused')
                raise
            os.close(fd);fd=nfd
        return fd
    except BaseException:
        os.close(fd);raise
def av_take_file(path,sha=None,limit=1024*1048576):
    """Open a file through a link-free folder handle: (folder fd, name, file stat, bytes). The bytes must have SHA-256 sha
    when one is given."""
    import stat,hashlib
    path=av_plain(path);dfd=av_open_dir(os.path.dirname(path));name=os.path.basename(path)
    try:
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=dfd)
        try:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):raise ValueError('Not a regular file')
            if st.st_size>limit:raise ValueError('Larger than 1 GB')
            data=b''.join(iter(lambda:os.read(fd,4194304),b''))
        finally:os.close(fd)
        got=hashlib.sha256(data).hexdigest()
        if sha and got!=sha:raise ValueError('The file changed since it was detected')
        if not sha and st.st_nlink!=1:raise ValueError('The file has other names (hard links): refused')
        return dfd,name,st,data,got
    except BaseException:
        os.close(dfd);raise
def av_unlink_same(dfd,name,st):
    """Delete name in folder dfd only while it is still the very file that was read."""
    now=os.stat(name,dir_fd=dfd,follow_symlinks=False)
    if (now.st_dev,now.st_ino)!=(st.st_dev,st.st_ino):raise ValueError('The file was replaced since it was read: not deleted')
    os.unlink(name,dir_fd=dfd)
def av_quarantine(path,det,name,sha=None):
    """Move a file into the quarantine (encoded, so it can neither run nor be found by other scanners). Raises on failure."""
    import stat
    path=av_plain(path)
    if path.startswith(tuple(d+'/' for d in AGENT_DIRS)+('/proc/','/sys/','/dev/')) or path in av_critical():raise ValueError('This file cannot be quarantined')
    av_dirs();dfd,base,st,data,got=av_take_file(path,sha)
    try:
        if os.path.realpath(path) in av_critical():raise ValueError('This file cannot be quarantined')
        q=AV/'quarantine'/(det+'.bin');tmp=q.with_suffix('.tmp')
        with open(tmp,'wb') as f:f.write(av_xor(data));f.flush();os.fsync(f.fileno())
        os.chmod(tmp,0o600);os.replace(tmp,q)
        meta=dict(id=det,path=path,sha256=got,size=len(data),mode=stat.S_IMODE(st.st_mode),uid=st.st_uid,gid=st.st_gid,mtime=st.st_mtime,at=int(time.time()),name=av_text(name,160))
        (AV/'quarantine'/(det+'.json')).write_text(json.dumps(meta))
        try:av_unlink_same(dfd,base,st)
        except (OSError,ValueError):q.unlink(missing_ok=True);(AV/'quarantine'/(det+'.json')).unlink(missing_ok=True);raise
    finally:os.close(dfd)
    AV_CACHE.clear();return meta
def av_quarantine_list():
    out=[]
    for p in sorted((AV/'quarantine').glob('*.json'))[:500] if (AV/'quarantine').is_dir() else []:
        try:
            m=json.loads(p.read_text())
            if (AV/'quarantine'/(m['id']+'.bin')).exists():out.append({k:m.get(k) for k in ('id','path','sha256','size','at','name')})
        except (OSError,ValueError,KeyError):continue
    return out
def av_restore(det):
    import hashlib
    m=json.loads((AV/'quarantine'/(det+'.json')).read_text());q=AV/'quarantine'/(det+'.bin')
    data=av_xor(q.read_bytes())
    if hashlib.sha256(data).hexdigest()!=m['sha256']:raise ValueError('Quarantined copy damaged')
    path=av_plain(m['path'])
    # Written only through a folder handle with no link anywhere in the path, as a new file, so a restore can never be
    # pointed at a system folder by swapping a parent folder for a link.
    try:dfd=av_open_dir(os.path.dirname(path))
    except FileNotFoundError:raise ValueError('The original folder no longer exists')
    try:
        fd=os.open(os.path.basename(path),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=dfd)
        try:
            v=memoryview(data)
            while v:v=v[os.write(fd,v[:1048576]):]
            try:os.fchown(fd,m.get('uid',0),m.get('gid',0))
            except (OSError,KeyError):pass
            os.fchmod(fd,m.get('mode',0o644)&0o0777)   # never set-user-ID, set-group-ID or sticky
            try:os.utime(fd,(m['mtime'],m['mtime']))
            except (OSError,KeyError):pass
        finally:os.close(fd)
    finally:os.close(dfd)
    allow=av_load('allow-local.json',{}) or {};lst=[x for x in allow.get('sha256',[]) if isinstance(x,str)]
    if m['sha256'] not in lst:lst.append(m['sha256'])
    av_save('allow-local.json',{'sha256':lst[-2000:]})
    q.unlink();(AV/'quarantine'/(det+'.json')).unlink(missing_ok=True);AV_CACHE.clear()
    return {'restored':path,'sha256':m['sha256'],'note':'Allowed on this device from now on'}
def av_pstart(pid):
    try:return int(pathlib.Path('/proc/%d/stat'%pid).read_text().rsplit(')',1)[1].split()[19])
    except (OSError,ValueError,IndexError):return None
def av_kill(pid,pstart):
    import signal
    if type(pid) is not int or pid<=1 or pid==os.getpid() or pid==os.getppid():raise ValueError('This process cannot be ended')
    if pstart is None or av_pstart(pid)!=pstart:raise ProcessLookupError('The process is no longer running')
    if not av_killable(pid):raise ValueError('This is a system or HX Agent process: it is never ended automatically or from HX RMM')
    os.kill(pid,signal.SIGKILL);return True
def av_killable(pid):
    """False for processes the engine never ends: init and system services, the SSH server, and the agent itself."""
    info=av_proc_info(pid)
    if not info:return True
    exe=info['exe'].replace(' (deleted)','')
    if os.path.basename(exe) in AV_NOKILL or exe in av_critical() and os.path.basename(exe) not in ('bash','sh','dash','python3','env','nice','ionice'):return False
    return not any(d in a for a in info['args'][:3] for d in AGENT_DIRS)
def av_file_action(det,op):
    """Response actions from a signed av_file ticket, on one of this device's own detections."""
    q=AV/'quarantine'/(det+'.json')
    if op=='restore':
        if not q.exists():raise FileNotFoundError('Not in quarantine')
        return av_restore(det)
    try:e=json.loads((AV/'events'/(det+'.json')).read_text())
    except (OSError,ValueError):e=None
    if op=='delete':
        if q.exists():
            (AV/'quarantine'/(det+'.bin')).unlink(missing_ok=True);q.unlink();return {'deleted':'quarantined copy'}
        if not e or not e.get('path') or not e.get('sha256'):raise FileNotFoundError('No file for this detection')
        if av_plain(e['path']) in av_critical() or e['path'].startswith(tuple(d+'/' for d in AGENT_DIRS)+('/proc/','/sys/','/dev/')):raise ValueError('This file cannot be deleted')
        try:dfd,name,st,_,_=av_take_file(e['path'],e['sha256'])
        except FileNotFoundError:raise FileNotFoundError('The file is gone')
        try:av_unlink_same(dfd,name,st)
        finally:os.close(dfd)
        AV_CACHE.clear();return {'deleted':e['path']}
    if not e:raise FileNotFoundError('Unknown detection on this device')
    if op=='kill':
        av_kill(e.get('pid'),e.get('pstart'));e['action']='killed';av_update_event(e);return {'killed':e.get('pid')}
    if op=='quarantine':
        if q.exists():return {'quarantined':'already'}
        if not e.get('path'):raise FileNotFoundError('No file for this detection')
        if e.get('pid') and e.get('pstart'):
            try:av_kill(e['pid'],e['pstart'])
            except (ProcessLookupError,ValueError):pass
        m=av_quarantine(e['path'],det,e.get('name',''),e.get('sha256') or None);e['action']='quarantined';av_update_event(e)
        return {'quarantined':m['path'],'sha256':m['sha256']}
    raise ValueError('Unsupported action')
def av_auto(e,pol,path=None,kill=False):
    """The policy's automatic answer to a detection: end the process, quarantine the file (never system files)."""
    acts=[]
    if kill and e.get('pid'):
        try:av_kill(e['pid'],e.get('pstart'));acts.append('killed')
        except (OSError,ValueError):pass
    if path and pol.get('auto_quarantine',True):
        if av_protected(path):e['detail']=(e.get('detail','')+' System file: not moved automatically; quarantine it from HX RMM if you are sure.').strip()
        else:
            try:av_quarantine(path,e['id'],e['name'],e.get('sha256'));acts.append('quarantined')
            except Exception as x:e['detail']=(e.get('detail','')+' Quarantine failed: '+type(x).__name__+' '+str(x)[:120]).strip();acts.append('failed') if not acts else None
    if acts:e['action']='quarantined' if 'quarantined' in acts else acts[0];av_update_event(e)
    return e

# ---- isolation -------------------------------------------------------------------------------------------------------
def av_resolvers():
    import ipaddress
    out=set()
    for f in ('/etc/resolv.conf','/run/systemd/resolve/resolv.conf'):
        try:
            for l in pathlib.Path(f).read_text().splitlines():
                p=l.split()
                if len(p)>=2 and p[0]=='nameserver':
                    try:a=ipaddress.ip_address(p[1].split('%')[0]);out.add(str(a)) if not a.is_loopback else None
                    except ValueError:pass
        except OSError:pass
    return sorted(out)
def av_server_addresses(extra=()):
    import ipaddress
    names=[h for h,_ in endpoints()]+['__HX_SERVER__']
    v4,v6=set(),set()
    for n in dict.fromkeys(names):
        try:
            for fam,_,_,_,sa in socket.getaddrinfo(n,None):
                a=ipaddress.ip_address(sa[0].split('%')[0]);(v4 if a.version==4 else v6).add(str(a))
        except (OSError,ValueError,UnicodeError):pass
    for x in extra:
        try:n=ipaddress.ip_network(x,strict=False);(v4 if n.version==4 else v6).add(str(n))
        except ValueError:pass
    return sorted(v4),sorted(v6)
def av_nft_script(v4,v6,dns):
    import ipaddress
    d4=[x for x in dns if ipaddress.ip_address(x).version==4];d6=[x for x in dns if ipaddress.ip_address(x).version==6]
    def st(name,typ,items):return '  set %s { type %s; flags interval; %s}\n'%(name,typ,('elements = { '+', '.join(items)+' } ') if items else '')
    s='table inet hx_isolation\ndelete table inet hx_isolation\ntable inet hx_isolation {\n'
    s+=st('srv4','ipv4_addr',v4)+st('srv6','ipv6_addr',v6)+st('dns4','ipv4_addr',d4)+st('dns6','ipv6_addr',d6)
    nd='icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert }'
    s+='  chain input { type filter hook input priority -300; policy drop;\n    iif lo accept\n    ip saddr @srv4 accept\n    ip6 saddr @srv6 accept\n'
    s+='    ip saddr @dns4 udp sport 53 accept\n    ip saddr @dns4 tcp sport 53 ct state established accept\n    ip6 saddr @dns6 udp sport 53 accept\n    ip6 saddr @dns6 tcp sport 53 ct state established accept\n'
    s+='    udp sport 67 udp dport 68 accept\n    udp sport 547 udp dport 546 accept\n    '+nd+' accept\n  }\n'
    s+='  chain output { type filter hook output priority -300; policy drop;\n    oif lo accept\n    ip daddr @srv4 accept\n    ip6 daddr @srv6 accept\n'
    s+='    ip daddr @dns4 udp dport 53 accept\n    ip daddr @dns4 tcp dport 53 accept\n    ip6 daddr @dns6 udp dport 53 accept\n    ip6 daddr @dns6 tcp dport 53 accept\n'
    s+='    udp sport 68 udp dport 67 accept\n    udp sport 546 udp dport 547 accept\n    '+nd+' accept\n  }\n'
    s+='  chain forward { type filter hook forward priority -300; policy drop; }\n}\n'
    return s
def av_nft():
    import shutil
    for p in ('/usr/sbin/nft','/sbin/nft','/usr/bin/nft'):
        if os.path.isfile(p):return p
    return shutil.which('nft')
def av_isolate_on(by='',reason=''):
    if IS_PVE:raise ValueError('Proxmox VE nodes are never isolated (the cluster would lose this node)')
    import re
    if re.match(PROTECTED_HOST,HOST):raise ValueError('Protected infrastructure hosts are never isolated')
    nft=av_nft()
    if not nft:raise RuntimeError('Isolation needs nftables (install the nftables package)')
    pol=av_policy() or {}
    v4,v6=av_server_addresses(pol.get('isolation_allow',[]))
    if not v4 and not v6:raise RuntimeError('The HX RMM server address does not resolve; not isolating (it could not be released)')
    subprocess.run([nft,'-f','-'],input=av_nft_script(v4,v6,av_resolvers()).encode(),check=True,capture_output=True,timeout=20)
    subprocess.run([nft,'delete','table','inet','hyperx_isolation'],capture_output=True,timeout=20)   # left by a HyperX RMM 1.x agent
    old=av_load('isolation.json',{}) or {}
    st={'on':True,'at':old.get('at') if old.get('on') else int(time.time()),'by':av_text(by,80),'reason':av_text(reason,200),'v4':v4,'v6':v6,'refreshed':int(time.time())}
    av_save('isolation.json',st);av_contact();return {'isolated':True,'allowed':v4+v6}
def av_isolate_off(why=''):
    nft=av_nft()
    if nft:
        for t in ('hx_isolation','hyperx_isolation'):subprocess.run([nft,'delete','table','inet',t],capture_output=True,timeout=20)   # hyperx_isolation: HyperX RMM 1.x
    st=av_load('isolation.json',{}) or {}
    av_save('isolation.json',{'on':False,'released':int(time.time()),'why':av_text(why,200),'at':st.get('at')})
    return {'isolated':False}
def av_isolation_ensure():
    """Heartbeat and engine: keep an isolation in place (nftables rules do not survive a restart) and refresh the
    server addresses; release it when the server has been unreachable longer than the policy's fail-safe."""
    st=av_load('isolation.json',{}) or {}
    if not st.get('on'):return
    pol=av_policy() or {};fs=pol.get('isolation_failsafe_minutes',60)
    try:contact=int((AV/'contact').read_text())
    except (OSError,ValueError):contact=0
    if type(fs) is int and fs>0 and time.time()-max(contact,st.get('refreshed_contact',0),st.get('at') or 0)>fs*60:
        av_isolate_off('Released by the fail-safe: no contact with HX RMM for %d minutes'%fs);return
    nft=av_nft()
    present=nft and subprocess.run([nft,'list','table','inet','hx_isolation'],capture_output=True,timeout=10).returncode==0
    if not present or time.time()-st.get('refreshed',0)>600:
        try:av_isolate_on(st.get('by',''),st.get('reason',''))
        except Exception as e:st['error']=av_text(str(e),200);av_save('isolation.json',st)

# ---- real-time protection --------------------------------------------------------------------------------------------
def av_mounts():
    out=[]
    try:
        for l in pathlib.Path('/proc/self/mountinfo').read_text().splitlines():
            left,right=l.split(' - ',1);t=right.split()[0];path=left.split()[4].replace('\\040',' ')
            if t in AV_LOCAL_FS and not path.startswith(('/proc','/sys','/run/user','/var/lib/docker','/snap')):out.append((path,t))
    except (OSError,ValueError,IndexError):pass
    return out
def av_libc():
    import ctypes,ctypes.util
    return ctypes.CDLL(ctypes.util.find_library('c') or None,use_errno=True)
class AvWatch:
    """inotify on the watched folders (recursive, bounded by fs.inotify.max_user_watches)."""
    MASK=0x8|0x80|0x100|0x4   # CLOSE_WRITE, MOVED_TO, CREATE, ATTRIB
    def __init__(self,paths,pol):
        import ctypes
        self.libc=av_libc();self.fd=self.libc.inotify_init1(os.O_NONBLOCK|os.O_CLOEXEC)
        if self.fd<0:raise OSError(ctypes.get_errno(),'inotify unavailable')
        self.wd={};self.pol=pol;self.full=False
        try:lim=int(pathlib.Path('/proc/sys/fs/inotify/max_user_watches').read_text())
        except (OSError,ValueError):lim=8192
        self.limit=max(256,min(200000,lim-2048))
        for p in paths:self.add_tree(p)
    def add(self,path):
        if len(self.wd)>=self.limit:self.full=True;return False
        w=self.libc.inotify_add_watch(self.fd,os.fsencode(path),self.MASK|0x01000000|0x02000000)  # ONLYDIR|DONT_FOLLOW
        if w>=0:self.wd[w]=path;return True
        return False
    def add_tree(self,top):
        if not os.path.isdir(top) or os.path.islink(top):return
        stack=[top]
        while stack and not self.full:
            d=stack.pop()
            if av_excluded(d,self.pol) or d.startswith(('/proc','/sys')+AGENT_DIRS):continue
            if not self.add(d):continue
            try:
                with os.scandir(d) as it:
                    for e in it:
                        if e.is_dir(follow_symlinks=False):stack.append(e.path)
            except OSError:pass
    def read(self):
        import struct
        out=[]
        try:buf=os.read(self.fd,65536)
        except BlockingIOError:return out
        i=0
        while i+16<=len(buf):
            wd,mask,cookie,n=struct.unpack_from('iIII',buf,i);name=buf[i+16:i+16+n].split(b'\0',1)[0];i+=16+n
            base=self.wd.get(wd)
            if mask&0x4000:out.append(('overflow',None));continue
            if base is None or not name:continue
            p=os.path.join(base,os.fsdecode(name))
            if mask&0x40000000:
                if mask&(0x100|0x80):self.add_tree(p)
            elif mask&(0x8|0x80|0x4):out.append(('file',p))
        return out
def av_interesting(path,size):
    """Real-time scanning looks at programs, scripts and documents that carry code, not at every cache file."""
    p=path.lower()
    if p.endswith(AV_EXT):return True
    try:
        with open(path,'rb') as f:head=f.read(4)
    except OSError:return False
    return head.startswith((b'\x7fELF',b'#!',b'MZ',b'PK\x03\x04',b'<?ph'))
class AvExec:
    """fanotify execution permission events: a program whose hash is known-bad does not start."""
    def __init__(self,eng):
        import ctypes
        self.eng=eng;self.libc=av_libc();self.busy=0.0;self.closed=False
        self.libc.fanotify_mark.argtypes=[ctypes.c_int,ctypes.c_uint,ctypes.c_uint64,ctypes.c_int,ctypes.c_char_p]
        self.fd=self.libc.fanotify_init(0x4|0x1,os.O_RDONLY|getattr(os,'O_LARGEFILE',0)|os.O_CLOEXEC)   # CLASS_CONTENT|CLOEXEC
        if self.fd<0:raise OSError(ctypes.get_errno(),'fanotify unavailable')
        marked=0
        for path,t in av_mounts():
            if self.libc.fanotify_mark(self.fd,0x1|0x10,0x00040000,-100,os.fsencode(path))==0:marked+=1   # ADD|MOUNT, OPEN_EXEC_PERM
            elif ctypes.get_errno()==22:os.close(self.fd);raise OSError(22,'This kernel cannot hold programs before they start (needs Linux 5.0 with fanotify permission events)')
        if not marked:os.close(self.fd);raise OSError(1,'No local file system could be watched')
        self.marked=marked
    def watchdog(self):
        while not self.closed:
            time.sleep(1)
            if self.busy and time.monotonic()-self.busy>5:
                self.closed=True
                try:os.close(self.fd)
                except OSError:pass
                self.eng.state['block_exec']=False;self.eng.state['block_error']='Stopped: one check took longer than 5 seconds (programs start unchecked until the engine restarts)'
    def run(self):
        import struct,threading
        threading.Thread(target=self.watchdog,daemon=True).start()
        me=os.getpid()
        while not self.closed:
            try:buf=os.read(self.fd,8192)
            except OSError:break
            i=0
            while i+24<=len(buf):
                n,ver,_,mlen,mask,efd,pid=struct.unpack_from('=IBBHQii',buf,i);i+=max(n,24)
                if efd<0:continue
                verdict=0x01
                self.busy=time.monotonic();bad=None;path='';allowed=False
                try:
                    if pid!=me:bad=self.check(efd)
                    if bad:
                        try:path=os.readlink('/proc/self/fd/%d'%efd)
                        except OSError:path=''
                        allowed=av_protected(path)   # a system or critical program is never refused: a person decides
                        if not allowed:verdict=0x02
                except Exception:verdict=0x01
                finally:
                    try:os.write(self.fd,struct.pack('=iI',efd,verdict))
                    except OSError:pass
                    self.busy=0.0
                if bad:
                    self.eng.blocked(path,pid,bad,allowed)
                os.close(efd)
    def check(self,efd):
        st=os.fstat(efd);sigs=self.eng.sigs;pol=self.eng.pol
        if st.st_size==0 or st.st_size>int(pol.get('max_file_mb',64))*1048576:return None
        key=('x',st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,sigs.rev)
        if key in AV_CACHE:return AV_CACHE[key]
        sha,_=av_hash_fd(efd,st.st_size+1)
        v=sigs.bad(sha) if sha else None
        out=(sha,st.st_size,v) if v else None
        AV_CACHE[key]=out;return out
def av_proc_info(pid):
    p=pathlib.Path('/proc/%d'%pid)
    try:args=[a.decode('utf-8','replace') for a in (p/'cmdline').read_bytes().split(b'\0') if a]
    except OSError:return None
    if not args:return None
    try:exe=os.readlink(p/'exe')
    except OSError:exe=''
    try:uid=int(next(l for l in (p/'status').read_text().splitlines() if l.startswith('Uid:')).split()[1])
    except (OSError,StopIteration,ValueError,IndexError):uid=None
    return dict(pid=pid,args=args,exe=exe,uid=uid,pstart=av_pstart(pid))
def av_proc_events():
    """The kernel's process connector: one message per exec(), so short-lived commands are seen too. None if unavailable."""
    import struct
    s=socket.socket(socket.AF_NETLINK,socket.SOCK_DGRAM,11)   # NETLINK_CONNECTOR
    s.bind((os.getpid(),1))   # CN_IDX_PROC
    msg=struct.pack('=IHHII',16+20+4,3,0,0,os.getpid())+struct.pack('=IIIIHH',1,1,0,0,4,0)+struct.pack('=I',1)   # PROC_CN_MCAST_LISTEN
    s.send(msg);return s

class AvEngine:
    def __init__(self,key):
        self.key=key;self.state={'engine':'starting','started':int(time.time())};self.pol=av_policy() or {}
        self.sigs=AvSigs(av_load('signatures.json',{}));self.seen={};self.alerted={};self.queue={};self.scan=None
        self.canary_trips=[];self.next_fetch=0;self.next_report=0;self.next_canary=0;self.next_sweep=0
        import threading
        self.lock=threading.Lock()
    def remember(self,key):
        now=time.time()
        if now-self.alerted.get(key,0)<600:return False
        if len(self.alerted)>5000:self.alerted={k:v for k,v in self.alerted.items() if now-v<600}
        self.alerted[key]=now;return True
    # files
    def file_found(self,path,res,source):
        sha,size,v,uid=res
        if not self.remember(('f',path,sha)):return
        e=av_event('file',v['severity'],v['rule'],v['name'],path=path,sha256=sha,size=size,user=av_user(uid),detail=source)
        av_auto(e,self.pol,path)
    def scan_path(self,path,source='Real-time protection'):
        if av_excluded(path,self.pol):return
        res=av_check_file(path,self.sigs,self.pol)
        if res and res[2]:self.file_found(path,res,source)
    def blocked(self,path,pid,bad,allowed=False):
        sha,size,v=bad
        if not self.remember(('x',path,sha)):return
        info=av_proc_info(pid) or {}
        e=av_event('exec',v['severity'],v['rule'],v['name'],path=path,sha256=sha,size=size,pid=pid,process=info.get('exe') or '',cmdline=' '.join(info.get('args') or [])[:2000],
                   user=av_user(info.get('uid')),detail='System or critical program: allowed to start; check the signature and act from HX RMM' if allowed else 'Refused to start')
        if allowed:return
        e['action']='blocked';av_update_event(e)
        import threading
        threading.Thread(target=av_auto,args=(e,self.pol,path),daemon=True).start()
    # processes
    def process(self,pid):
        info=av_proc_info(pid)
        if not info or pid==os.getpid():return
        self.seen[pid]=info['pstart']
        exe=info['exe'];name=os.path.basename(exe.replace(' (deleted)','')) if exe else os.path.basename(info['args'][0])
        if name.lower() in self.pol.get('exclude_processes',[]):return
        cmd=' '.join(' '.join(info['args']).split())[:4000];low=cmd.lower();user=av_user(info['uid'])
        if self.pol.get('behavior',True):
            for r in self.sigs.behaviors:
                if r['rx'].search(low) and self.remember(('b',r['id'],pid,info['pstart'])):
                    e=av_event('behavior',r['severity'],r['id'],r['name'],pid=pid,pstart=info['pstart'],process=exe,cmdline=cmd,user=user,technique=r.get('technique',''))
                    if r.get('kill') and self.pol.get('behavior_kill',True):av_auto(e,self.pol,None,True)
                    break
            if exe.endswith(' (deleted)') and self.remember(('d',exe)):
                n,s,t=PROC_CHECKS['deleted-exec'];av_event('behavior',s,'hx-deleted-exec',n,pid=pid,pstart=info['pstart'],process=exe,cmdline=cmd,user=user,technique=t)
            elif exe.startswith(AV_TEMP) and self.remember(('t',exe)):
                n,s,t=PROC_CHECKS['temp-exec'];av_event('behavior',s,'hx-temp-exec',n,pid=pid,pstart=info['pstart'],process=exe,cmdline=cmd,user=user,technique=t)
        # The running image itself: open it through /proc so a deleted or replaced file is still the one that runs.
        try:
            fd=os.open('/proc/%d/exe'%pid,os.O_RDONLY)
            try:
                st=os.fstat(fd);key=('p',st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,self.sigs.rev)
                if key not in AV_CACHE:
                    sha=None
                    if 0<st.st_size<=int(self.pol.get('max_file_mb',64))*1048576:sha,_=av_hash_fd(fd,st.st_size+1)
                    AV_CACHE[key]=(sha,self.sigs.bad(sha) if sha else None,st.st_size)
                sha,v,size=AV_CACHE[key]
            finally:os.close(fd)
        except OSError:return
        if v and self.remember(('k',pid,info['pstart'])):
            e=av_event('process',v['severity'],v['rule'],v['name'],path=exe.replace(' (deleted)',''),sha256=sha,size=size,pid=pid,pstart=info['pstart'],process=exe,cmdline=cmd,user=user,technique=PROC_CHECKS['known-bad'][2])
            if av_protected(exe):
                e['detail']='System or critical program: not ended or moved automatically; check the signature and act from HX RMM';av_update_event(e)
            else:av_auto(e,self.pol,None if exe.endswith(' (deleted)') else exe,self.pol.get('auto_quarantine',True))
    def proc_loop(self):
        import select
        s=None
        try:s=av_proc_events();self.state['process_events']='kernel'
        except OSError:self.state['process_events']='polling'
        while True:
            try:
                if s is not None:
                    import struct
                    r,_,_=select.select([s],[],[],2)
                    if r:
                        buf=s.recv(4096)
                        if len(buf)>=60 and struct.unpack_from('=I',buf,36)[0]==0x2:   # PROC_EVENT_EXEC
                            pid=struct.unpack_from('=I',buf,56)[0]
                            self.process(pid)
                if time.monotonic()>=self.next_sweep:
                    self.next_sweep=time.monotonic()+(10 if s is not None else 1)
                    pids={int(x) for x in os.listdir('/proc') if x.isdigit()}
                    for pid in pids:
                        st=av_pstart(pid)
                        if self.seen.get(pid)!=st:
                            self.seen[pid]=st
                            if st is not None:self.process(pid)
                    for pid in [p for p in self.seen if p not in pids]:self.seen.pop(pid,None)
                if s is None:time.sleep(1)
            except Exception as e:
                self.state['engine_error']='Process monitor: '+type(e).__name__;time.sleep(2)
    # real-time
    def watch_loop(self):
        while True:
            try:
                paths=[p for p in self.pol.get('watch_linux',[]) if isinstance(p,str)]
                w=AvWatch(paths,self.pol);self.state.update(realtime=True,watched=len(w.wd),realtime_error='' if not w.full else
                    'Watching %d folders, the most this system allows; raise fs.inotify.max_user_watches to watch the rest'%len(w.wd))
                import select
                gen=getattr(self,'gen',0)
                while self.pol.get('realtime',True) and getattr(self,'gen',0)==gen:
                    r,_,_=select.select([w.fd],[],[],1)
                    if r:
                        for kind,p in w.read():
                            if kind=='overflow':self.state['realtime_error']='Too many changes at once; some files were not checked when written'
                            else:
                                with self.lock:self.queue[p]=time.monotonic()
                    now=time.monotonic()
                    with self.lock:due=[p for p,t in self.queue.items() if now-t>=1.0][:200]
                    for p in due:
                        with self.lock:self.queue.pop(p,None)
                        try:
                            st=os.lstat(p)
                            if st.st_size and av_interesting(p,st.st_size):self.scan_path(p)
                        except OSError:pass
                    self.state['watched']=len(w.wd)
                os.close(w.fd);self.state['realtime']=False
                while not self.pol.get('realtime',True):time.sleep(2)
            except Exception as e:
                self.state.update(realtime=False,realtime_error='Real-time protection: '+type(e).__name__+' '+str(e)[:120]);time.sleep(30)
    def exec_loop(self):
        while True:
            if not self.pol.get('block_exec',True):self.state['block_exec']=False;time.sleep(5);continue
            try:
                x=AvExec(self);self.state.update(block_exec=True,block_error='');x.run()
            except OSError as e:
                self.state.update(block_exec=False,block_error=str(e.strerror or e)[:200]);time.sleep(600)
            except Exception as e:
                self.state.update(block_exec=False,block_error=type(e).__name__);time.sleep(60)
            if self.state.get('block_error','').startswith('Stopped'):time.sleep(300)
    # canaries
    def canary_places(self):
        out=[]
        try:
            for d in os.scandir('/home'):
                if d.is_dir(follow_symlinks=False):out.append(d.path)
        except OSError:pass
        for d in ('/root','/srv','/var/www'):
            if os.path.isdir(d):out.append(d)
        return out[:200]
    def canaries(self):
        import hashlib,secrets
        if not self.pol.get('canaries',True):
            for p in (av_load('canaries.json',{}) or {}):
                try:os.unlink(p)
                except OSError:pass
            av_save('canaries.json',{});self.state.update(canaries=0,canaries_on=False);return
        known=av_load('canaries.json',{}) or {};now=time.time();changed=False
        for p in [p for p in known if os.path.basename(p)=='.hyperx-canary.docx']:   # HyperX RMM 1.x name: replaced by .hx-canary.docx
            try:
                with open(p,'rb') as f:same=hashlib.sha256(f.read(65536)).hexdigest()==known[p]
                if same:os.unlink(p)
            except OSError:pass
            del known[p];changed=True
        for d in self.canary_places():
            p=os.path.join(d,'.hx-canary.docx')
            sha=known.get(p)
            if sha:
                try:
                    with open(p,'rb') as f:got=hashlib.sha256(f.read(65536)).hexdigest()
                except FileNotFoundError:got='deleted'
                except OSError:got=sha
                if got!=sha:
                    self.canary_trips=[t for t in self.canary_trips if now-t<120]+[now]
                    n,s,t=PROC_CHECKS['canary'];e=av_event('canary',s,'hx-canary',n,path=p,detail='The decoy file was '+('deleted' if got=='deleted' else 'changed'),technique=t)
                    if len(self.canary_trips)>=2 and self.remember(('burst',int(now//120))):
                        n,s,t=PROC_CHECKS['canary-burst'];e=av_event('canary',s,'hx-canary-burst',n,path=p,detail='%d decoy files changed within two minutes'%len(self.canary_trips),technique=t)
                        if self.pol.get('ransomware_isolate'):
                            try:av_isolate_on('HX Anti-Virus','Ransomware canaries');e['action']='isolated';av_update_event(e)
                            except Exception as x:e['detail']+='; isolation failed: '+str(x)[:120];av_update_event(e)
                    sha=None
            if not sha:
                try:
                    data=b'HX Anti-Virus decoy file. Changing or deleting it raises a ransomware alert.\n'+secrets.token_hex(256).encode()
                    if os.path.lexists(p):os.unlink(p)
                    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
                    with os.fdopen(fd,'wb') as f:f.write(data)
                    st=os.stat(d);os.chown(p,st.st_uid,st.st_gid)
                    known[p]=hashlib.sha256(data).hexdigest();changed=True
                except OSError:pass
        for p in [p for p in known if not os.path.isdir(os.path.dirname(p))]:known.pop(p);changed=True
        if changed:av_save('canaries.json',known)
        self.state.update(canaries=len(known),canaries_on=True)
    # scans
    def scans(self):
        import re
        if self.scan:
            st=av_load('scans/'+self.scan['id']+'.json',{}) or {}
            if self.scan['proc'].poll() is not None:
                if st.get('state')=='running':st.update(state='failed',error='The scan stopped (exit %s)'%self.scan['proc'].returncode,finished=int(time.time()))
                self.state['last_scan']=st;self.state['scan']=None;self.scan=None;self.next_report=0
            else:self.state['scan']=st or {'id':self.scan['id'],'type':self.scan['type'],'state':'running','started':self.scan['started']}
        if self.scan:return
        reqs=sorted((AV/'requests').glob('*.json'),key=lambda p:p.stat().st_mtime) if (AV/'requests').is_dir() else []
        req=None
        for p in reqs:
            try:req=json.loads(p.read_text())
            except (OSError,ValueError):req=None
            p.unlink(missing_ok=True)
            if req and re.fullmatch('[0-9a-f]{32}',str(req.get('id'))) and req.get('type') in ('quick','full'):break
            req=None
        if not req:req=self.scheduled()
        if req:self.start_scan(req['id'],req['type'],req.get('by',''))
    def scheduled(self):
        import secrets
        pol=self.pol;sch=pol.get('schedule','off')
        if sch not in ('daily','weekly'):return None
        t=time.localtime()
        if t.tm_hour!=pol.get('schedule_hour',2) or (sch=='weekly' and t.tm_wday!=pol.get('schedule_day',6)):return None
        day=time.strftime('%Y-%m-%d',t);last=av_load('schedule.json',{}) or {}
        if last.get('day')==day:return None
        av_save('schedule.json',{'day':day});return {'id':secrets.token_hex(16),'type':pol.get('schedule_type','quick'),'by':'schedule'}
    def start_scan(self,sid,typ,by):
        av_dirs();av_save('scans/%s.json'%sid,{'id':sid,'type':typ,'state':'running','started':int(time.time()),'files':0,'detections':0,'by':av_text(by,40)})
        args=[sys.executable,str(BASE/'agent.py'),'avscan',sid,typ]
        import shutil
        io=shutil.which('ionice');ni=shutil.which('nice')
        if io:args=[io,'-c','3']+args
        if ni:args=[ni,'-n','15']+args
        p=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,close_fds=True)
        self.scan={'id':sid,'type':typ,'proc':p,'started':int(time.time())}
        for old in sorted((AV/'scans').glob('*.json'),key=lambda x:x.stat().st_mtime)[:-20]:old.unlink(missing_ok=True)
    # reports
    def report(self,force=False):
        spool=sorted((AV/'spool').glob('*.json'),key=lambda p:p.stat().st_mtime)[:200] if (AV/'spool').is_dir() else []
        if not spool and not force and time.monotonic()<self.next_report:return
        evs=[]
        for p in spool:
            try:evs.append(json.loads(p.read_text()))
            except (OSError,ValueError):p.unlink(missing_ok=True)
        iso=av_load('isolation.json',{}) or {}
        st=dict({k:v for k,v in self.state.items() if k not in ('watch_gen','process_events')},engine='running',signatures=self.sigs.rev,hashes=len(self.sigs.hashes),rules=len(self.sigs.rules),behaviors=len(self.sigs.behaviors),
                isolated=bool(iso.get('on')),isolated_at=iso.get('at') if iso.get('on') else None,isolation_error=iso.get('error') or (iso.get('why','') if not iso.get('on') else ''),
                quarantine=av_quarantine_list(),behavior=bool(self.pol.get('behavior',True)))
        send(self.key,{'mode':'av','host':HOST,'kind':'linux','version':VERSION,'sampled':time.time(),'state':st,'events':evs})
        av_contact()
        for p in spool:p.unlink(missing_ok=True)
        self.next_report=time.monotonic()+300
    def refresh(self):
        try:d=av_fetch(self.key)
        except Exception as e:self.state['engine_error']='Policy not fetched: '+type(e).__name__;return True
        if d.get('enabled') is not True:return False
        pol=av_policy() or {};b=av_load('signatures.json',{}) or {}
        if b.get('revision')!=self.sigs.rev or pol!=self.pol:
            old=self.pol;self.pol=pol;self.sigs=AvSigs(b);AV_CACHE.clear()
            if old.get('watch_linux')!=pol.get('watch_linux') or old.get('exclude_paths')!=pol.get('exclude_paths') or old.get('realtime')!=pol.get('realtime'):
                self.gen=getattr(self,'gen',0)+1
            self.state['watch_gen']=getattr(self,'gen',0)
        self.state.pop('engine_error',None);return True
    def run(self):
        import hashlib,threading
        expected=hashlib.sha256((BASE/'agent.py').read_bytes()).digest()
        av_dirs();os.umask(0o077)
        if not self.refresh():print('HX Anti-Virus is off for this device',flush=True);return
        self.gen=0;self.state['watch_gen']=0
        for fn in (self.watch_loop,self.exec_loop,self.proc_loop):threading.Thread(target=fn,daemon=True).start()
        self.state['engine']='running';self.next_fetch=time.monotonic()+120
        while hashlib.sha256((BASE/'agent.py').read_bytes()).digest()==expected:
            try:
                if time.monotonic()>=self.next_fetch:
                    self.next_fetch=time.monotonic()+120
                    if not self.refresh():print('HX Anti-Virus turned off for this device',flush=True);return
                if time.monotonic()>=self.next_canary:self.next_canary=time.monotonic()+5;self.canaries()
                self.scans();av_isolation_ensure();self.report()
                av_save('state.json',dict(self.state,at=int(time.time())))
            except Exception as e:
                self.state['engine_error']=type(e).__name__+': '+str(e)[:120];print('HX Anti-Virus:',self.state['engine_error'],file=sys.stderr,flush=True)
            time.sleep(2)

def av_scan_roots(typ,pol):
    if typ=='quick':return [p for p in AV_QUICK if os.path.exists(p)]+[x for x in pol.get('watch_linux',[]) if isinstance(x,str) and os.path.exists(x)]
    return sorted({m for m,_ in av_mounts()})
def av_scan_run(sid,typ):
    """agent.py avscan ID quick|full: walk, hash and check files at low priority; write progress for the engine."""
    import re,stat
    if not re.fullmatch('[0-9a-f]{32}',sid) or typ not in ('quick','full'):sys.exit(2)
    pol=av_policy() or {};sigs=AvSigs(av_load('signatures.json',{}))
    st=av_load('scans/%s.json'%sid,{}) or {'id':sid,'type':typ,'started':int(time.time())}
    st.update(state='running',files=0,detections=0);av_save('scans/%s.json'%sid,st)
    local={os.stat(m).st_dev for m,_ in av_mounts() if os.path.exists(m)}
    seen=set();last=time.monotonic()
    stack=list(dict.fromkeys(av_scan_roots(typ,pol)))
    # Running programs first: their files, even when they live outside the scanned folders.
    for pid in [int(x) for x in os.listdir('/proc') if x.isdigit()]:
        try:exe=os.readlink('/proc/%d/exe'%pid)
        except OSError:continue
        if exe and not exe.endswith(' (deleted)'):stack.append(exe)
    while stack:
        p=stack.pop()
        if p in seen or p.startswith(AV_SKIP) and not p.startswith('/dev/shm') or av_excluded(p,pol):continue
        seen.add(p)
        if len(seen)>2000000:seen.clear()
        try:s=os.lstat(p)
        except OSError:continue
        if stat.S_ISDIR(s.st_mode):
            if local and s.st_dev not in local:continue
            try:
                with os.scandir(p) as it:stack.extend(e.path for e in it)
            except OSError:pass
            continue
        if not stat.S_ISREG(s.st_mode):continue
        st['files']+=1
        res=av_check_file(p,sigs,pol)
        if res and res[2]:
            sha,size,v,uid=res;st['detections']+=1
            e=av_event('file',v['severity'],v['rule'],v['name'],path=p,sha256=sha,size=size,user=av_user(uid),detail=('Quick' if typ=='quick' else 'Full')+' scan')
            av_auto(e,pol,p)
        if time.monotonic()-last>2:last=time.monotonic();av_save('scans/%s.json'%sid,st)
    st.update(state='completed',finished=int(time.time()));av_save('scans/%s.json'%sid,st)

AV_UNIT_TEXT="""[Unit]
Description=HX Anti-Virus (HX RMM agent protection engine)
After=network-online.target
[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/hxagent/agent.py av
Restart=always
RestartSec=5
UMask=0077
Nice=5
[Install]
WantedBy=multi-user.target
"""
def av_service(on):
    unit=pathlib.Path('/etc/systemd/system/'+AV_UNIT)
    if on:
        if not unit.exists() or unit.read_text()!=AV_UNIT_TEXT:
            unit.write_text(AV_UNIT_TEXT);os.chmod(unit,0o644);subprocess.run(['/usr/bin/systemctl','daemon-reload'],check=True,timeout=20)
        if subprocess.run(['/usr/bin/systemctl','is-enabled','--quiet',AV_UNIT],timeout=5).returncode!=0:
            subprocess.run(['/usr/bin/systemctl','enable',AV_UNIT],check=True,timeout=20,capture_output=True)
        if subprocess.run(['/usr/bin/systemctl','is-active','--quiet',AV_UNIT],timeout=5).returncode!=0:
            subprocess.run(['/usr/bin/systemctl','start','--no-block',AV_UNIT],check=True,timeout=10,capture_output=True)
    elif unit.exists():
        subprocess.run(['/usr/bin/systemctl','disable','--now',AV_UNIT],timeout=30,capture_output=True)
        unit.unlink(missing_ok=True);subprocess.run(['/usr/bin/systemctl','daemon-reload'],timeout=20)
        for p in (av_load('canaries.json',{}) or {}):
            try:os.unlink(p)
            except OSError:pass
        av_save('canaries.json',{})
def av_running():
    return subprocess.run(['/usr/bin/systemctl','is-active','--quiet',AV_UNIT],timeout=5).returncode==0
def av_cycle(key):
    """Heartbeat: fetch whether protection is on (every 5 minutes, or while the engine is not running), start or stop the
    engine, and keep an isolation in place."""
    if pathlib.Path(__file__).resolve()!=BASE/'agent.py':return
    av_contact()
    p=av_load('policy.json')
    due=p is None or not 0<=time.time()-p.get('fetched',0)<300 or (p.get('enabled') and not av_running())
    if due:
        try:av_fetch(key)
        except Exception as e:print('HX Anti-Virus policy not fetched:',type(e).__name__,file=sys.stderr)
    av_service(bool((av_load('policy.json',{}) or {}).get('enabled')))
    av_isolation_ensure()
def av_command(action):
    """Signed tickets: av_status, av_update, av_scan, av_file, av_isolate."""
    import re,secrets
    if action=='av_status':
        st=av_load('state.json',{}) or {};iso=av_load('isolation.json',{}) or {}
        return {'enabled':bool((av_load('policy.json',{}) or {}).get('enabled')),'running':av_running(),'state':{k:v for k,v in st.items() if k!='watch_gen'},
                'isolation':{k:iso.get(k) for k in ('on','at','by','reason','v4','v6','released','why','error')},'quarantine':av_quarantine_list()[:60]}
    if action=='av_update':
        d=av_fetch(BASE/'id_ed25519');return {'enabled':d.get('enabled') is True,'signatures':d.get('signatures')}
    m=re.fullmatch(AV_SCAN_RE,action)
    if m:
        if not av_running():raise RuntimeError('HX Anti-Virus is not running on this device')
        av_dirs();av_save('requests/%s.json'%m[1],{'id':m[1],'type':m[2],'by':'HX RMM'})
        return {'scan':m[1],'type':m[2],'request':'accepted','completion':'The scan starts within seconds; its result shows on the device card'}
    m=re.fullmatch(AV_FILE_RE,action)
    if m:
        r=av_file_action(m[3],m[2]);r['detection']=m[3];return r
    m=re.fullmatch(AV_ISOLATE_RE,action)
    if m:return av_isolate_on('HX RMM','Isolated from HX RMM') if m[2]=='on' else av_isolate_off('Released from HX RMM')
    raise ValueError('Unsupported action')

if __name__=='__main__':
    mode=sys.argv[1]
    if mode=='patchinstall' and len(sys.argv)==3:patch_install_run(sys.argv[2]);sys.exit(0)
    if mode=='software' and len(sys.argv)==3:sw_run(sys.argv[2]);sys.exit(0)
    if mode=='pveop' and len(sys.argv)==4 and sys.argv[2] in ('plan','upgrade'):pve_op_run(sys.argv[2],sys.argv[3]);sys.exit(0)
    if mode=='command':command_worker();sys.exit(0)
    if mode=='stream' and len(sys.argv)==4 and sys.argv[2] in ('shell','script'):   # HX LINUX AGENT CHANNEL 1.0
        import re
        if not re.fullmatch('[0-9a-f]{32}',sys.argv[3]) or stream_disabled(sys.argv[2]):sys.exit(2)
        (shell_stream if sys.argv[2]=='shell' else script_stream)(sys.argv[3]);sys.exit(0)
    if mode=='relay':relay_main();sys.exit(0)
    if mode=='av':AvEngine(BASE/'id_ed25519').run();sys.exit(0)  # HX ANTIVIRUS 1.0
    if mode=='avscan' and len(sys.argv)==4:av_scan_run(sys.argv[2],sys.argv[3]);sys.exit(0)
    if mode=='avrelease':print(av_isolate_off('Released on the device (agent.py avrelease)'));sys.exit(0)
    if mode not in ('heartbeat','patch'):sys.exit(2)
    key=ensure() if mode=='heartbeat' else BASE/'id_ed25519'
    if mode=='heartbeat':
        try:av_isolation_ensure()   # HX ANTIVIRUS 1.0: also when the server cannot be reached (the fail-safe)
        except Exception as e:print('HX Anti-Virus isolation:',type(e).__name__,file=sys.stderr)
    r=heartbeat() if mode=='heartbeat' else patch();r.update(host=HOST,kind='linux',sampled=time.time());send(key,r)
    if mode=='heartbeat':
        try:ensure_command_worker(r)
        except Exception as e:print('Command channel setup failed:',type(e).__name__,file=sys.stderr)
        try:remote_provision(key)
        except Exception as e:print('Native SSH provisioning:',str(e)[:160],file=sys.stderr)
        try:posture_send(key)
        except Exception as e:print('Posture not sent:',type(e).__name__,file=sys.stderr)
        try:facts_send(key)
        except Exception as e:print('Configuration facts not sent:',type(e).__name__,file=sys.stderr)
        try:help_cycle(key)   # HX HELP 1.0.0
        except Exception as e:print('HX Help:',type(e).__name__,str(e)[:120],file=sys.stderr)
        try:av_cycle(key)   # HX ANTIVIRUS 1.0
        except Exception as e:print('HX Anti-Virus:',type(e).__name__,str(e)[:120],file=sys.stderr)
    if mode=='patch':
        try:
            inv=inventory();inv.update(host=HOST,kind='linux',sampled=time.time());send(key,inv)
        except Exception as e:print('Inventory not sent:',type(e).__name__,file=sys.stderr)
        if not r['ok']:sys.exit(1)
