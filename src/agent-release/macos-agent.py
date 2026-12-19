#!/usr/bin/env python3
# HX RMM macOS agent: heartbeat, security posture, software inventory and macOS update scan, and since HX MACOS
# MANAGEMENT 1.0 the same signed command channel as the Linux agent: Patch Center installs and restarts, launchd
# services, processes, diagnostics and Script Library runs. The server never sends code to run except a Script Library
# script, and only inside a stream that a signed, single-use script_open ticket asked this agent to open.
# Reports go over the same pinned SSH transport as the Linux agent (hxsentinel, forced command, Ed25519 identity).
import json, os, pathlib, plistlib, re, socket, subprocess, sys, time
BASE=pathlib.Path('/opt/hxagent'); VERSION='1.9.1'
# HX RMM 2.0 moved the agent from /opt/hyperx-agent to /opt/hxagent and its launchd labels from com.hyperx.agent.* to
# app.hxrmm.agent.*. The first heartbeat of this version (as root) moves the folder and leaves a link at the old path,
# so a 1.x updater or LaunchDaemon that still names it keeps working; labels_migrate() then moves the LaunchDaemons.
def layout_migrate(root=''):
    """root: '' on a device; a test folder in the tests."""
    old,new=root+'/opt/hyperx-agent',root+'/opt/hxagent'
    if os.path.isdir(old) and not os.path.islink(old) and not os.path.lexists(new):
        os.rename(old,new)
        try: os.symlink(new,old)
        except OSError: os.rename(new,old); raise
    if not os.path.isdir(new) or os.path.islink(new): return
    for f in (new+'/run.py',new+'/update.py'):
        try: t=pathlib.Path(f).read_text()
        except (OSError,UnicodeDecodeError): continue
        n=t.replace("'/opt/hyperx-agent'","'/opt/hxagent'")
        if n!=t: tmp=f+'.hx-new'; pathlib.Path(tmp).write_text(n); os.chmod(tmp,0o600); os.replace(tmp,f)
    log=root+'/var/log/hyperx-agent.log'
    if os.path.isfile(log) and not os.path.lexists(root+'/var/log/hxagent.log'): os.rename(log,root+'/var/log/hxagent.log')
if __name__=='__main__' and sys.argv[1:2]==['heartbeat'] and os.geteuid()==0:
    try: layout_migrate()
    except Exception as e: print('Agent folder not moved:',type(e).__name__,str(e)[:160],file=sys.stderr)
if not BASE.is_dir() and os.path.isdir('/opt/hyperx-agent'): BASE=pathlib.Path('/opt/hyperx-agent')   # not moved (yet)
ENV={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','LC_ALL':'C','LANG':'C'}
POSTURE_EVERY=3600
def run(args,timeout=10): return subprocess.check_output(args,text=True,timeout=timeout,env=ENV,stderr=subprocess.DEVNULL).strip()
def safe(fn,default=None):
    try: return fn()
    except Exception: return default
def host_name():
    # LocalHostName is the Bonjour name: letters, digits and dashes only, as HX host names must be.
    n=safe(lambda:run(['/usr/sbin/scutil','--get','LocalHostName'],5)) or socket.gethostname().split('.')[0]
    return n.upper()
HOST=host_name()
# HX ENDPOINTS 1.0: the ordered server addresses this agent may use (servers.json, when the server sent one); each must
# present this server's pinned host key (HostKeyAlias).
SERVERS=BASE/'servers.json';SERVERS_STATE=BASE/'servers-state.json'
def endpoint_ok(h,p): return isinstance(h,str) and bool(re.fullmatch(r'[a-z0-9][a-z0-9.:-]{0,252}',h)) and type(p) is int and 1<=p<=65535
def endpoints():
    try:
        lst=[(e['host'],e['port']) for e in json.loads(SERVERS.read_text())['servers']][:6]
        if not lst or not all(endpoint_ok(h,p) for h,p in lst):raise ValueError('Invalid server list')
    except (OSError,ValueError,KeyError,TypeError):lst=[('__HX_SERVER__',22)]
    try:
        st=json.loads(SERVERS_STATE.read_text());last=(st['host'],st['port'])
        if last in lst and 0<=time.time()-st['at']<600:lst=[last]+[x for x in lst if x!=last]
    except (OSError,ValueError,KeyError,TypeError):pass
    return lst
def atomic_json(path,obj):
    tmp=path.with_name('.'+path.name+'.tmp'); tmp.write_text(json.dumps(obj)); os.chmod(tmp,0o600); os.replace(tmp,path)
def ssh_args(key,e,connect=10):
    return ['/usr/bin/ssh','-F','/dev/null','-T','-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(BASE/'known_hosts'),'-o','GlobalKnownHostsFile=/dev/null','-o','HostKeyAlias=__HX_SERVER__','-o','ConnectTimeout=%d'%connect,'-o','ClearAllForwardings=yes','-i',str(key),'-p',str(e[1]),'hxsentinel@'+e[0]]
def ssh_call(key,data,connect=10,timeout=40):
    lst=endpoints(); err=None
    for e in lst[:4]:
        args=ssh_args(key,e,connect)
        r=subprocess.run(args,input=data,capture_output=True,timeout=timeout)
        if r.returncode==255:err=subprocess.CalledProcessError(255,args[:1],r.stdout,r.stderr);continue
        try:
            if e==lst[0]:SERVERS_STATE.unlink(missing_ok=True)
            else:atomic_json(SERVERS_STATE,{'host':e[0],'port':e[1],'at':time.time()})
        except OSError:pass
        if r.returncode:raise subprocess.CalledProcessError(r.returncode,args[:1],r.stdout,r.stderr)
        return r.stdout
    raise err or RuntimeError('No server address')
def send(key,obj):
    out=ssh_call(key,json.dumps(obj).encode())
    if out:sys.stdout.write(out.decode('utf-8','replace')[:400]);sys.stdout.flush()
def ensure():
    key=BASE/'id_ed25519'; boot=BASE/'bootstrap'
    if not key.exists(): subprocess.run(['/usr/bin/ssh-keygen','-q','-t','ed25519','-N','','-f',str(key)],check=True,timeout=20)
    if boot.exists():
        send(boot,dict(host=HOST,kind='macos',public_key=run(['/usr/bin/ssh-keygen','-y','-f',str(key)])))
        boot.unlink()
    return key
def text(v,n=200): return ''.join(c for c in str(v) if c.isprintable()).strip()[:n]

# ---------------------------------------------------------------------------------------------- heartbeat
def cpu():
    # Two samples one second apart; the second is the current load ("CPU usage: 7.1% user, 5.2% sys, 87.6% idle").
    out=run(['/usr/bin/top','-l','2','-n','0','-s','1'],15)
    idle=re.findall(r'CPU usage:.*?([0-9.]+)% idle',out)
    return max(0.0,min(100.0,100-float(idle[-1]))) if idle else None
def parse_vm_stat(out,total):
    page=int(re.search(r'page size of (\d+) bytes',out).group(1))
    v={m.group(1):int(m.group(2)) for m in re.finditer(r'^"?([A-Za-z -]+?)"?:\s+(\d+)\.',out,re.M)}
    # Available like Activity Monitor: free + inactive + purgeable + speculative (file cache that can be dropped).
    avail=(v.get('Pages free',0)+v.get('Pages inactive',0)+v.get('Pages purgeable',0)+v.get('Pages speculative',0))*page
    return max(0.0,min(100.0,100*(1-avail/total)))
def memory(): return parse_vm_stat(run(['/usr/bin/vm_stat'],5),int(run(['/usr/sbin/sysctl','-n','hw.memsize'],5)))
def parse_mounts(out):
    # Local APFS and HFS volumes only: never network shares, disk images or the read-only system snapshot.
    paths=[]
    for l in out.splitlines():
        m=re.match(r'^(/dev/\S+) on (.+) \((\w+), ([^)]*)\)$',l)
        if not m or m.group(3) not in ('apfs','hfs'): continue
        path,opts=m.group(2),m.group(4)
        if 'read-only' in opts and path=='/': continue
        if path.startswith('/System/Volumes/') and path not in ('/System/Volumes/Data',): continue
        if len(path)<=120: paths.append(path)
    return paths[:64]
def disks():
    d={}
    for path in parse_mounts(run(['/sbin/mount'],5)):
        v=safe(lambda:os.statvfs(path))
        if v and v.f_blocks: d[path]=100*(1-v.f_bavail/v.f_blocks)
    return d
def uptime():
    m=re.search(r'sec = (\d+)',run(['/usr/sbin/sysctl','-n','kern.boottime'],5)); return time.time()-int(m.group(1)) if m else None
def parse_netstat(out):
    # Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll: the <Link#> row of each interface; the
    # Address column is empty for interfaces without a MAC address. Physical (en*) interfaces only, like the Linux agent.
    rx=tx=0; seen=set()
    for l in out.splitlines()[1:]:
        a=l.split()
        if len(a)<10 or not a[2].startswith('<Link#') or not re.fullmatch(r'en\d+',a[0]) or a[0] in seen: continue
        o=4 if re.fullmatch(r'[0-9a-f]{1,2}(:[0-9a-f]{1,2}){5}',a[3]) else 3
        try: rx+=int(a[o+2]); tx+=int(a[o+5]); seen.add(a[0])
        except (ValueError,IndexError): continue
    return dict(rx=rx,tx=tx)
def network(): return parse_netstat(run(['/usr/sbin/netstat','-ibn'],5))
def parse_ifconfig(out):
    nics=[]; cur=None
    for l in out.splitlines():
        m=re.match(r'^([a-z0-9]+): flags=',l)
        if m: cur=dict(name=m.group(1),mac='',ipv4=[]); nics.append(cur); continue
        if not cur: continue
        m=re.match(r'^\s+ether ([0-9a-f:]{17})',l)
        if m: cur['mac']=m.group(1)
        m=re.match(r'^\s+inet (\d+\.\d+\.\d+\.\d+) netmask 0x([0-9a-f]{8})',l)
        if m and not m.group(1).startswith('127.'): cur['ipv4'].append(m.group(1)+'/'+str(bin(int(m.group(2),16)).count('1')))
    return [dict(name=n['name'],mac=n['mac'],ipv4=n['ipv4'][:4]) for n in nics if re.fullmatch(r'en\d+',n['name']) and n['mac'] and n['mac']!='00:00:00:00:00:00'][:8]
def nics(): return parse_ifconfig(run(['/sbin/ifconfig'],5))
MARKETING={'26':'Tahoe','15':'Sequoia','14':'Sonoma','13':'Ventura','12':'Monterey','11':'Big Sur'}
def os_info():
    v=run(['/usr/bin/sw_vers','-productVersion'],5); b=run(['/usr/bin/sw_vers','-buildVersion'],5)
    name=('macOS '+MARKETING.get(v.split('.')[0],'')).strip()
    return dict(id='macos',name='macOS',version_id=text(v,20),build=text(b,20),pretty=text(f'{name} {v} ({b})',120))
def heartbeat():
    checks={}
    t=safe(lambda:run(['/usr/sbin/systemsetup','-getusingnetworktime'],5))
    if t: checks['Time synchronization']='healthy' if t.endswith(': On') else 'warning'
    return dict(mode='heartbeat',version=VERSION,cpu=safe(cpu),memory=safe(memory),disks=safe(disks,{}),uptime=safe(uptime),services={},checks=checks,
                network=safe(network,{}),os=safe(os_info,{}),nics=safe(nics,[]))

# ---------------------------------------------------------------------------------------------- security posture
def posture_firewall():
    tool='/usr/libexec/ApplicationFirewall/socketfilterfw'
    g=run([tool,'--getglobalstate'],5); s=safe(lambda:run([tool,'--getstealthmode'],5),'') or ''; b=safe(lambda:run([tool,'--getblockall'],5),'') or ''
    on=lambda out:bool(re.search(r'\b(enabled|is on)\b',out,re.I)) and not re.search(r'\b(disabled|is off)\b',out,re.I)
    return dict(enabled=on(g),stealth=on(s),block_all=on(b))
def posture_filevault():
    out=run(['/usr/bin/fdesetup','status'],10)
    return 'on' if 'FileVault is On' in out else 'off' if 'FileVault is Off' in out else 'encrypting' if 'Encryption in progress' in out else 'decrypting' if 'Decryption in progress' in out else 'unknown'
def posture_sip():
    out=run(['/usr/bin/csrutil','status'],5)
    return 'on' if 'status: enabled' in out else 'off' if 'status: disabled' in out else 'unknown'
def posture_gatekeeper():
    r=subprocess.run(['/usr/sbin/spctl','--status'],capture_output=True,text=True,timeout=5,env=ENV); out=(r.stdout+r.stderr)
    return 'on' if 'assessments enabled' in out else 'off' if 'assessments disabled' in out else 'unknown'
def posture_admins():
    out=run(['/usr/bin/dscl','.','-read','/Groups/admin','GroupMembership'],5)
    members=out.split(':',1)[1].split() if ':' in out else []
    return dict(groups={'admin':sorted({text(m,64) for m in members if re.fullmatch(r'[A-Za-z0-9_.@ $+-]{1,64}',m)})[:100]})
def posture_updates():
    p=safe(lambda:plistlib.loads(pathlib.Path('/Library/Preferences/com.apple.SoftwareUpdate.plist').read_bytes()),{}) or {}
    check,download,critical=p.get('AutomaticCheckEnabled'),p.get('AutomaticDownload'),p.get('CriticalUpdateInstall')
    on=check is not False and critical is not False
    detail='automatic check '+('on' if check is not False else 'off')+', download '+('on' if download is not False else 'off')+', security responses '+('on' if critical is not False else 'off')
    return dict(manager='softwareupdate',installed=True,enabled=on,detail=detail[:200])
def posture():
    return dict(mode='posture',version=VERSION,firewall=safe(posture_firewall),filevault=safe(posture_filevault,'unknown'),sip=safe(posture_sip,'unknown'),
                gatekeeper=safe(posture_gatekeeper,'unknown'),admins=safe(posture_admins),updates=safe(posture_updates))
def posture_send(key):
    stamp=BASE/'posture.sent'
    try:
        v,t=stamp.read_text().split()
        if v==VERSION and 0<=time.time()-float(t)<POSTURE_EVERY: return
    except Exception: pass
    r=posture();r.update(host=HOST,kind='macos',sampled=time.time());send(key,r)
    stamp.write_text(VERSION+' '+str(int(r['sampled'])))

# ---------------------------------------------------------------------------------------------- updates and inventory
def parse_softwareupdate(out):
    """[(label, title, version, restart)] from `softwareupdate --list`."""
    rows=[]; label=None
    for l in out.splitlines():
        m=re.match(r'^\s*\* Label: (.+)$',l)
        if m: label=m.group(1).strip(); continue
        m=re.match(r'^\s*Title: (.*?), Version: (.*?),.*$',l)
        if m and label:
            rows.append((text(label,200),text(m.group(1),200),text(m.group(2),60),'Action: restart' in l or 'restart' in l.lower().split('action:')[-1]))
            label=None
    return rows
def patch():
    r=dict(mode='patch',ok=False)
    try:
        p=subprocess.run(['/usr/sbin/softwareupdate','--list'],capture_output=True,text=True,timeout=900,env=ENV)
        rows=parse_softwareupdate(p.stdout)
        if p.returncode!=0 and not rows and 'No new software available' not in p.stdout+p.stderr: raise RuntimeError('softwareupdate failed')
        items=[f'{t} {v}'+(' (restart)' if rs else '') for _,t,v,rs in rows]
        r.update(ok=True,pending=len(items),items=items[:300],reboot=safe(patch_reboot_pending,False))
        try: patch_record(p.stdout,True)   # HX MACOS MANAGEMENT 1.0: the detailed list Patch Center approves from
        except Exception as e: print('Patch inventory not kept:',type(e).__name__,file=sys.stderr)
    except Exception:
        print('softwareupdate scan unsuccessful',file=sys.stderr)
        try: patch_record('',False,'softwareupdate scan unsuccessful')
        except Exception: pass
    return r
INVENTORY_MAX=8000
def inventory():
    apps=[]
    d=json.loads(run(['/usr/sbin/system_profiler','-json','-detailLevel','mini','SPApplicationsDataType'],300) or '{}')
    for a in d.get('SPApplicationsDataType') or []:
        if not isinstance(a,dict): continue
        name=text(a.get('_name'),120); ver=text(a.get('version') or '',120)
        if name: apps.append([name,ver or '-',text(a.get('obtained_from') or '',120)])
    apps=sorted({tuple(x) for x in apps})
    hw=json.loads(run(['/usr/sbin/system_profiler','-json','SPHardwareDataType'],60) or '{}').get('SPHardwareDataType') or [{}]
    h=hw[0] if hw and isinstance(hw[0],dict) else {}
    mem=safe(lambda:int(run(['/usr/sbin/sysctl','-n','hw.memsize'],5))//(1024*1024))
    cores=safe(lambda:int(run(['/usr/sbin/sysctl','-n','hw.ncpu'],5)))
    hardware=dict(vendor='Apple',model=text(h.get('machine_model') or h.get('machine_name') or '',120),serial=text(h.get('serial_number') or '',120),
                  bios=text(h.get('boot_rom_version') or '',120),cpu=text(h.get('chip_type') or h.get('cpu_type') or '',120))
    if isinstance(cores,int): hardware['cores']=cores
    if isinstance(mem,int): hardware['memory_mb']=mem
    o=safe(os_info,{})
    return dict(mode='inventory',manager='macos',truncated=len(apps)>INVENTORY_MAX,packages=[list(x) for x in apps[:INVENTORY_MAX]],kernel=text(safe(lambda:run(['/usr/bin/uname','-r'],5),''),120),
                os={k:o[k] for k in ('id','name','version_id','pretty','build') if o.get(k)},hardware={k:v for k,v in hardware.items() if v not in ('',None)})

# ================================================================================ HX MACOS MANAGEMENT 1.0
# The Linux agent's signed command channel (hx-command-v1), for kind 'macos'. A LaunchDaemon (app.hxrmm.agent.command,
# set up by the heartbeat) keeps one outbound SSH request waiting for a job. Every job is a manifest signed by this
# server's Command key, names this Mac and expires within two minutes; the agent runs only the fixed actions below.
# Turn the whole channel off on a Mac with: sudo touch /opt/hxagent/commands.disabled
COMMAND_PUB='__HX_COMMAND_PEM_B64__'
PROTECTED_HOST=r'__HX_PROTECTED_RE__'
COMMAND_LABEL='app.hxrmm.agent.command'; COMMAND_PLIST=pathlib.Path('/Library/LaunchDaemons/'+COMMAND_LABEL+'.plist')
JOBS=('app.hxrmm.agent.heartbeat','app.hxrmm.agent.patch','app.hxrmm.agent.update',COMMAND_LABEL)
FIXED_ACTIONS={'diagnostics','services','patch_scan','patch_inventory','patch_status','service_inventory','process_inventory','time_health','agent_status','agent_logs','force_update','heartbeat_now'}
PROTECTED_SERVICE=r'(?i)(?:^com\.apple\.|ssh|hyperx|hxrmm|hxagent|launchd|loginwindow|windowserver|securityd|opendirectory|mdm|firewall|socketfilter|xprotect|backup|timemachine|filevault|crypt|kext|softwareupdate|syspolicy|trustd|tccd)'
PROTECTED_PROCESS=r'(?i)(?:^launchd$|loginwindow|windowserver|^finder$|^dock$|systemuiserver|^bash$|^zsh$|^sh$|^tcsh$|^ksh$|python|perl|ruby|^node$|java|sudo|^login$|^cron$|softwareupdate|installer|^ssh|hyperx|securityd|^kernel)'
SERVICE_RE=r'(service_start|service_stop|service_restart):([A-Za-z0-9][A-Za-z0-9_.@-]{0,95})'
PROCESS_RE=r'process_stop:([1-9][0-9]{0,9}):([a-f0-9]{64}):([A-Za-z0-9][A-Za-z0-9_.-]{0,79})'
SCRIPT_OPEN_RE=r'script_open:([0-9a-f]{32})'
CONSENT_RE=r'consent_ask:([1-9][0-9]):([01]):([a-z][a-z0-9_.-]{1,31})'
PATCH_INSTALL_RE=r'patch_install:([0-9a-f]{32}):r([01]):([0-9a-f]{32}(?:,[0-9a-f]{32}){0,99})'
PATCH_REBOOT_RE=r'patch_reboot:([0-9a-f]{32})'
def protected_host(): return bool(re.match(PROTECTED_HOST,HOST))
def valid_action(action):
    if not isinstance(action,str): return False
    if action in FIXED_ACTIONS: return True
    if action.startswith('script_open:'): return bool(re.fullmatch(SCRIPT_OPEN_RE,action))
    if action.startswith('patch_install:'): return bool(re.fullmatch(PATCH_INSTALL_RE,action)) and not protected_host()
    if action.startswith('patch_reboot:'): return bool(re.fullmatch(PATCH_REBOOT_RE,action)) and not protected_host()
    if action.startswith('process_stop:'):
        m=re.fullmatch(PROCESS_RE,action)
        return bool(m and int(m[1])>1 and not protected_host() and not re.search(PROTECTED_SERVICE,m[3]) and not re.search(PROTECTED_PROCESS,m[3]))
    m=re.fullmatch(SERVICE_RE,action)
    return bool(m and not protected_host() and not re.search(PROTECTED_SERVICE,m[2]))
def command_transport(key,obj):
    obj.update(host=HOST,kind='macos')
    raw=ssh_call(key,json.dumps(obj).encode(),6,65 if obj.get('mode')=='command_wait' else 15)
    if len(raw)>65536: raise ValueError('Command response too large')
    return json.loads(raw)
def verify_command(env,now):
    import base64,tempfile
    raw=base64.b64decode(env['manifest'],validate=True); sig=base64.b64decode(env['signature'],validate=True)
    if len(raw)>4096 or len(sig)!=384: raise ValueError('Command envelope invalid')
    with tempfile.TemporaryDirectory(dir=BASE,prefix='.command-') as td:
        p=pathlib.Path(td); (p/'pub').write_bytes(base64.b64decode(COMMAND_PUB,validate=True)); (p/'sig').write_bytes(sig); (p/'manifest').write_bytes(raw)
        subprocess.run(['/usr/bin/openssl','dgst','-sha256','-verify',str(p/'pub'),'-signature',str(p/'sig'),str(p/'manifest')],check=True,capture_output=True,timeout=5)
    j=json.loads(raw)
    if (set(j)!={'schema','id','host','kind','action','issued','expires'} or j['schema']!='hx-command-v1' or j['host']!=HOST or j['kind']!='macos'
            or not isinstance(j['id'],str) or not re.fullmatch('[0-9a-f]{32}',j['id']) or not valid_action(j['action'])
            or type(j['issued']) is not int or type(j['expires']) is not int or not (j['issued']<=now+30 and now<j['expires']<=j['issued']+120)):
        raise ValueError('Invalid command target, action or lifetime')
    return j
def atomic_data(path,obj):
    import tempfile
    with tempfile.NamedTemporaryFile(mode='w',dir=BASE,prefix='.command-data-',delete=False) as f:
        json.dump(obj,f,allow_nan=False); f.flush(); os.fsync(f.fileno()); tmp=f.name
    os.replace(tmp,path)
def boot_epoch():
    m=re.search(r'sec = (\d+)',run(['/usr/sbin/sysctl','-n','kern.boottime'],5)); return int(m.group(1)) if m else None
def launchctl(*args,timeout=10): return subprocess.run(['/bin/launchctl',*args],capture_output=True,text=True,timeout=timeout,env=ENV)
def kickstart(label):
    if label=='app.hxrmm.agent.update' and (BASE/'updates.disabled').exists(): raise RuntimeError('Updates disabled')
    p=launchctl('kickstart','system/'+label)
    if p.returncode!=0: raise RuntimeError('launchd refused the request')
    return {'request':'accepted','component':label,'completion':'Request accepted; see the device for the result'}

# ---------------------------------------------------------------------------------------------- launchd and processes
def parse_launchctl_list(out):
    """[{name, state, pid, last_exit}] from `launchctl list` (PID, Status, Label)."""
    rows=[]
    for l in out.splitlines()[1:]:
        a=l.split('\t')
        if len(a)!=3 or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.@-]{0,95}',a[2]): continue
        pid=int(a[0]) if a[0].isdigit() else None
        code=int(a[1]) if re.fullmatch(r'-?\d{1,10}',a[1]) else None
        rows.append(dict(name=a[2],state='running' if pid else 'stopped',pid=pid,last_exit=code))
    rows.sort(key=lambda r:(r['name'].startswith('com.apple.'),r['name'].lower()))
    return rows
def service_inventory():
    rows=parse_launchctl_list(run(['/bin/launchctl','list'],12))
    for r in rows: r['changeable']=not re.search(PROTECTED_SERVICE,r['name'])
    return {'services':rows[:180],'total':len(rows),'truncated':len(rows)>180,'scope':'launchd jobs in the system domain; Apple jobs (com.apple.*) cannot be changed'}
def services_summary():
    rows=parse_launchctl_list(run(['/bin/launchctl','list'],12))
    bad=[r for r in rows if r['last_exit'] not in (0,None) and r['state']=='stopped' and not r['name'].startswith('com.apple.')]
    return {'services':{r['name']:'failed (exit %d)'%r['last_exit'] for r in bad[:40]},'scope':'Third-party launchd jobs whose last run ended with an error'}
def parse_ps(out):
    """[{pid, uid, cpu, rss, started, path}] from `ps -axww -o pid=,uid=,pcpu=,rss=,lstart=,comm=`."""
    rows=[]
    for l in out.splitlines():
        a=l.split(None,9)
        if len(a)<10 or not a[0].isdigit() or not a[1].isdigit(): continue
        try: rows.append(dict(pid=int(a[0]),uid=int(a[1]),cpu=float(a[2]),rss=int(a[3]),started=' '.join(a[4:9]),path=a[9].strip()))
        except ValueError: continue
    return rows
def process_identity(row,boot):
    import hashlib
    # Only processes of people's own accounts (uid 501 and up), never root or system daemons.
    if row['uid']<501: raise ValueError('Privileged or system process')
    name=os.path.basename(row['path'])
    return name,hashlib.sha256(json.dumps([boot,row['pid'],row['started'],row['uid'],row['path']],separators=(',',':')).encode()).hexdigest()
def ps_rows(pid=None):
    args=['/bin/ps','-axww','-o','pid=,uid=,pcpu=,rss=,lstart=,comm='] if pid is None else ['/bin/ps','-ww','-p',str(pid),'-o','pid=,uid=,pcpu=,rss=,lstart=,comm=']
    p=subprocess.run(args,capture_output=True,text=True,timeout=10,env=ENV)
    return parse_ps(p.stdout)
def process_inventory():
    boot=safe(boot_epoch); rows=sorted(ps_rows(),key=lambda r:-r['rss']); out=[]
    for r in rows[:100]:
        row=dict(pid=r['pid'],cpu_percent_lifetime=r['cpu'],rss_kib=r['rss'],name=text(os.path.basename(r['path']),80))
        ident=safe(lambda:process_identity(r,boot))
        if ident and valid_action(f'process_stop:{r["pid"]}:{ident[1]}:{ident[0]}'): row.update(executable=ident[0],identity=ident[1])
        out.append(row)
    return {'processes':out,'total':len(rows),'truncated':len(rows)>100,'scope':'Top 100 by memory; CPU is the lifetime average'}
def stop_process(action):
    import signal
    m=re.fullmatch(PROCESS_RE,action)
    if not m or not valid_action(action): raise ValueError('Process action prohibited')
    pid,ident,name=int(m[1]),m[2],m[3]
    rows=ps_rows(pid)
    if len(rows)!=1: raise ProcessLookupError('Process exited')
    if process_identity(rows[0],boot_epoch())!=(name,ident): raise ValueError('Process identity changed; refresh inventory')
    os.kill(pid,signal.SIGTERM)
    for _ in range(30):
        time.sleep(0.1)
        if not ps_rows(pid): break
    exited=not ps_rows(pid)
    return {'pid':pid,'executable':name,'request':'SIGTERM sent','exited':exited,'completion':'Exited' if exited else 'Still running; no forced kill performed'}
def service_action(action):
    m=re.fullmatch(SERVICE_RE,action)
    if not m or not valid_action(action): raise ValueError('Service action prohibited')
    verb,label=m[1],m[2]
    if launchctl('print','system/'+label).returncode!=0: raise RuntimeError('No launchd job with that label in the system domain')
    args={'service_start':['kickstart','system/'+label],'service_restart':['kickstart','-k','system/'+label],'service_stop':['kill','SIGTERM','system/'+label]}[verb]
    if launchctl(*args,timeout=20).returncode!=0: raise RuntimeError('launchd refused the request')
    return {'service':label,'operation':verb,'request':'accepted','completion':'Check service inventory for the actual state'+('; a job that launchd keeps alive starts again' if verb=='service_stop' else '')}

# ---------------------------------------------------------------------------------------------- status
def job_state(label):
    p=launchctl('print','system/'+label,timeout=5)
    if p.returncode!=0: return dict(unit=label,loaded=False)
    get=lambda k:(re.search(r'^\s*'+k+r' = (.*)$',p.stdout,re.M) or [None,None])[1]
    return dict(unit=label,loaded=True,state=text(get('state') or '',40),last_exit=text(get('last exit code') or '',60),runs=text(get('runs') or '',20))
def component_status():
    return {'version':VERSION,'updates_disabled':(BASE/'updates.disabled').exists(),'commands_disabled':(BASE/'commands.disabled').exists(),
            'scripts_disabled':(BASE/'scripts.disabled').exists(),'patches_disabled':(BASE/'patches.disabled').exists(),'components':[job_state(l) for l in JOBS]}
def agent_logs():
    try:
        with open('/var/log/hxagent.log','rb') as f:
            f.seek(0,2); f.seek(max(0,f.tell()-65536)); lines=f.read().decode('utf-8','replace').splitlines()
    except OSError: lines=[]
    keep=('Agent updated to','New release available; agent busy','Update failed; current agent retained','Updates disabled','Enrollment incomplete','Command channel:','Script session','Patch install')
    rows=[text(l,160) for l in lines if any(k in l for k in keep)]
    return {'update_events':rows[-25:],'components':component_status(),'scope':'Recognized agent messages; others omitted'}
def time_health():
    g=lambda *a:safe(lambda:run(['/usr/sbin/systemsetup',*a],5))
    return {'system_time_epoch':time.time(),'network_time':g('-getusingnetworktime'),'time_server':g('-getnetworktimeserver'),'time_zone':g('-gettimezone'),
            'note':'Provider output; null means unavailable'}

# ---------------------------------------------------------------------------------------------- Patch Center
# softwareupdate updates, by label. An install ticket names update IDs (a hash of label and version) from this Mac's
# own last scan; the agent installs exactly those labels and nothing else. Major macOS upgrades are listed as
# "Upgrades" (never auto-approved). Turn installs off on a Mac with: sudo touch /opt/hxagent/patches.disabled
PATCH_LIST_MAX=120
def patch_id(label,version):
    import hashlib
    return hashlib.sha256(('macos:'+label+'='+version).encode()).hexdigest()[:32]
def patch_rows(out,current=None):
    rows=[]; label=None
    major=(current or '').split('.')[0]
    for l in out.splitlines():
        m=re.match(r'^\s*\* Label: (.+)$',l)
        if m: label=m.group(1).strip(); continue
        m=re.match(r'^\s*Title: (.*?), Version: (.*?),(.*)$',l)
        if not (m and label): continue
        ascii_=lambda v,n:''.join(ch if 32<=ord(ch)<127 else '?' for ch in text(v,n))   # Patch Center keeps plain ASCII titles
        title,ver,rest=ascii_(m.group(1),200),ascii_(m.group(2),60),m.group(3)
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 ._()+,:-]{0,199}',label): label=None; continue
        size=re.search(r'Size: (\d+)K',rest); restart=bool(re.search(r'Action: (?:restart|shut down)',rest,re.I))
        sec=bool(re.search(r'(?i)security|xprotect|\bRSR\b|background security',title+' '+label))
        upgrade=title.startswith('macOS') and bool(major) and ver.split('.')[0]!=major
        c='Upgrades' if upgrade else 'Security Updates' if sec else 'Updates'
        rows.append(dict(i=patch_id(label,ver),k='',t=(title if ver in title else title+' '+ver)[:100],c=c,s='Security' if sec else '',m=round(int(size.group(1))/1024,1) if size else 0,
                         r=1 if restart else 0,d=0,p=0,label=label,version=ver))
        label=None
    rows.sort(key=lambda x:(x['c']!='Security Updates',x['t']))
    return rows
def patch_record(out,ok,error=''):
    cur=safe(lambda:run(['/usr/bin/sw_vers','-productVersion'],5),'')
    rows=patch_rows(out,cur) if ok else []
    atomic_data(BASE/'patch-inventory.json',dict(available=True,ok=ok,scanned=int(time.time()),total=len(rows),error=error[:300],rows=rows))
def patch_reboot_pending():
    try: return json.loads((BASE/'reboot-required.json').read_text()).get('boot')==boot_epoch()
    except (OSError,ValueError,AttributeError): return False
def patch_disabled(): return (BASE/'patches.disabled').exists()
def patch_locked():
    import fcntl
    with (BASE/'patch-install.lock').open('a+b') as f:
        try: fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: return True
        fcntl.flock(f,fcntl.LOCK_UN); return False
def patch_inventory():
    out=dict(available=False,agent_version=VERSION,reboot_pending=safe(patch_reboot_pending,False),boot_epoch=safe(boot_epoch),disabled=patch_disabled())
    try: inv=json.loads((BASE/'patch-inventory.json').read_text())
    except (OSError,ValueError): return out
    rows=inv.get('rows') or []
    out.update(available=True,ok=inv.get('ok') is True,scanned=inv.get('scanned'),total=len(rows),truncated=len(rows)>PATCH_LIST_MAX,error=inv.get('error') or '',
               updates=[{k:x[k] for k in ('i','k','t','c','s','m','r','d','p')} for x in rows[:PATCH_LIST_MAX]])
    return out
def patch_last():
    try: last=json.loads((BASE/'patch-install.json').read_text())
    except (OSError,ValueError): return None
    if last.get('state') in ('starting','running') and not patch_locked() and time.time()-(last.get('started') or 0)>120:
        last.update(state='interrupted',phase='done',error=last.get('error') or 'Installer stopped unexpectedly')
    return last
def patch_status():
    last=patch_last()
    return dict(agent_version=VERSION,running=patch_locked() or bool(last and last.get('state') in ('starting','running')),reboot_pending=safe(patch_reboot_pending,False),
                boot_epoch=safe(boot_epoch),disabled=patch_disabled(),last=last)
def spawn(*args):
    # Detached from the command channel (its own session), so a restart of the channel never stops the work.
    with open('/var/log/hxagent.log','ab') as log:
        subprocess.Popen([sys.executable,'-E','-s',str(BASE/'agent.py'),*args],stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=True,close_fds=True,cwd=str(BASE),env=ENV)
def patch_install(action):
    m=re.fullmatch(PATCH_INSTALL_RE,action)
    if not m or not valid_action(action): raise ValueError('Patch action prohibited')
    if patch_disabled(): raise RuntimeError('Patching disabled on this endpoint')
    if patch_status()['running']: raise RuntimeError('A patch installation is still running')
    dep,reboot,ids=m[1],m[2],m[3].split(',')
    try: rows={x['i']:x for x in json.loads((BASE/'patch-inventory.json').read_text()).get('rows') or []}
    except (OSError,ValueError): rows={}
    items=[dict(id=i,label=rows[i]['label'],version=rows[i]['version'],title=rows[i]['t'],restart=rows[i]['r'],upgrade=rows[i]['c']=='Upgrades') if i in rows else dict(id=i) for i in ids]
    policy='if_required' if reboot=='1' else 'never'
    atomic_data(BASE/'patch-plan.json',dict(deployment=dep,reboot=policy,items=items))
    atomic_data(BASE/'patch-install.json',dict(deployment=dep,state='starting',phase='starting',started=int(time.time()),reboot_policy=policy,requested=len(ids),results=[],agent_version=VERSION))
    spawn('patchinstall',dep)
    return dict(install='started',deployment=dep,updates=len(ids),reboot_policy=policy)
def schedule_restart():
    # Restart one minute from now, like Patch Center on Windows and Linux (a short delay lets the result reach the server).
    return subprocess.run(['/sbin/shutdown','-r','+1','HX RMM: restarting to finish updates'],capture_output=True,timeout=20,env=ENV).returncode==0
def patch_reboot(action):
    if not re.fullmatch(PATCH_REBOOT_RE,action) or not valid_action(action): raise ValueError('Patch action prohibited')
    if patch_disabled(): raise RuntimeError('Patching disabled on this endpoint')
    if patch_locked(): raise RuntimeError('A patch installation is still running')
    if not schedule_restart(): raise RuntimeError('Restart could not be scheduled')
    return dict(reboot='scheduled',delay_seconds=60,boot_epoch=safe(boot_epoch))
OWNER_NEEDED=r'(?i)(volume owner|stdinpass|--user|authoriz|requires? (?:an )?admin|not authorized)'
def patch_install_run(dep):
    import fcntl
    with (BASE/'patch-install.lock').open('a+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        plan=json.loads((BASE/'patch-plan.json').read_text())
        if plan.get('deployment')!=dep: raise RuntimeError('Plan does not match this deployment')
        st=dict(deployment=dep,state='running',phase='installing',started=int(time.time()),ended=None,reboot_policy=plan['reboot'],requested=len(plan['items']),results=[],
                reboot_required=False,reboot='none',error=None,agent_version=VERSION)
        atomic_data(BASE/'patch-install.json',st)
        errors=[]; restart=False
        for x in plan['items']:
            res=dict(id=x['id'],kb='',title=x.get('title') or '',result='not_applicable',hresult=0,reboot=False)
            if x.get('label'):
                # Updates that need a restart are prepared now and finish when the Mac restarts.
                # A major upgrade asks to accept Apple's licence; an administrator approved it in Patch Center.
                p=subprocess.run(['/usr/sbin/softwareupdate','--install',x['label']]+(['--agree-to-license'] if x.get('upgrade') else []),capture_output=True,text=True,timeout=3*3600,env=ENV)
                outp=(p.stdout or '')+(p.stderr or '')
                if p.returncode==0 and not re.search(r'(?i)\b(?:failed|error)\b',outp):
                    res.update(result='succeeded',reboot=bool(x.get('restart'))); restart|=bool(x.get('restart'))
                else:
                    res['result']='failed'
                    why=('Apple requires a volume owner to approve this macOS update on Apple silicon: install it from System Settings > General > Software Update'
                         if re.search(OWNER_NEEDED,outp) else 'softwareupdate exit %d: %s'%(p.returncode,text((outp.strip().splitlines() or [''])[-1],160)))
                    errors.append((x.get('title') or x['label'])[:60]+': '+why)
            st['results'].append(res); atomic_data(BASE/'patch-install.json',st)
        good=sum(r['result']=='succeeded' for r in st['results']); bad=sum(r['result']=='failed' for r in st['results'])
        st['state']='failed' if bad and not good else 'partial' if bad else 'succeeded'
        st['error']='; '.join(errors)[:600] or None
        if restart: atomic_data(BASE/'reboot-required.json',dict(boot=safe(boot_epoch),since=int(time.time())))
        st['reboot_required']=safe(patch_reboot_pending,False); st['ended']=int(time.time()); st['phase']='done'
        if st['reboot_required'] and plan['reboot']=='if_required':
            st['reboot']='scheduled' if schedule_restart() else 'failed'; st['reboot_at']=st['ended']+60
        elif st['reboot_required']: st['reboot']='required'
        atomic_data(BASE/'patch-install.json',st)
        print('Patch install',dep[:8],st['state'],file=sys.stderr)
        try:   # a fresh list so Patch Center sees what is left
            p=subprocess.run(['/usr/sbin/softwareupdate','--list'],capture_output=True,text=True,timeout=900,env=ENV); patch_record(p.stdout,True)
        except Exception: pass

# ---------------------------------------------------------------------------------------------- Script Library
# A signed script_open:<token> ticket makes the agent open one more SSH connection to the server that presents the
# token; the server hands that stream to the Remote broker, which sends the script. The script runs as root with
# /bin/bash in its own session, with a time limit; closing the stream stops it and everything it started.
# Frames: 3 bytes (kind, length) then the payload. Server: 3 = {"size","timeout","sha256"}, 0 = script bytes,
# 2 = stop. Agent: 0 = output, 4 = {"state","code","message"} at the end.
# Turn scripts off on a Mac with: sudo touch /opt/hxagent/scripts.disabled
SCRIPT_MAX=256*1024; SCRIPT_SLOTS=4; SCRIPT_PATH='/usr/bin:/bin:/usr/sbin:/sbin'; SCRIPT_HOME='/var/root'
def frame(kind,payload=b''):
    import struct
    return struct.pack('>BH',kind,len(payload))+payload
def read_exact(f,n):
    b=b''
    while len(b)<n:
        c=f.read(n-len(b))
        if not c: raise EOFError('Stream closed')
        b+=c
    return b
def read_frame(f):
    import struct
    k,n=struct.unpack('>BH',read_exact(f,3)); return k,read_exact(f,n)
def script_slot():
    import fcntl
    d=BASE/'scripts'; d.mkdir(mode=0o700,exist_ok=True)
    for i in range(SCRIPT_SLOTS):
        f=(d/('slot-%d.lock'%i)).open('a+b')
        try: fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB); return f
        except BlockingIOError: f.close()
    raise RuntimeError('Script session limit reached on this Mac')
def script_receive(f):
    """The script the broker sends: header frame, then exactly SIZE bytes whose SHA-256 it named."""
    import hashlib
    if read_exact(f,10)!=b'HXSCRIPT1\n': raise ValueError('Unexpected stream')
    k,raw=read_frame(f)
    h=json.loads(raw)
    if (k!=3 or not isinstance(h,dict) or set(h)!={'size','timeout','sha256'} or type(h['size']) is not int or not 0<h['size']<=SCRIPT_MAX
            or type(h['timeout']) is not int or not 30<=h['timeout']<=43200 or not isinstance(h['sha256'],str) or not re.fullmatch('[0-9a-f]{64}',h['sha256'])):
        raise ValueError('Invalid script header')
    body=b''
    while len(body)<h['size']:
        k,part=read_frame(f)
        if k!=0 or len(body)+len(part)>h['size']: raise ValueError('Invalid script body')
        body+=part
    if hashlib.sha256(body).hexdigest()!=h['sha256']: raise ValueError('Script checksum mismatch')
    return body,h['timeout']
def script_execute(body,limit,send,stopped):
    """Run BODY as root; SEND(bytes) gets the output. Returns (state, exit code)."""
    import signal,tempfile,threading
    d=BASE/'scripts'; d.mkdir(mode=0o700,exist_ok=True)
    fd,path=tempfile.mkstemp(dir=d,prefix='.hx-script-')
    try:
        with os.fdopen(fd,'wb') as f: f.write(body)
        env={'PATH':SCRIPT_PATH,'HOME':SCRIPT_HOME,'USER':'root','LOGNAME':'root','SHELL':'/bin/bash','LANG':'en_US.UTF-8','LC_ALL':'en_US.UTF-8','TMPDIR':'/tmp'}
        p=subprocess.Popen(['/bin/bash',path],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,cwd=SCRIPT_HOME,env=env,start_new_session=True,close_fds=True)
        def pump():
            while True:
                b=os.read(p.stdout.fileno(),16384)
                if not b: break
                try: send(b)
                except OSError: pass
        t=threading.Thread(target=pump,daemon=True); t.start()
        end=time.monotonic()+limit; why=None
        while p.poll() is None:
            if stopped.is_set(): why='cancelled'
            elif time.monotonic()>end: why='timeout'
            if why:
                for sig,wait in ((signal.SIGTERM,5),(signal.SIGKILL,5)):
                    try: os.killpg(p.pid,sig)
                    except ProcessLookupError: break
                    try: p.wait(wait); break
                    except subprocess.TimeoutExpired: continue
                break
            time.sleep(0.2)
        p.wait(); t.join(5)
        try: os.killpg(p.pid,signal.SIGKILL)   # anything the script left running in its session
        except (ProcessLookupError,PermissionError): pass
        return (why or 'done'),(None if why else p.returncode)
    finally:
        os.unlink(path)
def script_session(token):
    import threading
    if not re.fullmatch('[0-9a-f]{32}',token): raise ValueError('Invalid token')
    if (BASE/'scripts.disabled').exists(): raise RuntimeError('Scripts disabled on this Mac')
    slot=script_slot()
    try:
        e=endpoints()[0]
        p=subprocess.Popen(ssh_args(BASE/'id_ed25519',e),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,close_fds=True)
        lock=threading.Lock(); stopped=threading.Event()
        def send(b,kind=0):
            with lock:
                for i in range(0,max(len(b),1),60000): p.stdin.write(frame(kind,b[i:i+60000]))
                p.stdin.flush()
        try:
            p.stdin.write(json.dumps(dict(mode='shell_attach',host=HOST,kind='macos',token=token,agent_version=VERSION)).encode()+b'\n'); p.stdin.flush()
            body,limit=script_receive(p.stdout)
            def watch():
                try:
                    while read_frame(p.stdout)[0]!=2: pass
                except Exception: pass
                stopped.set()
            threading.Thread(target=watch,daemon=True).start()
            print('Script session',token[:8],'started',file=sys.stderr,flush=True)
            state,code=script_execute(body,limit,send,stopped)
            msg={'timeout':'Stopped after the time limit','cancelled':'Stopped'}.get(state,'')
            send(json.dumps(dict(state=state,code=code,message=msg)).encode(),4)
            print('Script session',token[:8],state,code,file=sys.stderr,flush=True)
        except Exception as ex:
            try: send(json.dumps(dict(state='error',code=None,message=text(str(ex),200))).encode(),4)
            except Exception: pass
            raise
        finally:
            try: p.stdin.close()
            except OSError: pass
            try: p.wait(15)
            except subprocess.TimeoutExpired: p.kill()
    finally:
        slot.close()
def script_open(action):
    m=re.fullmatch(SCRIPT_OPEN_RE,action)
    if not m: raise ValueError('Invalid script ticket')
    if (BASE/'scripts.disabled').exists(): raise RuntimeError('Scripts disabled on this Mac')
    spawn('script',m[1])
    return {'script':'started','identity':'root'}

# ---------------------------------------------------------------------------------------------- dispatch
def command_action(action,r):
    if action.startswith('script_open:'): return script_open(action)
    if action=='patch_inventory': return patch_inventory()
    if action=='patch_status': return patch_status()
    if action.startswith('patch_install:'): return patch_install(action)
    if action.startswith('patch_reboot:'): return patch_reboot(action)
    if action.startswith('process_stop:'): return stop_process(action)
    if action.startswith('service_'): return service_action(action)
    if action=='service_inventory': return service_inventory()
    if action=='process_inventory': return process_inventory()
    if action=='services': return services_summary()
    if action=='time_health': return time_health()
    if action=='agent_status': return component_status()
    if action=='agent_logs': return agent_logs()
    if action=='heartbeat_now': return kickstart('app.hxrmm.agent.heartbeat')
    if action=='patch_scan': return dict(kickstart('app.hxrmm.agent.patch'),scan='requested',completion='Request accepted, not a completed scan')
    if action=='force_update': return {'request':'deferred until command lock released'}
    if action=='diagnostics':
        if not 0<=time.time()-r.get('sampled',0)<=240: raise ValueError('Heartbeat cache stale')
        return {k:r.get(k) for k in ('sampled','cpu','memory','uptime','disks','network','checks')}
    raise ValueError('Unsupported action')
def newer_release(v):
    return isinstance(v,str) and bool(re.fullmatch(r'(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})',v)) and tuple(map(int,v.split('.')))>tuple(map(int,VERSION.split('.')))
def handle_tls(response):
    # The server's current certificate for the HTTPS update channel, sent over the authenticated SSH channel when it
    # is not publicly trusted ('' once it is). update.py trusts it next to the public CAs.
    import hashlib,ssl
    t=response.get('tls')
    if not isinstance(t,dict) or not isinstance(t.get('pem'),str) or not isinstance(t.get('sha256'),str): return
    if t['pem']:
        der=ssl.PEM_cert_to_DER_cert(t['pem'])
        if len(der)>16384 or hashlib.sha256(der).hexdigest().upper()!=t['sha256']: raise ValueError('Certificate hint invalid')
    new={'pem':t['pem'],'sha256':t['sha256']}; path=BASE/'tls.json'
    try:
        if json.loads(path.read_text())==new: return
    except (OSError,ValueError): pass
    atomic_data(path,new)
def handle_servers(response):
    s=response.get('servers')
    if not isinstance(s,list) or not 1<=len(s)<=6: return
    new={'servers':[]}
    for e in s:
        if not isinstance(e,dict) or not endpoint_ok(e.get('host'),e.get('port')): raise ValueError('Server list invalid')
        new['servers'].append({'host':e['host'],'port':e['port']})
    try:
        if json.loads(SERVERS.read_text())==new: return
    except (OSError,ValueError): pass
    atomic_data(SERVERS,new)
NEXT_UPDATE_SIGNAL=0.0
def command_cycle(key,expected):
    global NEXT_UPDATE_SIGNAL
    import fcntl,hashlib
    if pathlib.Path(__file__).resolve()!=BASE/'agent.py' or (BASE/'commands.disabled').exists(): return
    with (BASE/'command.lock').open('a+b') as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: return
        pending=BASE/'command-result.json'; seen=BASE/'command-seen'; seen.mkdir(mode=0o700,exist_ok=True)
        if pending.exists():
            if command_transport(key,json.loads(pending.read_text())).get('ok') is not True: raise RuntimeError('Prior result not acknowledged')
            pending.unlink()
        now=time.time()
        for p in seen.iterdir():
            if p.is_file() and not p.is_symlink() and now-p.stat().st_mtime>86400: p.unlink()
        watch=time.monotonic()>=NEXT_UPDATE_SIGNAL and not (BASE/'updates.disabled').exists()
        response=command_transport(key,{'mode':'command_wait','agent_version':VERSION,'software_capable':False,'script_capable':not (BASE/'scripts.disabled').exists(),'watch_updates':watch})
        env=response.get('job')
        try: handle_tls(response)
        except Exception as e: print('Command channel: certificate hint',type(e).__name__,file=sys.stderr,flush=True)
        try: handle_servers(response)
        except Exception as e: print('Command channel: server list',type(e).__name__,file=sys.stderr,flush=True)
        if env is None:
            if response.get('release_watch') is True and newer_release(response.get('update_available')) and watch:
                NEXT_UPDATE_SIGNAL=time.monotonic()+20
                safe(lambda:kickstart('app.hxrmm.agent.update'))
            return
        jid=response.get('id')
        if not isinstance(jid,str) or not re.fullmatch('[0-9a-f]{32}',jid): raise ValueError('Invalid delivery ID')
        stage='verify'; accepted=False
        try:
            j=verify_command(env,time.time())
            if j['id']!=jid: raise ValueError('Delivery ID mismatch')
            stage='update_lock'
            with (BASE/'update.lock').open('a+b') as update:
                fcntl.flock(update,fcntl.LOCK_SH|fcntl.LOCK_NB)
                if (BASE/'commands.disabled').exists() or hashlib.sha256((BASE/'agent.py').read_bytes()).digest()!=expected: raise RuntimeError('Agent changed or commands disabled')
                stage='receipt'; receipt=seen/jid
                with receipt.open('x') as f: f.write(str(time.time())); f.flush(); os.fsync(f.fileno())
                stage='accept'
                if command_transport(key,{'mode':'command_accept','id':jid}).get('ok') is not True: raise RuntimeError('Acceptance rejected')
                accepted=True; stage='execute'
                r=safe(lambda:json.loads((BASE/'command-heartbeat.json').read_text()),{}) if j['action']=='diagnostics' else {}
                result={'mode':'command_result','id':jid,'state':'completed','data':command_action(j['action'],r or {})}
            if j['action']=='force_update': result['data']=kickstart('app.hxrmm.agent.update')
        except FileExistsError: raise   # an earlier delivery may have run; never overwrite its outcome
        except Exception as e:
            result={'mode':'command_result','id':jid,'state':'failed','data':{'stage':stage,'error':type(e).__name__,'message':text(str(e),200),'execution_started':accepted}}
        if len(json.dumps(result['data'],ensure_ascii=True,allow_nan=False,sort_keys=True))>32000:
            result={'mode':'command_result','id':jid,'state':'failed','data':{'stage':'result_size','error':'Result too large','execution_started':accepted}}
        atomic_data(pending,result)
        if command_transport(key,result).get('ok') is True: pending.unlink()
        else: raise RuntimeError('Result not acknowledged')
def command_worker():
    import hashlib
    if pathlib.Path(__file__).resolve()!=BASE/'agent.py': return
    expected=hashlib.sha256((BASE/'agent.py').read_bytes()).digest(); key=BASE/'id_ed25519'
    # Exit when the agent file changes (a signed update): launchd starts the new one.
    while hashlib.sha256((BASE/'agent.py').read_bytes()).digest()==expected:
        if (BASE/'commands.disabled').exists(): time.sleep(5); continue
        try: command_cycle(key,expected)
        except Exception as e: print('Command channel:',type(e).__name__,file=sys.stderr,flush=True); time.sleep(3)
        time.sleep(.2)
def command_plist(python):
    return plistlib.dumps({'Label':COMMAND_LABEL,'ProgramArguments':[python,'-E','-s',str(BASE/'agent.py'),'command'],'KeepAlive':True,'RunAtLoad':True,
                           'ThrottleInterval':5,'Umask':63,'ProcessType':'Background','StandardErrorPath':'/var/log/hxagent.log'})
def ensure_command_worker(r):
    """Keep the heartbeat for diagnostics, and install and load the command LaunchDaemon once (agents updated from 1.4)."""
    if pathlib.Path(__file__).resolve()!=BASE/'agent.py': return
    atomic_data(BASE/'command-heartbeat.json',{k:r.get(k) for k in ('sampled','cpu','memory','uptime','disks','network','checks')})
    want=command_plist(os.path.realpath(sys.executable))
    if not COMMAND_PLIST.exists():
        tmp=COMMAND_PLIST.with_name('.'+COMMAND_PLIST.name+'.tmp'); tmp.write_bytes(want); os.chmod(tmp,0o644); os.chown(tmp,0,0); os.replace(tmp,COMMAND_PLIST)
    elif COMMAND_PLIST.read_bytes()!=want:
        raise RuntimeError('Existing command LaunchDaemon differs; not overwritten')
    if launchctl('print','system/'+COMMAND_LABEL,timeout=5).returncode!=0:
        p=launchctl('bootstrap','system',str(COMMAND_PLIST),timeout=20)
        if p.returncode!=0: raise RuntimeError('launchd did not load the command channel')


def legacy_plist(raw):
    """A HyperX RMM 1.x LaunchDaemon (com.hyperx.agent.*) as its app.hxrmm.agent.* replacement."""
    d=plistlib.loads(raw)
    d['Label']=d['Label'].replace('com.hyperx.agent.','app.hxrmm.agent.')
    d['ProgramArguments']=[a.replace('/opt/hyperx-agent/','/opt/hxagent/') for a in d.get('ProgramArguments',[])]
    if 'StandardErrorPath' in d: d['StandardErrorPath']='/var/log/hxagent.log'
    return plistlib.dumps(d)
def labels_migrate(folder='/Library/LaunchDaemons'):
    """Move the 1.x LaunchDaemons to their new labels. The heartbeat's own job goes last: booting it out ends this run."""
    if pathlib.Path(__file__).resolve()!=BASE/'agent.py' or BASE!=pathlib.Path('/opt/hxagent'): return
    old_command=pathlib.Path(folder,'com.hyperx.agent.command.plist')
    if old_command.exists():   # ensure_command_worker writes the new one on the next heartbeat
        launchctl('bootout','system/com.hyperx.agent.command',timeout=20); old_command.unlink()
    for job in ('patch','update','heartbeat'):
        old=pathlib.Path(folder,'com.hyperx.agent.%s.plist'%job); new=pathlib.Path(folder,'app.hxrmm.agent.%s.plist'%job)
        if not old.exists(): continue
        if not new.exists():
            tmp=new.with_name('.'+new.name+'.tmp'); tmp.write_bytes(legacy_plist(old.read_bytes())); os.chmod(tmp,0o644); os.chown(tmp,0,0); os.replace(tmp,new)
        if launchctl('print','system/app.hxrmm.agent.'+job,timeout=5).returncode!=0:
            if launchctl('bootstrap','system',str(new),timeout=20).returncode!=0: raise RuntimeError('launchd did not load '+new.name)
        old.unlink(); launchctl('bootout','system/com.hyperx.agent.'+job,timeout=20)

def main(mode):
    os.umask(0o077)
    key=ensure()
    if mode=='heartbeat':
        r=heartbeat()
    elif mode=='patch':
        r=patch()
    else: raise SystemExit('Usage: agent.py heartbeat|patch|command')
    r.update(host=HOST,kind='macos',sampled=time.time()); send(key,r)
    if mode=='heartbeat':
        (BASE/'heartbeat.ok').write_text(str(int(r['sampled'])))
        try: labels_migrate()   # HX RMM 2.0; ends this run when it moves the heartbeat's own LaunchDaemon
        except Exception as e: print('LaunchDaemons not moved:',type(e).__name__,str(e)[:120],file=sys.stderr)
        try: ensure_command_worker(r)
        except Exception as e: print('Command channel setup failed:',type(e).__name__,str(e)[:120],file=sys.stderr)
        try: posture_send(key)
        except Exception as e: print('Posture not sent:',type(e).__name__,file=sys.stderr)
    if mode=='patch':
        try:
            inv=inventory(); inv.update(host=HOST,kind='macos',sampled=time.time()); send(key,inv)
        except Exception as e: print('Inventory not sent:',type(e).__name__,file=sys.stderr)
        if not r.get('ok'): sys.exit(1)

if __name__=='__main__':
    mode=sys.argv[1] if len(sys.argv)>1 else 'heartbeat'
    if mode in ('command','script','patchinstall'): os.umask(0o077)
    if mode=='command' and len(sys.argv)==2: command_worker(); sys.exit(0)
    if mode=='script' and len(sys.argv)==3: script_session(sys.argv[2]); sys.exit(0)
    if mode=='patchinstall' and len(sys.argv)==3: patch_install_run(sys.argv[2]); sys.exit(0)
    main(mode)
