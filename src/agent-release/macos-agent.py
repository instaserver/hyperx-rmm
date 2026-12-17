#!/usr/bin/env python3
# HyperX RMM macOS agent: heartbeat, security posture, software inventory and macOS update scan. Read only: it never
# installs updates, changes a setting or runs anything the server sends (macOS has no command channel yet).
# Reports go over the same pinned SSH transport as the Linux agent (hxsentinel, forced command, Ed25519 identity).
import json, os, pathlib, plistlib, re, socket, subprocess, sys, time
BASE=pathlib.Path('/opt/hyperx-agent'); VERSION='1.3.0'
ENV={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','LC_ALL':'C','LANG':'C'}
POSTURE_EVERY=3600
def run(args,timeout=10): return subprocess.check_output(args,text=True,timeout=timeout,env=ENV,stderr=subprocess.DEVNULL).strip()
def safe(fn,default=None):
    try: return fn()
    except Exception: return default
def host_name():
    # LocalHostName is the Bonjour name: letters, digits and dashes only, as HyperX host names must be.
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
def ssh_call(key,data,connect=10,timeout=40):
    lst=endpoints(); err=None
    for e in lst[:4]:
        args=['/usr/bin/ssh','-F','/dev/null','-T','-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(BASE/'known_hosts'),'-o','GlobalKnownHostsFile=/dev/null','-o','HostKeyAlias=__HX_SERVER__','-o','ConnectTimeout=%d'%connect,'-o','ClearAllForwardings=yes','-i',str(key),'-p',str(e[1]),'hxsentinel@'+e[0]]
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
        r.update(ok=True,pending=len(items),items=items[:300],reboot=False)
    except Exception:
        print('softwareupdate scan unsuccessful',file=sys.stderr)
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

def main(mode):
    os.umask(0o077)
    key=ensure()
    if mode=='heartbeat':
        r=heartbeat()
    elif mode=='patch':
        r=patch()
    else: raise SystemExit('Usage: agent.py heartbeat|patch')
    r.update(host=HOST,kind='macos',sampled=time.time()); send(key,r)
    if mode=='heartbeat':
        (BASE/'heartbeat.ok').write_text(str(int(r['sampled'])))
        try: posture_send(key)
        except Exception as e: print('Posture not sent:',type(e).__name__,file=sys.stderr)
    if mode=='patch':
        try:
            inv=inventory(); inv.update(host=HOST,kind='macos',sampled=time.time()); send(key,inv)
        except Exception as e: print('Inventory not sent:',type(e).__name__,file=sys.stderr)
        if not r.get('ok'): sys.exit(1)

if __name__=='__main__':
    main(sys.argv[1] if len(sys.argv)>1 else 'heartbeat')
