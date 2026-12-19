#!/usr/bin/env python3
"""HX Command: authenticated, fixed-action dispatch. Never executes operator shell input."""
from contextlib import contextmanager
import base64, hashlib, hmac, http.server, ipaddress, json, os, pathlib, pwd, re, secrets, socket, socketserver, sqlite3, struct, subprocess, sys, threading, time, urllib.parse
ROOT=pathlib.Path('/var/lib/hxrmm/command'); APP=pathlib.Path(__file__).resolve().parent
from identity_session import identity as ops_identity, read_only as ops_read_only
import hxrbac # HX RMM ROLES 1.0.0
import hxsettings as HXS
import hxtunnel  # HX CLOUDFLARE TUNNEL 1.0
import hxaudit  # HX RMM AUDIT 1.0.0
import hxclients  # HX CLIENTS 1.0
RELEASE_SECRET=pathlib.Path('/etc/hxrmm/agent-release'); AUTH=pathlib.Path('/etc/hxrmm/update-center/auth.json'); ENABLED=ROOT/'enabled'; KEY=ROOT/'command.key'
REG=pathlib.Path('/var/lib/hxsentinel/.ssh/authorized_keys'); MARK=HXS.UPDATE_INHIBIT
FLEET=pathlib.Path('/var/lib/hxrmm/ops/agent-fleet.json'); SOCKET='/run/hxrmm-command/agent.sock'
HOST=HXS.OPS_HOST; PREFIX='/updates/command/'; PROXY=HXS.PROXY; BIND=HXS.BIND; PORT=8447
NETS=HXS.ADMIN_NETWORKS
CF=('CF-Connecting-IP','CF-Connecting-IPv6','CF-Ray','CF-Visitor','CF-Worker','True-Client-IP','CF-Access-Jwt-Assertion')
ACTIONS={'diagnostics':'Collect system diagnostics','services':'Collect service status','patch_scan':'Request existing patch scan','service_inventory':'List services','process_inventory':'List processes','time_health':'Time synchronization health','agent_status':'Agent component and updater status','agent_logs':'Agent task history / status','force_update':'Request signed agent update','heartbeat_now':'Request fresh heartbeat','service_start':'Start approved service','service_stop':'Stop approved service','service_restart':'Restart approved service','process_stop':'Stop approved Linux or macOS process'}
ID=re.compile(r'[0-9a-f]{32}\Z'); NAME=re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
LOCK=threading.RLock(); WAKE=threading.Condition(LOCK); CHANNELS={}; WAITERS={}; SESS={}; FAIL=[]
RELEASE=pathlib.Path('/var/lib/hxrmm/agent-release/current/release.json')
VERSION_RE=re.compile(r'(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\Z')
HINTS={}; CHANNEL_VERSIONS={}; SERVICE_POLICY=pathlib.Path("/etc/hxrmm/command/service-policy.json")
SERVICE_NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,95}\Z")
PROCESS_POLICY=pathlib.Path("/etc/hxrmm/command/process-policy.json")
PROCESS_NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}\Z")
PROCESS_WIRE=re.compile(r"process_stop:([1-9][0-9]{0,9}):([a-f0-9]{64}):([A-Za-z0-9][A-Za-z0-9_.-]{0,79})\Z")
SERVICE_ACTIONS={"service_start","service_stop","service_restart"}
BULK_ACTIONS={"diagnostics","services","service_inventory","process_inventory","time_health","agent_status","agent_logs","patch_scan","heartbeat_now","force_update"}
AGENT_SLOTS=2000+128   # protocol.MAX_AGENTS plus room
WAIT_SECONDS=40; READY_VERSION="2.0.2"; READY_VERSIONS=("1.0.0","1.1.0","1.2.0","1.3.0","1.4.0","1.5.0","1.6.0","1.7.0","1.8.0","1.9.0","1.9.1","2.0.0","2.0.1",READY_VERSION) # agents stay usable in the minutes before they update
class Error(Exception):pass
def need(x,m):
    if not x:raise Error(m)
def read(p):return json.loads(p.read_text())
def private(peer,h):
    if hxtunnel.edge_client(peer,h,PROXY,HOST):return True   # through Cloudflare Access (hxtunnel checks its token)
    try:return peer==PROXY and h.get('Host')==HOST and not any(h.get(k) for k in CF) and all(any(ipaddress.ip_address(h.get(k,'')) in n for n in NETS) for k in ('X-HX-Client','X-HX-Transport'))
    except ValueError:return False
# HX private console workstation restriction v1
ADMIN_CONFIG=pathlib.Path('/etc/hxrmm/update-center/private-console.json')
def admin_client(peer,headers):
    if hxtunnel.edge_client(peer,headers,PROXY,HOST):return True
    try:
        if not private(peer,headers):return False
        allowed=read(ADMIN_CONFIG)['admin_ipv4']
        if not isinstance(allowed,list) or not 1<=len(allowed)<=8:return False
        ips=tuple(ipaddress.IPv4Network(a, strict=True) for a in allowed)
        # A real-IP rewrite (e.g. tunnel or forwarded header) must not confer authorization.
        client=str(ipaddress.IPv4Address(headers.get('X-HX-Client','')))
        transport=str(ipaddress.IPv4Address(headers.get('X-HX-Transport','')))
        return client==transport and any(ipaddress.IPv4Address(client) in n for n in ips)
    except (OSError,ValueError,KeyError,TypeError):return False

def registered():
    # Strict parser shared with the existing forced-command registry.
    sys.path.insert(0,'/opt/hxrmm/ops/sentinel') if '/opt/hxrmm/ops/sentinel' not in sys.path else None
    import protocol
    return protocol.enrolled()
@contextmanager
def db():
    c=sqlite3.connect(ROOT/'jobs.sqlite3',timeout=5,isolation_level=None);c.row_factory=sqlite3.Row
    try:yield c
    finally:c.close()
def setup():
    with db() as c:
        c.execute('CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,host TEXT,kind TEXT,action TEXT,created REAL,expires REAL,actor TEXT,state TEXT,issued REAL,finished REAL,result TEXT)')
        # HX RMM SCALE 1.0: the queue is read by state and by device; without these every poll scanned the whole table.
        c.execute('CREATE INDEX IF NOT EXISTS jobs_state ON jobs(state)')
        c.execute('CREATE INDEX IF NOT EXISTS jobs_device ON jobs(host,kind,state,created)')
# HX RMM SCALE 1.0: every agent keeps a command channel open (wait_job). Marking expired and lost jobs runs at most once a
# second, and the waiters share one read of which devices have queued jobs (QUEUE), so the cost no longer grows with
# the number of agents times the number of jobs.
CLEANED=[-1e9]; QUEUE={'at':-1e9,'hosts':frozenset()}
def clean(c,now):
    if 0<=time.monotonic()-CLEANED[0]<1:return
    CLEANED[0]=time.monotonic()
    c.execute("UPDATE jobs SET state='expired',finished=? WHERE state='queued' AND expires<=?",(now,now))
    c.execute("UPDATE jobs SET state='unknown',finished=? WHERE state IN ('dispatched','running') AND issued<?",(now,now-120))
def windows_msi(cur=None):
    """HX MASS DEPLOYMENT 1.0: the Windows agent MSI that the current agent release carries (release.py builds it), or None."""
    try:
        d=json.loads(((cur or RELEASE.parent)/'release.json').read_text()).get('windows_msi')
        if not isinstance(d,dict) or not re.fullmatch(r'[0-9a-f]{64}',str(d.get('sha256'))) or not isinstance(d.get('size'),int):return None
        return {k:d.get(k) for k in ('file','version','product_code','upgrade_code','size','sha256')}
    except (OSError,ValueError,AttributeError):return None
def available():
    return ENABLED.is_file() and not MARK.exists()
def fleet():
    f=read(FLEET);need(f.get('collection_ok') is True and 0<=time.time()-f['sampled']<=60,'Fleet snapshot unavailable or stale'); r=registered()
    return [dict(name=a['name'],kind=a['kind'],version=a.get('reported_version'),online=a.get('online') is True,target=a.get('target_version'),update_status=a.get('status'),last_seen=a.get('last_seen'),hints=HINTS.get((a['name'],a['kind']),{}),approved_services=approved_services(a['name'],a['kind']),approved_processes=approved_processes(a['name'],a['kind']),channel=channel_ready(a['name'],a['kind']),waiting=bool(WAITERS.get((a['name'],a['kind']))),ready=a.get('online') is True and a.get('reported_version') in READY_VERSIONS and r.get(a['name'])==a['kind'] and channel_ready(a['name'],a['kind']) and CHANNEL_VERSIONS.get((a['name'],a['kind']))==a.get('reported_version')) for a in f['agents'] if a['name'] in r]
def channel_ready(host,kind):
    with LOCK:return time.monotonic()-CHANNELS.get((host,kind),-1e9)<55
def approved_services(host,kind):
    # Default deny. Never offer cluster, directory, backup, mirror or central management service changes.
    if HXS.protected(host):return []
    try:
        policy=read(SERVICE_POLICY);names=policy.get(host,[])
        if not isinstance(names,list):return []
        return sorted(set(n for n in names if service_allowed(n,kind)))[:40]
    except (OSError,ValueError,TypeError,AttributeError):return []
def service_allowed(name,kind):
    if not isinstance(name,str) or not SERVICE_NAME.fullmatch(name):return False
    if kind=='linux' and not name.endswith('.service'):return False
    if kind=='macos' and re.search(r'(?i)(?:^com\.apple\.|launchd|loginwindow|windowserver|mdm|xprotect|softwareupdate|syspolicy|trustd|tccd)',name):return False  # HX MACOS MANAGEMENT 1.0: launchd labels, never Apple's own
    return not re.search(r'(?i)(?:ssh|hyperx|hxagent|hxcommand|network|systemd|dbus|polkit|firewall|ufw|nft|corosync|pve|watchdog|docker|containerd|w32time|ntds|dns|netlogon|kdc|dfsr|lanman|eventlog|schedule|rpc|winrm|termservice|certsvc|defend|security|backup|crypt|lsass|samss|winlogon|mpssvc|bitlocker)',name)
def approved_processes(host,kind):
    if kind not in ('linux','macos') or HXS.protected(host):return []
    try:
        names=read(PROCESS_POLICY).get(host,[])
        return sorted(set(n for n in names if isinstance(n,str) and PROCESS_NAME.fullmatch(n) and service_allowed(n,'windows') and not re.search(r'(?i)(?:init|bash|sh$|python|perl|ruby|node|java|sudo|login|cron|apt|dpkg|qemu|kvm|rsync)',n)))[:40] if isinstance(names,list) else []
    except (OSError,ValueError,TypeError,AttributeError):return []
def mutation_allowed(host,kind,action):
    if kind=='linux' and action.startswith(('shell_open:','script_open:')):return bool(linux_agent.WIRE.fullmatch(action)) and linux_agent.allowed(host)  # HX LINUX AGENT CHANNEL 1.0
    if action.startswith('shell_open:'):return kind=='windows' and bool(windows_shell.WIRE.fullmatch(action)) and windows_shell.allowed(host)
    if action.startswith('desktop_open:'):return kind=='windows' and bool(windows_desktop.WIRE.fullmatch(action)) and windows_desktop.allowed(host)
    if action.startswith('script_open:'):return kind=='macos' and bool(macos_scripts.WIRE.fullmatch(action)) and macos_scripts.allowed(host)  # HX MACOS MANAGEMENT 1.0
    if action.startswith(('patch_install:','patch_reboot:')):return patch_center.allowed(host,kind,action)  # HX PATCH CENTER 1.0.0
    if action.startswith(('sw_install:','sw_remove:','sw_status:')):return software.allowed(host,kind,action)  # HX SOFTWARE 1.0
    if action.startswith('pve_'):return node_maintenance.allowed(host,kind,action)  # HX NODE MAINTENANCE 1.0.0
    if action.startswith('consent_ask:'):return kind in ('linux','windows') and bool(CONSENT_WIRE.fullmatch(action))  # HX REMOTE EXTRAS 1.0.0; Windows: HX HELP 1.0.0
    if action.startswith('wake_on_lan:'):return bool(hxwake.WIRE.fullmatch(action)) and hxwake.enabled()
    if action.startswith('net_scan:'):return network_discovery.allowed(host,kind,action)  # HX NETWORK DISCOVERY 1.0
    if action.startswith('relay_on:') or action=='relay_off':return high_availability.allowed(host,kind,action)  # HX HIGH AVAILABILITY 1.0
    if action.startswith('av_'):return antivirus.allowed(host,kind,action)  # HX ANTIVIRUS 1.0
    if ':' not in action:return True
    if action.startswith('process_stop:'):
        m=PROCESS_WIRE.fullmatch(action)
        return bool(m and int(m[1])>1 and m[3] in approved_processes(host,kind))
    return action.split(':',1)[1] in approved_services(host,kind)
def create_many(hosts,action,confirm,actor,service=None,process=None):
    need(isinstance(hosts,list) and 1<=len(hosts)<=25 and all(isinstance(h,str) and NAME.fullmatch(h) for h in hosts) and len(set(hosts))==len(hosts),'Invalid target selection')
    need(isinstance(action,str) and action in ACTIONS,'Invalid action');need(confirm is True,'Confirm selected action')
    need(len(hosts)==1 or action in BULK_ACTIONS,'Service changes require a single target')
    with LOCK,db() as c:
        need(available(),'Command execution disabled or maintenance/update active');agents={a['name']:a for a in fleet() if a['ready']}
        now=time.time();clean(c,now);need(c.execute('SELECT count(*) FROM jobs').fetchone()[0]+len(hosts)<=5000,'Command archive full')
        c.execute('BEGIN IMMEDIATE')
        try:
            rows=[]
            for host in hosts:
                a=agents.get(host);need(a,'Target agent not ready (needs 1.4.6 or later, command channel online): '+host)
                need(not c.execute("SELECT 1 FROM jobs WHERE host=? AND state IN ('queued','dispatched','running','unknown')",(host,)).fetchone(),'Target has active or uncertain job: '+host)
                wire=action
                if action in SERVICE_ACTIONS:
                    need(service in a['approved_services'],'Service not approved for this endpoint');wire=action+':'+service
                elif action=='process_stop':
                    need(isinstance(process,dict) and set(process)=={'pid','identity','executable'},'Select an observed process')
                    need(type(process['pid']) is int and isinstance(process['identity'],str) and isinstance(process['executable'],str),'Invalid process identity')
                    wire=f"process_stop:{process['pid']}:{process['identity']}:{process['executable']}"
                    need(mutation_allowed(host,a['kind'],wire),'Process not approved for this endpoint')
                    # Only accept a row from a fresh successful inventory of this host.
                    prior=c.execute("SELECT result FROM jobs WHERE host=? AND kind=? AND action='process_inventory' AND state='completed' AND finished>? ORDER BY finished DESC LIMIT 1",(host,a['kind'],now-120)).fetchone()
                    need(prior and any(all(row.get(k)==v for k,v in process.items()) for row in json.loads(prior['result']).get('processes',[])),'Refresh the process inventory first')
                elif service not in (None,''):raise Error('Unexpected service parameter')
                j=secrets.token_hex(16);rows.append((j,host,a['kind'],wire,now,now+300,actor,'queued',None,None,None))
            c.executemany('INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?)',rows);c.execute('COMMIT')
        except Exception:c.execute('ROLLBACK');raise
        wake_waiters();return [r[0] for r in rows]
def create(host,action,confirm,actor):return create_many([host],action,confirm,actor)[0]
def envelope(j,now):
    raw=json.dumps(dict(schema='hx-command-v1',id=j['id'],host=j['host'],kind=j['kind'],action=j['action'],issued=int(now),expires=int(min(j['expires'],now+120))),separators=(',',':')).encode()
    sig=subprocess.run(['/usr/bin/openssl','dgst','-sha256','-sign',str(KEY)],input=raw,capture_output=True,check=True,timeout=5).stdout
    need(len(sig)==384,'Signing key invalid');return {k:base64.b64encode(v).decode() for k,v in [('manifest',raw),('signature',sig)]}
def poll(host,kind):
    with LOCK,db() as c:
        now=time.time();clean(c,now)
        if not available() or registered().get(host)!=kind:return {'job':None}
        row=c.execute("SELECT * FROM jobs WHERE host=? AND kind=? AND state='queued' AND expires>? ORDER BY created LIMIT 1",(host,kind,now)).fetchone()
        if not row:return {'job':None}
        if not mutation_allowed(host,kind,row['action']):
            c.execute("UPDATE jobs SET state='canceled',finished=? WHERE id=?",(now,row['id']));return {'job':None}
        # Claim before returning. A lost response becomes unknown; never redeliver.
        env=envelope(row,now);c.execute("UPDATE jobs SET state='dispatched',issued=? WHERE id=?",(now,row['id']));return {'job':env,'id':row['id']}
# HX WINDOWS AGENT SHELL 2.4.0
# The browser never reaches an agent directly. The broker asks for a shell over a local socket;
# Command issues a signed, single-use shell_open ticket to that Windows agent; the agent connects
# back over its enrolled SSH identity and Command hands that stream's descriptor to the broker.
# HX WINDOWS AGENT DESKTOP 2.5.0: the same relay also carries agent remote desktop streams (desktop_open tickets).
import windows_shell, windows_desktop
import macos_scripts  # HX MACOS MANAGEMENT 1.0: Script Library streams from Mac agents (script_open tickets)
import linux_agent  # HX LINUX AGENT CHANNEL 1.0: terminal and script streams from Linux agents, without SSH logins
import patch_center  # HX PATCH CENTER 1.0.0
import api_access  # HX API ACCESS 1.0.0: API tokens, approval requests, webhooks
import node_maintenance  # HX NODE MAINTENANCE 1.0.0
import integrations  # HX INTEGRATIONS 1.0.0
import approvals  # HX RMM PUSH 1.0.0: Approvals page (Patch Center and any other source that registers)
import network_discovery  # HX NETWORK DISCOVERY 1.0
import high_availability, hxha  # HX HIGH AVAILABILITY 1.0: fallback servers, agent relays, warm standby status
import software  # HX SOFTWARE 1.0: software inventory changes, package library, deployments and app policies
import file_backup  # HX FILE BACKUP 1.0: endpoint file backup to S3 or Proxmox Backup Server, restore from the device page
import antivirus  # HX ANTIVIRUS 1.0: HX Anti-Virus page and response actions (scan, quarantine, isolate)
SHELL_DIR=pathlib.Path('/run/hxrmm-command/shell'); SHELL_SOCKET=str(SHELL_DIR/'shell.sock'); BROKER_KEY=pathlib.Path('/var/lib/hxrmm/remote/id_ed25519')
SHELL_PENDING={}; SHELL_CAPS={}; DESKTOP_CAPS={}; SCRIPT_CAPS={}; SOFTWARE_CAPS={}; AV_CAPS={}; HANDED=set(); SHELL_WAIT=60
def shell_request(conn,broker_uid):
    token=None
    try:
        conn.settimeout(10);pid,uid,gid=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12));need(uid==broker_uid,'Wrong peer')
        raw=b''
        while not raw.endswith(b'\n'):
            b=conn.recv(4096);need(b and len(raw)+len(b)<=4096,'Invalid request');raw+=b
        d=json.loads(raw)
        if isinstance(d,dict) and d.get('op')=='consent':consent_request(conn,d);return  # HX REMOTE EXTRAS 1.0.0
        need(isinstance(d,dict) and set(d)=={'op','host','actor'} and d['op'] in ('open','desktop','script'),'Invalid request')
        host=d['host'];actor=d['actor'];need(isinstance(host,str) and NAME.fullmatch(host),'Invalid host');need(isinstance(actor,str) and 0<len(actor)<=64 and actor.isprintable(),'Invalid operator')
        if d['op']=='script':mac_script_request(conn,host,actor);return  # HX MACOS MANAGEMENT 1.0 (and Linux agents)
        if d['op']=='open' and registered().get(host)=='linux':linux_shell_request(conn,host,actor);return  # HX LINUX AGENT CHANNEL 1.0
        ident=(host,'windows');desk=d['op']=='desktop';policy=windows_desktop if desk else windows_shell;wire=('desktop_open:' if desk else 'shell_open:')
        with LOCK,db() as c:
            now=time.time();clean(c,now)
            need(available(),'Command execution disabled or maintenance/update active')
            need(registered().get(host)=='windows','Not an enrolled Windows agent')
            need(policy.allowed(host),('Remote desktop' if desk else 'Windows shell')+' not enabled for this host on '+HXS.SERVER_NAME)
            need(channel_ready(host,'windows'),'Agent command channel not connected')
            need(policy.agent_version_ok(CHANNEL_VERSIONS.get(ident)),'Agent 1.0.0 or later required')
            need(desk or SHELL_CAPS.get(ident) is True,'Agent reports no ConPTY support (needs Windows 10 1809 / Server 2019 or later) or shell disabled on endpoint')
            need(not desk or DESKTOP_CAPS.get(ident) is True,'Agent reports no remote desktop support (needs 64-bit Windows 8 / Server 2012 or later) or remote desktop disabled on endpoint')
            need(sum(1 for p in SHELL_PENDING.values() if p['host']==host)<2,'Shell request already pending')
            need(c.execute('SELECT count(*) FROM jobs').fetchone()[0]<5000,'Command archive full')
            token=secrets.token_hex(16);j=secrets.token_hex(16)
            c.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?)',(j,host,'windows',wire+token,now,now+45,actor+(' via Remote desktop' if desk else ' via Remote shell'),'queued',None,None,None))
            SHELL_PENDING[token]={'host':host,'job':j,'action':wire+token,'expires':now+SHELL_WAIT,'conn':conn,'done':threading.Event()}
            wake_waiters();done=SHELL_PENDING[token]['done']
        conn.sendall(json.dumps({'queued':True,'job':j}).encode()+b'\n')
        if done.wait(SHELL_WAIT):return
        with LOCK,db() as c:
            if SHELL_PENDING.pop(token,None) is None:
                done.wait(5);return
            c.execute("UPDATE jobs SET state='expired',finished=? WHERE id=? AND state='queued'",(time.time(),j))
        conn.sendall(json.dumps({'error':'Agent did not connect within '+str(SHELL_WAIT)+' seconds'}).encode()+b'\n')
    except Exception as e:
        if token:
            with LOCK:SHELL_PENDING.pop(token,None)
        try:conn.sendall(json.dumps({'error':str(e)[:200] if isinstance(e,Error) else 'Shell request rejected'}).encode()+b'\n')
        except OSError:pass
    finally:conn.close()
# HX REMOTE EXTRAS 1.0.0: the broker asks a Linux agent to show Allow / Deny to the person at its graphical desktop
# before a remote terminal starts. The answer comes back as the job result; the broker decides from it.
import hxwake
CONSENT_WIRE=re.compile(r'consent_ask:([1-9][0-9]):([01]):([a-z][a-z0-9_.-]{1,31})\Z')
CONSENT_ANSWERS=('allowed','declined','timeout','nobody','unavailable')
def consent_request(conn,d):
    need(set(d)=={'op','host','actor','timeout','recorded'},'Invalid request')
    host,actor,seconds,rec=d['host'],d['actor'],d['timeout'],d['recorded']
    need(isinstance(host,str) and NAME.fullmatch(host),'Invalid host');need(type(seconds) is int and 10<=seconds<=90 and type(rec) is bool,'Invalid request')
    wire=f'consent_ask:{seconds}:{int(rec)}:{actor}' if isinstance(actor,str) else '';need(CONSENT_WIRE.fullmatch(wire),'Invalid operator')
    with LOCK,db() as c:
        now=time.time();clean(c,now)
        need(available(),'Command execution disabled or maintenance/update active')
        kind=registered().get(host);need(kind in ('linux','windows'),'Not an enrolled agent')   # Windows asks through the HX Help app (HX HELP 1.0.0)
        need(channel_ready(host,kind),'Agent command channel not connected')
        need(not c.execute("SELECT 1 FROM jobs WHERE host=? AND state IN ('queued','dispatched','running')",(host,)).fetchone(),'The agent on '+host+' is busy with another job; try again in a minute')
        need(c.execute('SELECT count(*) FROM jobs').fetchone()[0]<5000,'Command archive full')
        j=secrets.token_hex(16);c.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?)',(j,host,kind,wire,now,now+45,actor+(' via Remote terminal' if kind=='linux' else ' via Remote PowerShell')+' (consent prompt)','queued',None,None,None))
        wake_waiters()
    conn.settimeout(seconds+70);deadline=time.monotonic()+seconds+60
    while time.monotonic()<deadline:
        with LOCK,db() as c:row=c.execute('SELECT state,result FROM jobs WHERE id=?',(j,)).fetchone()
        if row['state']=='completed':
            answer=(json.loads(row['result'] or '{}') or {}).get('answer');need(answer in CONSENT_ANSWERS,'Invalid consent answer from the agent')
            conn.sendall(json.dumps({'answer':answer}).encode()+b'\n');return
        need(row['state'] not in ('failed','expired','canceled'),'The agent on '+host+' could not ask for consent; update the agent')
        time.sleep(0.5)
    raise Error('No consent answer from the agent on '+host)
def wake_plan(host):
    """HX REMOTE EXTRAS 1.0.0: can HOST be woken, and through which agent."""
    need(isinstance(host,str) and NAME.fullmatch(host),'Invalid device')
    need(hxwake.enabled(),'Wake-on-LAN is turned off on this server')
    agents=fleet();target=next((a for a in agents if a['name']==host),None);need(target,'Not an enrolled device')
    if target['online']:return {'host':host,'online':True,'possible':False,'reason':host+' is already online'}
    p=hxwake.plan(host,[a for a in agents if a['ready']])
    return dict(p,host=host,online=False,possible='peer' in p)
def wake(host,confirm,actor,client):
    need(confirm is True,'Confirm the wake request')
    with LOCK,db() as c:
        need(available(),'Command execution disabled or maintenance/update active')
        p=wake_plan(host);need(p['possible'],p.get('reason','Cannot wake '+str(host)))
        now=time.time();clean(c,now);peer=p['peer'];wire=hxwake.wire(p['mac'],p['broadcast'])
        need(not c.execute("SELECT 1 FROM jobs WHERE host=? AND state IN ('queued','dispatched','running')",(peer,)).fetchone(),'The agent on '+peer+' is busy with another job; try again in a minute')
        need(c.execute('SELECT count(*) FROM jobs').fetchone()[0]<5000,'Command archive full')
        j=secrets.token_hex(16);c.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?)',(j,peer,p['peer_kind'],wire,now,now+300,actor+' @ '+client+' via Wake-on-LAN for '+host,'queued',None,None,None))
        wake_waiters()
    hxaudit.record('command','device.wake',actor,client,host,'ok',{'peer':peer,'mac':p['mac'],'network':p['network'],'job':j})
    return {'id':j,'host':host,'peer':peer,'network':p['network'],'mac':p['mac']}
def linux_shell_request(conn,host,actor):
    """HX LINUX AGENT CHANNEL 1.0: a signed shell_open ticket for a Linux agent; hand its terminal stream to the broker."""
    return agent_stream_request(conn,host,actor,'linux','shell')
def mac_script_request(conn,host,actor):
    """HX MACOS MANAGEMENT 1.0: a signed script_open ticket for a Mac agent (or, HX LINUX AGENT CHANNEL 1.0, a Linux
    agent); hand its stream to the broker."""
    kind=registered().get(host)
    return agent_stream_request(conn,host,actor,'linux' if kind=='linux' else 'macos','script')
def agent_stream_request(conn,host,actor,kind,what):
    token=None
    try:
        with LOCK,db() as c:
            now=time.time();clean(c,now);ident=(host,kind);mac=kind=='macos'
            need(available(),'Command execution disabled or maintenance/update active')
            need(registered().get(host)==kind,'Not an enrolled macOS agent' if mac else 'Not an enrolled Linux agent')
            if mac:
                need(macos_scripts.allowed(host),'macOS scripts not enabled for this host on '+HXS.SERVER_NAME)
            else:
                need(linux_agent.allowed(host),'Terminal and scripts through the agent are not enabled for this host on '+HXS.SERVER_NAME)
            need(channel_ready(host,kind),'Agent command channel not connected')
            caps=SCRIPT_CAPS if what=='script' else SHELL_CAPS
            need((macos_scripts if mac else linux_agent).agent_version_ok(CHANNEL_VERSIONS.get(ident)) and caps.get(ident) is True,
                 'The agent on this Mac does not take scripts (update it, or scripts are turned off on the Mac)' if mac else
                 'The agent on this device does not take '+('scripts' if what=='script' else 'terminal sessions')+' (update it to 1.9.0, or they are turned off on the device)')
            need(sum(1 for p in SHELL_PENDING.values() if p['host']==host)<2,('Script' if what=='script' else 'Shell')+' request already pending')
            need(c.execute('SELECT count(*) FROM jobs').fetchone()[0]<5000,'Command archive full')
            token=secrets.token_hex(16);j=secrets.token_hex(16);wire=what+'_open:'+token
            c.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?)',(j,host,kind,wire,now,now+45,actor+(' via Script Library' if what=='script' else ' via Remote terminal'),'queued',None,None,None))
            SHELL_PENDING[token]={'host':host,'kind':kind,'job':j,'action':wire,'expires':now+SHELL_WAIT,'conn':conn,'done':threading.Event()}
            wake_waiters();done=SHELL_PENDING[token]['done']
        conn.sendall(json.dumps({'queued':True,'job':j}).encode()+b'\n')
        if done.wait(SHELL_WAIT):return token
        with LOCK,db() as c:
            if SHELL_PENDING.pop(token,None) is None:
                done.wait(5);return token
            c.execute("UPDATE jobs SET state='expired',finished=? WHERE id=? AND state='queued'",(time.time(),j))
        conn.sendall(json.dumps({'error':'Agent did not connect within '+str(SHELL_WAIT)+' seconds'}).encode()+b'\n')
    except Exception as e:
        if token:
            with LOCK:SHELL_PENDING.pop(token,None)
        try:conn.sendall(json.dumps({'error':str(e)[:200] if isinstance(e,Error) else 'Script request rejected'}).encode()+b'\n')
        except OSError:pass
    return token
# The Remote broker cannot see command channels: Macs whose agent is waiting with scripts on are listed in
# SHELL_DIR/macos-scripts.json (host -> last contact), readable by the broker's group only.
MAC_CAPS=SHELL_DIR/'macos-scripts.json'; MAC_SEEN={}; SHELL_GID=None
def mac_caps_publish(host,capable):
    try:
        now=time.time()
        with LOCK:
            prev=MAC_SEEN.get(host)
            if capable:MAC_SEEN[host]=now
            else:MAC_SEEN.pop(host,None)
            if capable and prev and now-prev<15:return
            for h in [h for h,t in MAC_SEEN.items() if now-t>300]:MAC_SEEN.pop(h,None)
            raw=json.dumps({'hosts':{h:int(t) for h,t in sorted(MAC_SEEN.items())}}).encode()
            if SHELL_GID is None or not SHELL_DIR.is_dir():return
            tmp=MAC_CAPS.with_name('.macos-scripts.tmp');tmp.write_bytes(raw);os.chown(tmp,0,SHELL_GID);os.chmod(tmp,0o640);os.replace(tmp,MAC_CAPS)
    except OSError as e:print('macOS script readiness not published:',type(e).__name__,flush=True)
# HX LINUX AGENT CHANNEL 1.0: Linux agents waiting on their command channel with the terminal or scripts on, for the
# broker: SHELL_DIR/linux-agent.json ({"hosts": {host: {"at", "shell", "script"}}}), readable by the broker's group only.
LINUX_CAPS=SHELL_DIR/'linux-agent.json'; LINUX_SEEN={}
def linux_caps_publish(host,shell,script):
    try:
        now=time.time()
        with LOCK:
            prev=LINUX_SEEN.get(host);cur={'at':int(now),'shell':bool(shell),'script':bool(script)}
            if shell or script:LINUX_SEEN[host]=cur
            else:LINUX_SEEN.pop(host,None)
            if prev and (shell or script) and now-prev['at']<15 and (prev['shell'],prev['script'])==(cur['shell'],cur['script']):return
            for h in [h for h,v in LINUX_SEEN.items() if now-v['at']>300]:LINUX_SEEN.pop(h,None)
            raw=json.dumps({'hosts':dict(sorted(LINUX_SEEN.items()))}).encode()
            if SHELL_GID is None or not SHELL_DIR.is_dir():return
            tmp=LINUX_CAPS.with_name('.linux-agent.tmp');tmp.write_bytes(raw);os.chown(tmp,0,SHELL_GID);os.chmod(tmp,0o640);os.replace(tmp,LINUX_CAPS)
    except OSError as e:print('Linux agent channel readiness not published:',type(e).__name__,flush=True)
def attach_policy(kind,action):
    if kind=='linux':return linux_agent if action.startswith(('shell_open:','script_open:')) else None  # HX LINUX AGENT CHANNEL 1.0
    if kind=='macos':return macos_scripts if action.startswith('script_open:') else None
    return windows_desktop if action.startswith('desktop_open:') else windows_shell
def shell_attach(host,kind,r,request):
    need(kind in ('windows','macos','linux') and isinstance(r,dict) and set(r)=={'mode','host','kind','token','agent_version'} and r['host']==host and r['kind']==kind,'Invalid shell attach')
    token=r['token'];need(isinstance(token,str) and windows_shell.TOKEN.fullmatch(token) and ({'macos':macos_scripts,'linux':linux_agent}.get(kind,windows_shell)).agent_version_ok(r['agent_version']),'Invalid shell attach')
    with LOCK,db() as c:
        p=SHELL_PENDING.get(token);policy=attach_policy(kind,p['action']) if p else None
        need(p and p['host']==host and p.get('kind','windows')==kind and policy and time.time()<p['expires'] and policy.allowed(host) and registered().get(host)==kind,'Shell ticket invalid or expired')
        # Only an agent that received and accepted the signed ticket can present its token.
        row=c.execute('SELECT state FROM jobs WHERE id=? AND host=? AND kind=? AND action=?',(p['job'],host,kind,p['action'])).fetchone()
        need(row and row['state'] in ('dispatched','running','completed'),'Shell ticket not delivered')
        SHELL_PENDING.pop(token)
        HANDED.add(request)
    try:socket.send_fds(p['conn'],[b'F'],[request.fileno()])
    finally:p['done'].set()
    return HANDED
class ShellServer(socketserver.ThreadingMixIn,socketserver.UnixStreamServer):
    daemon_threads=True;request_queue_size=16
def start_shell_server():
    global SHELL_GID
    broker_uid=BROKER_KEY.stat().st_uid;broker_gid=pwd.getpwuid(broker_uid).pw_gid;SHELL_GID=broker_gid
    SHELL_DIR.mkdir(mode=0o750,exist_ok=True);os.chown(SHELL_DIR,0,broker_gid);os.chmod(SHELL_DIR,0o750);pathlib.Path(SHELL_SOCKET).unlink(missing_ok=True)
    class H(socketserver.BaseRequestHandler):
        def handle(self):shell_request(self.request,broker_uid)
        def finish(self):pass
    srv=ShellServer(SHELL_SOCKET,H)
    # shell_request closes its own connection; never half-close a descriptor that may be shared.
    srv.shutdown_request=lambda request:None
    os.chown(SHELL_SOCKET,0,broker_gid);os.chmod(SHELL_SOCKET,0o660);threading.Thread(target=srv.serve_forever,daemon=True).start()
def wake_waiters():
    # Call with LOCK held: a job was queued or the channel changed. Waiters read the queue again at once.
    QUEUE['at']=-1e9;WAKE.notify_all()
def queued_devices():
    # Call with LOCK held. (host, kind) of every device with a queued job, read at most once a second for all waiters.
    if not 0<=time.monotonic()-QUEUE['at']<1:
        with db() as c:
            now=time.time();clean(c,now)
            QUEUE['hosts']=frozenset((r[0],r[1]) for r in c.execute("SELECT host,kind FROM jobs WHERE state='queued' AND expires>?",(now,)))
        QUEUE['at']=time.monotonic()
    return QUEUE['hosts']
RELEASE_CACHE={'key':None,'value':None}
def release_manifest():
    # The agent release manifest, read again only when the file changes (every waiter asks every few seconds).
    st=os.stat(RELEASE);key=(st.st_ino,st.st_size,st.st_mtime_ns)
    if RELEASE_CACHE['key']!=key:RELEASE_CACHE.update(value=read(RELEASE),key=key)
    return RELEASE_CACHE['value']
def release_version(value):
    if not isinstance(value,str) or not VERSION_RE.fullmatch(value):return None
    return tuple(map(int,value.split('.')))
def release_hint(kind,current):
    # A hint contains no executable, URL or arguments. The existing updater independently verifies the release.
    try:
        if not release_version(current) or MARK.exists():return None
        m=release_manifest(); versions=m['versions']; target=versions[kind]
        if m.get('schema')!=1 or set(versions)-{'macos'}!={'linux','windows'} or len(set(versions.values()))!=1 or not release_version(target):return None
        if release_version(target)>release_version(current):return target
    except (OSError,ValueError,KeyError,TypeError):pass
    return None
def wait_job(host,kind,current=None,watch=True):
    # A bounded authenticated outbound connection is awakened by the broker.
    deadline=time.monotonic()+WAIT_SECONDS;identity=(host,kind)
    with WAKE:
        if registered().get(host)!=kind:return {'job':None}
        if WAITERS.get(identity):return {'job':None}
        WAITERS[identity]=True
        try:
            while True:
                if registered().get(host)!=kind:return {'job':None}
                CHANNELS[identity]=time.monotonic()
                CHANNEL_VERSIONS[identity]=current if release_version(current) else None
                out=poll(host,kind) if current in READY_VERSIONS and identity in queued_devices() else {'job':None}
                if out.get('job') is not None:return out
                if watch and release_version(current):
                    target=release_hint(kind,current)
                    if target:
                        prev=HINTS.get(identity,{})
                        HINTS[identity]={'target':target,'count':prev.get('count',0)+1 if prev.get('target')==target else 1,'last':time.time()}
                        return {'job':None,'release_watch':True,'update_available':target}
                remaining=deadline-time.monotonic()
                if remaining<=0:return {'job':None,'release_watch':True} if release_version(current) else {'job':None}
                WAKE.wait(min(remaining,3))
        finally:WAITERS.pop(identity,None)
def accept(host,kind,r):
    j=r.get('id');need(isinstance(j,str) and ID.fullmatch(j),'Invalid acceptance')
    with LOCK,db() as c:
        now=time.time();clean(c,now);need(available() and registered().get(host)==kind,'Execution no longer authorized')
        row=c.execute('SELECT action FROM jobs WHERE id=? AND host=? AND kind=?',(j,host,kind)).fetchone()
        if row:need(mutation_allowed(host,kind,row['action']),'Mutation approval revoked')
        need(c.execute("UPDATE jobs SET state='running',issued=? WHERE id=? AND host=? AND kind=? AND state='dispatched' AND expires>?",(now,j,host,kind,now)).rowcount==1,'Job not available for acceptance');return {'ok':True}
def result(host,kind,r):
    j=r.get('id');state=r.get('state');data=r.get('data');need(isinstance(j,str) and ID.fullmatch(j) and state in ('completed','failed') and isinstance(data,dict),'Invalid result')
    raw=json.dumps(data,ensure_ascii=True,allow_nan=False,sort_keys=True);need(len(raw)<=32768,'Result exceeds limit')
    with LOCK,db() as c:
        need(registered().get(host)==kind,'Revoked agent');row=c.execute('SELECT * FROM jobs WHERE id=? AND host=? AND kind=?',(j,host,kind)).fetchone();need(row,'Wrong job identity')
        if row['state'] in ('completed','failed'):
            need(row['state']==state and row['result']==raw,'Conflicting duplicate result');return {'ok':True}
        need(row['state'] in ('dispatched','running','unknown','acknowledged'),'Job not dispatched');c.execute('UPDATE jobs SET state=?,finished=?,result=? WHERE id=?',(state,time.time(),raw,j))
        if row['actor'].startswith(patch_center.ACTOR):patch_center.kick()  # follow Patch Center's own jobs right away
        if row['actor'].startswith(software.ACTOR+' · '):software.KICK.set()  # HX SOFTWARE 1.0: and the Software page's
        if row['action'].startswith('net_scan:'):  # HX NETWORK DISCOVERY 1.0: keep the hosts the scan found
            try:network_discovery.finished(row,state,data)
            except Exception as e:print('Network scan not recorded:',type(e).__name__,flush=True)
        if row['action'].startswith('av_'):  # HX ANTIVIRUS 1.0: a line in the detection's or device's history
            try:antivirus.finished(row,state,data)
            except Exception as e:print('Anti-Virus result not recorded:',type(e).__name__,flush=True)
        if row['action'].startswith('relay_on:') or row['action']=='relay_off':  # HX HIGH AVAILABILITY 1.0
            try:high_availability.finished(row,state,data)
            except Exception as e:print('Relay state not recorded:',type(e).__name__,flush=True)
        return {'ok':True}
def acknowledge(j,confirm):
    need(isinstance(j,str) and ID.fullmatch(j) and confirm=='INSPECTED','Invalid acknowledgement')
    with LOCK,db() as c:
        clean(c,time.time());need(c.execute("UPDATE jobs SET state='acknowledged' WHERE id=? AND state='unknown'",(j,)).rowcount==1,'Job is not uncertain')
def maintenance_summary():
    # Observational only: these are admission conditions, not a distributed maintenance lock.
    with LOCK,db() as c:
        clean(c,time.time())
        counts={k:0 for k in ('queued','dispatched','running','unknown')}
        for row in c.execute("SELECT state,count(*) AS n FROM jobs WHERE state IN ('queued','dispatched','running','unknown') GROUP BY state"):
            counts[row['state']]=row['n']
        return {'update_interlock':MARK.exists(),'command_enabled':ENABLED.is_file(),'jobs':counts,'advisory_only':True}
def listing():
    with LOCK,db() as c:
        clean(c,time.time());rows=[dict(x) for x in c.execute('SELECT * FROM jobs ORDER BY created DESC LIMIT 100')]
        for r in rows:r['result']=json.loads(r['result']) if r['result'] else None
        return rows
def tls_hint():
    # Pinned certificate while the URL's certificate is not publicly trusted; '' means use normal validation only.
    try:
        import hxtls
        r=hxtls.load()
        return {'pem':r['pem'] if r else '','sha256':r['sha256'] if r else ''}
    except Exception:return None
def servers_hint(host):
    # The ordered addresses this agent may use. Older agents ignore it; None leaves an agent's list as it is.
    try:return hxha.servers_for(host)
    except Exception:return None
class Agent(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        try:
            pid,uid,gid=struct.unpack('3i',self.request.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12));need(uid==pwd.getpwnam('hxsentinel').pw_uid,'Wrong peer')
            raw=self.rfile.readline(65537);need(len(raw)<=65536 and raw.endswith(b'\n'),'Invalid request');d=json.loads(raw);host=d['host'];kind=d['kind'];r=d['request'];need(isinstance(host,str) and NAME.fullmatch(host) and kind in ('linux','windows','macos'),'Invalid identity')
            if r.get('mode')=='shell_attach':out=shell_attach(host,kind,r,self.request)
            elif r.get('mode')=='command_poll':out={'job':None} # legacy agents only submit previous results
            elif r.get('mode')=='command_wait':
                if kind=='windows':SHELL_CAPS[(host,kind)]=r.get('shell_capable') is True;DESKTOP_CAPS[(host,kind)]=r.get('desktop_capable') is True
                if kind=='macos':SCRIPT_CAPS[(host,kind)]=r.get('script_capable') is True;mac_caps_publish(host,SCRIPT_CAPS[(host,kind)])  # HX MACOS MANAGEMENT 1.0
                if kind=='linux':  # HX LINUX AGENT CHANNEL 1.0: what this agent takes, for the broker
                    SHELL_CAPS[(host,kind)]=r.get('shell_capable') is True;SCRIPT_CAPS[(host,kind)]=r.get('script_capable') is True
                    linux_caps_publish(host,SHELL_CAPS[(host,kind)],SCRIPT_CAPS[(host,kind)])
                SOFTWARE_CAPS[(host,kind)]=r.get('software_capable') is True  # HX SOFTWARE 1.0: the agent takes sw_* tickets
                AV_CAPS[(host,kind)]=r.get('av_capable') is True  # HX ANTIVIRUS 1.0: the agent takes av_* tickets
                out=wait_job(host,kind,r.get('agent_version'),r.get('watch_updates',True) is True)
                out['tls']=tls_hint()  # the HX RMM URL's certificate, delivered over the authenticated SSH channel
                out['servers']=servers_hint(host)  # HX HIGH AVAILABILITY 1.0: site relay, primary, fallback servers
            elif r.get('mode')=='remote_trust':
                import remote_trust
                sys.path.insert(0,'/opt/hxrmm/ops/sentinel') if '/opt/hxrmm/ops/sentinel' not in sys.path else None
                import protocol
                out=remote_trust.handle(host,kind,r,protocol.registry()[1])
            elif r.get('mode')=='command_accept':out=accept(host,kind,r)
            elif r.get('mode')=='command_result':out=result(host,kind,r)
            else:raise Error('Invalid operation')
        except Exception:out={'error':'Command request rejected'}
        if out is not HANDED:self.wfile.write(json.dumps(out,allow_nan=False).encode()+b'\n')
class AgentServer(socketserver.ThreadingMixIn,socketserver.UnixStreamServer):
    # HX RMM SCALE 1.0: one slot per agent waiting on its command channel, plus room for results and polls. With 64 slots,
    # every agent beyond 64 was refused and logged in again over SSH every few seconds.
    daemon_threads=True;slots=threading.BoundedSemaphore(AGENT_SLOTS);request_queue_size=256
    def process_request(self,*args):
        if not self.slots.acquire(False):self.shutdown_request(args[0]);return
        try:super().process_request(*args)
        except Exception:self.slots.release();raise
    def process_request_thread(self,*args):
        try:super().process_request_thread(*args)
        finally:self.slots.release()
    def shutdown_request(self,request):
        # A shell stream handed to the broker must not be half-closed here.
        with LOCK:handed=request in HANDED;HANDED.discard(request)
        if handed:request.close()
        else:super().shutdown_request(request)
# HX CLIENTS 1.0: what a role limited to clients may use here (answers are filtered to its clients' devices). Node
# maintenance, integrations, API access, network discovery, enrollment and compliance endpoints are whole-server pages.
CLIENT_ROUTES=(PREFIX,PREFIX+'app.js',PREFIX+'style.css',PREFIX+'patches/*',PREFIX+'approvals/*',PREFIX+'software/*',PREFIX+'api/status',PREFIX+'api/run',
               PREFIX+'api/bulk',PREFIX+'api/ack',PREFIX+'api/wake',PREFIX+'file-backup/*',PREFIX+'av/*')
class Web(http.server.BaseHTTPRequestHandler):
    hx_view=None
    def setup(self):super().setup();self.connection.settimeout(12)
    def log_message(self,*args):pass
    def reply(self,status,obj,mime='application/json'):
        if self.hx_view is not None and not self.hx_view.all and not isinstance(obj,bytes):obj=hxclients.restrict(obj,self.hx_view)  # HX CLIENTS 1.0
        raw=obj if isinstance(obj,bytes) else json.dumps(obj,allow_nan=False).encode();self.send_response(status);self.send_header('Content-Type',mime);self.send_header('Content-Length',str(len(raw)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Referrer-Policy','no-referrer');self.send_header('X-Frame-Options','SAMEORIGIN');self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; object-src 'none'");self.end_headers();self.wfile.write(raw)
    def data(self,limit=8192):
        need(not self.headers.get('Transfer-Encoding') and self.headers.get('Content-Type')=='application/json','Expected JSON');n=int(self.headers.get('Content-Length','0'));need(0<n<=limit,'Invalid request length');raw=self.rfile.read(n);need(len(raw)==n,'Incomplete body');d=json.loads(raw);need(isinstance(d,dict),'Expected object');self.hx_body=d;return d
    def send_response(self,code,message=None):self.hx_status=code;super().send_response(code,message)
    def do_GET(self):self.route(False)
    def do_POST(self):
        self.hx_body=self.hx_status=None
        try:self.route(True)
        finally:
            if admin_client(self.client_address[0],self.headers):hxaudit.web_request('command',self,ops_identity(self.headers),PREFIX) # HX RMM AUDIT 1.0.0
    def route(self,post):
        if not admin_client(self.client_address[0],self.headers):self.reply(403,{'error':'Private administrator workstation required'});return
        actor=ops_identity(self.headers)
        if not actor:self.reply(401,{'error':'Sign in to HX RMM'});return
        # HX RMM PUSH 1.0.0: an approval decision is checked by its source (the permission it needs) after a step-up.
        if post and urllib.parse.urlsplit(self.path).path not in (PREFIX+'approvals/api/decide',PREFIX+'approvals/api/decide_many'): # HX RMM ROLES 1.0.0: the role's permissions, device scope and four-eyes approval decide every change
            refusal=hxrbac.gate(actor,'command',urllib.parse.urlsplit(self.path).path,hxrbac.peek_json(self),client=self.headers.get('X-HX-Client',''))
            if refusal:self.reply(refusal.status,refusal.json());return
        p=urllib.parse.urlsplit(self.path).path
        self.hx_view=hxclients.view(actor,self.headers)  # HX CLIENTS 1.0
        if self.hx_view.denied(p,CLIENT_ROUTES):self.hx_view=None;self.reply(403,{'error':'Not available to a role limited to clients'});return
        try:
            if not post and p in (PREFIX,PREFIX+'app.js',PREFIX+'style.css'):
                f,m={PREFIX:('index.html','text/html; charset=utf-8'),PREFIX+'app.js':('app.js','application/javascript'),PREFIX+'style.css':('style.css','text/css')}[p];self.reply(200,(APP/f).read_bytes(),m);return
            if p.startswith(PREFIX+'patches/'):patch_center.web(self,post,p,actor);return  # HX PATCH CENTER 1.0.0
            if p.startswith(PREFIX+'software/'):software.web(self,post,p,actor);return  # HX SOFTWARE 1.0
            if p.startswith(PREFIX+'approvals/'):approvals.web(self,post,p,actor,PREFIX,HOST);return  # HX RMM PUSH 1.0.0: Approvals page
            if p.startswith(PREFIX+'maintenance/'):node_maintenance.web(self,post,p,actor);return  # HX NODE MAINTENANCE 1.0.0
            if p.startswith(PREFIX+'api-access/'):api_access.web(self,post,p,actor);return  # HX API ACCESS 1.0.0
            if p.startswith(PREFIX+'network/'):network_discovery.web(self,post,p,actor,sys.modules[__name__]);return  # HX NETWORK DISCOVERY 1.0
            if p.startswith(PREFIX+'ha/'):high_availability.web(self,post,p,actor,sys.modules[__name__]);return  # HX HIGH AVAILABILITY 1.0
            if p.startswith(PREFIX+'av/'):antivirus.web(self,post,p,actor,sys.modules[__name__]);return  # HX ANTIVIRUS 1.0
            if p.startswith(PREFIX+'file-backup/'):file_backup.web(self,post,p,actor,sys.modules[__name__]);return  # HX FILE BACKUP 1.0
            if p.startswith(PREFIX+'integrations/'):integrations.web(self,post,p,actor,sys.modules[__name__],patch_center.broker_call,patch_center.in_use,patch_center.log_event);return  # HX INTEGRATIONS 1.0.0
            need(self.headers.get('X-HX-Command')=='1','Request guard missing')
            if post:need(self.headers.get('Origin')=='https://'+HOST,'Invalid origin')
            if not post and p==PREFIX+'api/status':
                try:agents=fleet();ready=available();fleet_error=None
                except Exception:agents=[];ready=False;fleet_error='Fleet status unavailable; command history retained'
                self.reply(200,{'enabled':ENABLED.exists(),'available':ready,'actions':ACTIONS,'agents':agents,'jobs':listing(),'bulk_actions':sorted(BULK_ACTIONS),'fleet_error':fleet_error,'maintenance':maintenance_summary()});return
            if post and p==PREFIX+'api/enable':
                d=self.data();need(d.get('confirm')=='PRIVATE ONLY','Verify external block before enabling');ENABLED.touch(mode=0o600);self.reply(200,{'ok':True});return
            if post and p==PREFIX+'api/disable':
                self.data()
                with LOCK,db() as c:
                    ENABLED.unlink(missing_ok=True);c.execute("UPDATE jobs SET state='canceled',finished=? WHERE state='queued'",(time.time(),));wake_waiters()
                self.reply(200,{'ok':True});return
            if not post and p==PREFIX+'api/enrollment':
                self.reply(200,{'enabled':(RELEASE_SECRET/'deployment.enabled').is_file(),'windows_msi':windows_msi()});return
            if post and p==PREFIX+'api/enrollment/msi':
                # HX MASS DEPLOYMENT 1.0: the Windows agent MSI. It carries the enrollment key, so it is a signed-in,
                # audited POST that needs the Settings permission, and only while enrollment is on.
                self.data();need((RELEASE_SECRET/'deployment.enabled').is_file(),'Turn on agent enrollment first');cur=RELEASE.parent.resolve();info=windows_msi(cur)
                need(info,'No Windows MSI in the current agent release. Install the wixl package, then run: sudo hxagent-release refresh-installers')
                raw=(cur/(info['file'] if info.get('file') in ('HX-Agent.msi','HyperX-Agent.msi') else 'HX-Agent.msi')).read_bytes();need(len(raw)==info['size'] and hashlib.sha256(raw).hexdigest()==info['sha256'],'The MSI does not match the release; publish agents again')
                self.send_response(200);self.send_header('Content-Type','application/x-msi');self.send_header('Content-Disposition','attachment; filename="HX-Agent.msi"');self.send_header('Content-Length',str(len(raw)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.end_headers();self.wfile.write(raw);return
            if post and p in (PREFIX+'api/enrollment/enable',PREFIX+'api/enrollment/disable'):
                # Agent enrollment downloads (/deploy/...). Enabling first checks the proxy route like the CLI does.
                self.data();on=p.endswith('/enable')
                if on and (RELEASE_SECRET/'deployment.enabled').is_file():self.reply(200,{'enabled':True});return
                r=subprocess.run(['/usr/bin/python3','/opt/hxrmm/agent-release/release.py']+(['enable-deployment','--confirm-private'] if on else ['disable-deployment']),capture_output=True,text=True,timeout=120)
                if r.returncode:raise Error(('Enrollment could not be turned on: ' if on else 'Enrollment could not be turned off: ')+((r.stderr or r.stdout).strip().splitlines() or ['unknown error'])[-1][:240])
                self.reply(200,{'enabled':(RELEASE_SECRET/'deployment.enabled').is_file()});return
            if p==PREFIX+'api/compliance/endpoints':
                # Extra TLS endpoints for the compliance page (the collector also watches every NPM certificate).
                import hxcompliance
                if post:
                    d=self.data()
                    try:items=hxcompliance.save(d.get('endpoints'))
                    except ValueError as e:raise Error(str(e))
                else:
                    try:items=hxcompliance.load()
                    except ValueError:items=[]
                self.reply(200,{'endpoints':items});return
            if p==PREFIX+'api/wake':  # HX REMOTE EXTRAS 1.0.0: Wake-on-LAN through a peer agent
                if post:d=self.data();self.reply(200,wake(d.get('host'),d.get('confirm'),actor['user'],self.headers['X-HX-Client']))
                else:self.reply(200,wake_plan(urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get('host',[''])[0]))
                return
            if post and p==PREFIX+'api/run':
                d=self.data();self.reply(200,{'id':create(d.get('host'),d.get('action'),d.get('confirm'),actor['user']+' @ '+self.headers['X-HX-Client'])});return
            if post and p==PREFIX+'api/bulk':
                d=self.data();self.reply(200,{'ids':create_many(d.get('hosts'),d.get('action'),d.get('confirm'),actor['user']+' @ '+self.headers['X-HX-Client'],d.get('service'),d.get('process'))});return
            if post and p==PREFIX+'api/ack':
                d=self.data();acknowledge(d.get('id'),d.get('confirm'));self.reply(200,{'ok':True});return
            self.reply(404,{'error':'Unknown route'})
        except (Error,ValueError,KeyError,TypeError) as e:self.reply(400,{'error':str(e)[:300]})
        except Exception:self.reply(503,{'error':'Command service unavailable; inspect journal'})
class Server(http.server.ThreadingHTTPServer):
    daemon_threads=True;slots=threading.BoundedSemaphore(12)
    def process_request(self,*args):
        if not self.slots.acquire(False):self.shutdown_request(args[0]);return
        try:super().process_request(*args)
        except Exception:self.slots.release();raise
    def process_request_thread(self,*args):
        try:super().process_request_thread(*args)
        finally:self.slots.release()
def main():
    os.umask(0o077);setup();pathlib.Path(SOCKET).unlink(missing_ok=True)
    with AgentServer(SOCKET,Agent) as agent:
        os.chown(SOCKET,0,pwd.getpwnam('hxsentinel').pw_gid);os.chmod(SOCKET,0o660);threading.Thread(target=agent.serve_forever,daemon=True).start();start_shell_server();patch_center.start(sys.modules[__name__]);file_backup.start(sys.modules[__name__]);software.start(sys.modules[__name__]);network_discovery.start(sys.modules[__name__]);antivirus.start(sys.modules[__name__]);approvals.register('patch','Patch Center',*approvals.patch_provider(patch_center));approvals.register('requests','Four-eyes requests',*approvals.four_eyes_provider());approvals.register('api','REST API requests',*approvals.api_provider());approvals.start_notifier();node_maintenance.start(sys.modules[__name__]);api_access.start(sys.modules[__name__],patch_center);integrations.ups_integration.start(sys.modules[__name__],patch_center.broker_call,patch_center.log_event);integrations.start_enterprise(sys.modules[__name__],patch_center.log_event);Server((BIND,PORT),Web).serve_forever()
if __name__=='__main__':main()
