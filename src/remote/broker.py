#!/usr/bin/env python3
"""Native Ops SSH gateway. Only standard SSH to enrolled Linux hostnames."""
import asyncio, socket, errno, fcntl, hashlib, hmac, ipaddress, json, logging, math, os, pathlib, pty, re, secrets, signal, struct, subprocess, termios, time
from aiohttp import web, WSMsgType
from windows_policy import profile as windows_profile, account as windows_account
from windows_password import route as password_route
# HX WINDOWS AGENT SHELL 2.4.0
import windows_shell
# HX WINDOWS AGENT DESKTOP 2.5.0
import windows_desktop
# HX MACOS MANAGEMENT 1.0: Script Library runs on Macs through the agent (script_open tickets)
import macos_scripts
import linux_agent  # HX LINUX AGENT CHANNEL 1.0
# HX OPS SECURITY 3.1.0
import session_audit
import hxaudit # HX RMM AUDIT 1.0.0
import hxrbac # HX RMM ROLES 1.0.0
import hxclients # HX CLIENTS 1.0
# HX SCRIPT LIBRARY 1.0.0
import script_library
import device_tools # HX DEVICE TOOLS 1.0.0: files, services, processes, event logs, registry and tasks without a session
import endpoint_security # HX ENDPOINT SECURITY 1.0.0: antivirus actions and disk encryption recovery keys
import certificates # HX SSL AUTOMATION 1.0.0: Certificate Management (issue, renew, install, discover, scan)
import local_admin # HX LOCAL ADMIN PASSWORDS 1.0.0: local administrator password rotation (LAPS-style)
# HX REMOTE EXTRAS 1.0.0: opt-in recording, end-user consent
import session_policy, session_record
import hxrecshare # HX SESSION RECORDINGS 1.0: keep for audits, share with a client's portal
# HX REMOTE WINDOWS 2.3.0
# HX REMOTE WINDOWS 2.2.2
from identity_session import identity as ops_identity, token as ops_token, read_only as ops_read_only
import hxsettings as HXS
import hxtunnel  # HX CLOUDFLARE TUNNEL 1.0
P=pathlib.Path('/etc/hyperx-rmm/remote'); HOME=pathlib.Path('/var/lib/hyperx-rmm/remote'); APP=pathlib.Path(__file__).resolve().parent
FLEET=pathlib.Path('/var/lib/hyperx-rmm/ops/agent-fleet.json')
HOST=HXS.OPS_HOST; ORIGIN=HXS.OPS_URL; PREFIX='/updates/remote/'; PROXY=HXS.PROXY; PORT=8448; BIND=HXS.BIND
# HX CLIENTS 1.0: Script Library pages and sessions a role limited to clients may use (sessions only to its own devices).
CLIENT_SCRIPT_OPS=('state','runs','run','script','output','run/cancel','versions','version','starter/script')
def client_denied(view,path,query):
 if not view.limited:return False
 sub=path[len(PREFIX):] if path.startswith(PREFIX) else None
 if sub is None:return True
 if sub.startswith('scripts/api/'):ok=sub[len('scripts/api/'):] in CLIENT_SCRIPT_OPS
 elif sub.startswith('tools/api/'):ok=True # HX DEVICE TOOLS 1.0.0: hxrbac.gate checks the device of every request against the role's clients
 elif sub.startswith('security/api/'):ok=True # HX ENDPOINT SECURITY 1.0.0: the gate checks each device; keys/list leaves out the others
 elif sub.startswith('laps/api/'):ok=True # HX LOCAL ADMIN PASSWORDS 1.0.0: the gate checks each device; list leaves out the others
 else:ok=sub in ('','status','ws','desktop/ws') or ('/' not in sub and sub.rsplit('.',1)[-1] in ('html','js','css'))
 host=query.get('host')
 return not ok or bool(host) and not view.sees(host)
ADMIN=P/'private-console.json'
NAME=re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z'); CF=('CF-Connecting-IP','CF-Connecting-IPv6','CF-Ray','CF-Visitor','CF-Worker','True-Client-IP','CF-Access-Jwt-Assertion')
LOG=logging.getLogger('hyperx-remote'); SESSION_TTL=8*3600; IDLE=20*60; MAX_CONNECTIONS=4

def read(p,limit=2*1024*1024):
 with p.open('rb') as f:b=f.read(limit+1)
 if len(b)>limit:raise ValueError('file too large')
 return json.loads(b)
def private(peer,h):
 if hxtunnel.edge_client(peer,h,PROXY,HOST) and h.get('X-Forwarded-Proto')=='https':return True   # HX CLOUDFLARE TUNNEL 1.0
 try:
  ips=read(ADMIN)['admin_ipv4']; a=str(ipaddress.IPv4Address(h.get('X-HX-Client',''))); b=str(ipaddress.IPv4Address(h.get('X-HX-Transport','')))
  return peer==PROXY and h.get('Host')==HOST and h.get('X-Forwarded-Proto')=='https' and not any(h.get(x) for x in CF) and isinstance(ips,list) and 1<=len(ips)<=8 and a==b and any(ipaddress.IPv4Address(a) in ipaddress.IPv4Network(x, strict=True) for x in ips) and HXS.admin_network(a)
 except (OSError,ValueError,KeyError,TypeError):return False

def eligible(host,data,now,kind="linux"):
 if not isinstance(host,str) or not NAME.fullmatch(host) or data.get('collection_ok') is not True:return False
 t=data.get('sampled'); limit=data.get('heartbeat_seconds',180)
 if type(t) not in (int,float) or not math.isfinite(t) or not 0<=now-t<=90 or type(limit) not in (int,float) or not 1<=limit<=300:return False
 rows=data.get('agents');
 if not isinstance(rows,list) or len(rows)>500:return False
 match=[x for x in rows if isinstance(x,dict) and x.get('name')==host]
 if len(match)!=1:return False
 r=match[0]; t=r.get('last_seen')
 return r.get('kind')==kind and r.get('enrolled') is True and r.get('online') is True and type(t) in (int,float) and math.isfinite(t) and 0<=now-t<=limit

def target(host):
 if not NAME.fullmatch(host):raise ValueError('invalid host')
 return HXS.host_address(host)
def trust_ready(host,now):
 try:
  if not NAME.fullmatch(host) or read(P/'trust-policy.json').get('enabled') is not True:return False
  d=read(P/'managed'/(host+'.json'),4096)
  return d.get('status')=='ready' and type(d.get('ready_until')) is int and now+5<d['ready_until'] and now-d.get('reported',0)<600 and (P/'managed'/(host+'.known_hosts')).is_file()
 except (OSError,ValueError,TypeError,AttributeError):return False
def connection(host,now):
 # Only enrolled, fresh devices qualify; platform comes from the registry, not the browser.
 try:
  data=read(FLEET)
  if eligible(host,data,now):
   if trust_ready(host,now):return ('linux',None)
   # HX LINUX AGENT CHANNEL 1.0: no SSH login to the device (sshd refuses root, or no trust lease): through its agent.
   return ('linux-agent',None) if linux_agent_ready(host,data,'shell',now) else None
  if eligible(host,data,now,'windows'):
   if agent_shell_ready(host,data):return ('windows-agent',None)
   return ('windows',windows_profile(host,P,HOME))
 except (OSError,ValueError,TypeError,AttributeError,KeyError):pass
 return None

SHELL_SOCKET='/run/hyperx-command/shell/shell.sock'
class AgentShellError(Exception):pass
def agent_shell_ready(host,data):
 """Windows agent PowerShell: explicit root policy plus a reporting agent >= 1.4.9."""
 if not windows_shell.allowed(host):return False
 rows=[x for x in data.get('agents',[]) if isinstance(x,dict) and x.get('name')==host and x.get('kind')=='windows']
 return len(rows)==1 and windows_shell.agent_version_ok(rows[0].get('reported_version'))
def request_agent_shell(host,actor,op='open'):
 """Ask Command for a signed shell ticket; receive the agent's authenticated stream as a passed descriptor."""
 s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
 try:
  s.settimeout(80);s.connect(SHELL_SOCKET);s.sendall(json.dumps({'op':op,'host':host,'actor':actor}).encode()+b'\n');buf=b''
  while True:
   data,fds,_,_=socket.recv_fds(s,4096,1)
   if fds:
    for extra in fds[1:]:os.close(extra)
    return socket.socket(fileno=fds[0])
   if not data:raise AgentShellError('Agent did not connect; check that the agent is online and on 1.4.9')
   buf+=data
   if len(buf)>8192:raise AgentShellError('Invalid Command response')
   while b'\n' in buf:
    line,buf=buf.split(b'\n',1);obj=json.loads(line)
    if 'error' in obj:raise AgentShellError(str(obj['error'])[:200])
 except socket.timeout:raise AgentShellError('Timed out waiting for the agent')
 except (OSError,ValueError) as e:
  if isinstance(e,AgentShellError):raise
  raise AgentShellError('Command shell relay unavailable')
 finally:s.close()
MAC_CAPS=pathlib.Path('/run/hyperx-command/shell/macos-scripts.json')
def mac_script_ready(host,data,now=None):
 """macOS agent scripts (HX MACOS MANAGEMENT 1.0): explicit root policy, and Command saw this Mac's agent waiting on its
 command channel with scripts on within the last two minutes. Command checks both again when it issues the ticket."""
 if not macos_scripts.allowed(host):return False
 rows=[x for x in data.get('agents',[]) if isinstance(x,dict) and x.get('name')==host and x.get('kind')=='macos']
 if len(rows)!=1 or not macos_scripts.agent_version_ok(rows[0].get('reported_version')):return False
 try:t=read(MAC_CAPS,65536)['hosts'].get(host)
 except (OSError,ValueError,KeyError,TypeError,AttributeError):return False
 return type(t) is int and 0<=(time.time() if now is None else now)-t<=120
LINUX_CAPS=pathlib.Path('/run/hyperx-command/shell/linux-agent.json')
def linux_agent_ready(host,data,what='shell',now=None):
 """Linux agent channel (HX LINUX AGENT CHANNEL 1.0): explicit root policy, agent 1.9.0 or later, and Command saw this
 device's agent waiting on its command channel with the terminal (or scripts) on within the last two minutes. Command
 checks all of it again when it issues the ticket."""
 if not linux_agent.allowed(host):return False
 rows=[x for x in data.get('agents',[]) if isinstance(x,dict) and x.get('name')==host and x.get('kind')=='linux']
 if len(rows)!=1 or not linux_agent.agent_version_ok(rows[0].get('reported_version')):return False
 try:v=read(LINUX_CAPS,262144)['hosts'].get(host)
 except (OSError,ValueError,KeyError,TypeError,AttributeError):return False
 return isinstance(v,dict) and v.get(what) is True and type(v.get('at')) is int and 0<=(time.time() if now is None else now)-v['at']<=120
def same_route(a,b):
 """A Linux session keeps going while the device stays reachable, whichever way (SSH trust or agent) is ready now."""
 return a==b or (bool(a) and bool(b) and {a[0],b[0]}=={'linux','linux-agent'})
def request_mac_script(host,actor):
 """A signed script_open ticket for a Mac; returns the agent's authenticated stream (see script_library.MacSession)."""
 return request_agent_shell(host,actor,'script')
def request_consent(host,actor,consent,recorded):
 """HX REMOTE EXTRAS 1.0.0: ask the Linux agent to show Allow / Deny to the person signed in at the graphical desktop.
 Returns the agent's answer: allowed, declined, timeout, nobody or unavailable (no dialog tool on the device)."""
 s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
 try:
  s.settimeout(consent['timeout']+75);s.connect(SHELL_SOCKET)
  s.sendall(json.dumps({'op':'consent','host':host,'actor':actor,'timeout':consent['timeout'],'recorded':bool(recorded)}).encode()+b'\n')
  raw=b''
  while not raw.endswith(b'\n'):
   b=s.recv(4096)
   if not b or len(raw)+len(b)>8192:raise AgentShellError('Invalid Command response')
   raw+=b
  obj=json.loads(raw)
  if 'error' in obj:raise AgentShellError(str(obj['error'])[:200])
  if obj.get('answer') not in CONSENT_TEXT:raise AgentShellError('The agent could not ask for consent')
  return obj['answer']
 except socket.timeout:raise AgentShellError('Timed out waiting for the consent answer')
 except (OSError,ValueError) as e:
  if isinstance(e,AgentShellError):raise
  raise AgentShellError('Command relay unavailable')
 finally:s.close()
CONSENT_TEXT={'allowed':'Allowed by the signed-in user','declined':'The signed-in user declined the session','timeout':'Nobody answered the consent prompt in time','nobody':'Nobody is signed in to answer the consent prompt','unavailable':'The device cannot show a consent prompt (install zenity or kdialog)','nobody-allowed':'Nobody signed in; started without a prompt (policy allows unattended sessions)','nobody-refused':'Nobody is signed in to allow the session, and the policy refuses unattended sessions'}
CONSENT_WINDOWS_UNAVAILABLE='The HyperX Help app is not running for the person signed in on this device, so it cannot ask them (turn the app on under Help requests > Settings)'
def consent_allows(answer,consent):
 """Allowed, or nobody there to ask (also no dialog tool) while the policy allows unattended sessions."""
 return answer in ('allowed','nobody-allowed') or (answer in ('nobody','unavailable') and consent['unattended']=='allow')
def frame(kind,payload=b''):return struct.pack('>BH',kind,len(payload))+payload
DESKTOP_TYPES=(1,2,3,4,5,6,7,8,9); DESKTOP_MAX=8*1024*1024

# HX WINDOWS AGENT FILES 2.6.0: file transfer and clipboard sync inside an open agent desktop session.
# Agent -> browser: 6 remote clipboard (UTF-8), 7 file event (JSON), 8 download data; broker -> browser: 16 features (JSON).
# Browser -> agent: JSON t=c|ls|up|ux|dl|dx|da and binary upload chunks [1][id u16][data], validated here.
class FeatureOff(Exception):pass
XFER_CHUNK=60000; XFER_MAX=4*1024**3; CLIP_CHUNK=12000; XFER_OPEN=8
BAD_NAME=re.compile(r'[\x00-\x1f<>:"/\\|?*]')
def desktop_features(host):
 """None for an agent older than 1.6.0 (it never sees the new frames), else the root policy switches."""
 try:
  rows=[x for x in read(FLEET).get('agents',[]) if isinstance(x,dict) and x.get('name')==host and x.get('kind')=='windows']
  if len(rows)!=1 or not windows_desktop.transfer_version_ok(rows[0].get('reported_version')):return None
  return windows_desktop.features()
 except (OSError,ValueError,TypeError,AttributeError,KeyError):return None
def _text(v,lo,hi):
 if not isinstance(v,str) or not lo<=len(v)<=hi or any(ord(c)<32 for c in v):raise ValueError('invalid path')
 return v.encode('utf-16-le')
def _name(v):
 if not isinstance(v,str) or not 1<=len(v)<=255 or BAD_NAME.search(v) or v in ('.','..') or v[-1] in ' .':raise ValueError('invalid file name')
 return v.encode('utf-16-le')
def desktop_chunk(b,feats,uploads):
 """Binary upload chunk: only for an upload this session opened, never past its announced size."""
 if not feats or not feats.get('files'):raise FeatureOff('File transfer is turned off for this device')
 if not 4<=len(b)<=3+XFER_CHUNK or b[0]!=1:raise ValueError('invalid chunk')
 u=uploads.get(int.from_bytes(b[1:3],'big'))
 if u is None:return None
 u['got']+=len(b)-3
 if u['got']>u['size']:raise ValueError('upload larger than announced')
 return frame(24,b[1:])
def desktop_ready(host,data):
 """Windows agent remote desktop: explicit root policy plus a reporting agent >= 1.5.0."""
 if not windows_desktop.allowed(host):return False
 rows=[x for x in data.get('agents',[]) if isinstance(x,dict) and x.get('name')==host and x.get('kind')=='windows']
 return len(rows)==1 and windows_desktop.agent_version_ok(rows[0].get('reported_version'))
def desktop_route(host,now):
 try:
  data=read(FLEET)
  return bool(eligible(host,data,now,'windows') and desktop_ready(host,data))
 except (OSError,ValueError,TypeError,AttributeError,KeyError):return False
def _int(d,k,lo,hi):
 v=d[k]
 if type(v) is not int or not lo<=v<=hi:raise ValueError(k)
 return v
def desktop_input(raw,feats=None,info=None):
 """Validate one browser control message and return (agent frame, counts as operator activity)."""
 if len(raw)>40000:raise ValueError('too large')
 d=json.loads(raw)
 if not isinstance(d,dict) or not isinstance(d.get('t'),str):raise ValueError('invalid')
 t=d['t'];keys=set(d)
 def shape(*k):
  if keys!={'t',*k}:raise ValueError('invalid '+t)
 if t=='m':shape('x','y','b');return frame(10,struct.pack('>HHB',_int(d,'x',0,65535),_int(d,'y',0,65535),_int(d,'b',0,31))),True
 if t=='w':shape('x','y','dy','dx');return frame(11,struct.pack('>HHhh',_int(d,'x',0,65535),_int(d,'y',0,65535),_int(d,'dy',-2400,2400),_int(d,'dx',-2400,2400))),True
 if t=='k':
  shape('c','d','e')
  if type(d['d']) is not bool or type(d['e']) is not bool:raise ValueError('invalid key')
  return frame(12,struct.pack('>BB',_int(d,'c',1,254),int(d['d'])|int(d['e'])<<1)),True
 if t=='u':
  shape('s');v=d['s']
  if not isinstance(v,str) or not 1<=len(v)<=4096 or any(ord(c)<32 and c not in '\r\n\t' for c in v):raise ValueError('invalid text')
  return frame(13,v.encode('utf-16-le')),True
 if t=='cad':shape();return frame(14),True
 if t=='cfg':
  shape('q','f','m','s');m=d['m']
  if type(m) is not int or not (0<=m<=15 or m==255):raise ValueError('invalid monitor')
  return frame(15,struct.pack('>BBBB',_int(d,'q',10,95),_int(d,'f',1,30),m,_int(d,'s',25,100))),False
 if t=='r':shape();return frame(16),False
 if t=='a':shape('s');return frame(17,struct.pack('>I',_int(d,'s',1,2**31-1))),False
 if t=='s':shape('id');return frame(18,struct.pack('>I',_int(d,'id',0,65535))),True
 if t in ('c','ls','up','ux','dl','dx','da'):
  if not feats or not feats.get('clipboard' if t=='c' else 'files'):raise FeatureOff(('Clipboard sync' if t=='c' else 'File transfer')+' is turned off for this device')
  if info is not None:info['msg']=d
 if t=='c':
  shape('s','f');v=d['s']
  if not isinstance(v,str) or len(v)>CLIP_CHUNK or '\x00' in v:raise ValueError('invalid clipboard')
  return frame(21,bytes([_int(d,'f',0,3)])+v.encode('utf-16-le')),True
 if t=='ls':shape('p');return frame(22,_text(d['p'],0,1024)),True
 if t=='up':
  shape('id','p','n','z');n=_name(d['n'])
  return frame(23,struct.pack('>HQH',_int(d,'id',1,65535),_int(d,'z',0,XFER_MAX),len(n))+n+_text(d['p'],3,1024)),True
 if t in ('ux','dx'):shape('id');return frame(26 if t=='ux' else 28,struct.pack('>H',_int(d,'id',1,65535))),True
 if t=='dl':shape('id','p');return frame(27,struct.pack('>H',_int(d,'id',1,65535))+_text(d['p'],3,1024)),True
 if t=='da':shape('id','s');return frame(29,struct.pack('>HI',_int(d,'id',1,65535),_int(d,'s',0,2**31-1))),True
 raise ValueError('unknown message')
def ssh_args(host,route=None,login=None):
 fqdn=target(host)
 args=['/usr/bin/setsid','-c','/usr/bin/ssh','-F','/dev/null','-tt','-e','none','-p','22','-o','StrictHostKeyChecking=yes','-o','UpdateHostKeys=no','-o','UserKnownHostsFile='+str(P/'managed'/(host+'.known_hosts')),'-o','GlobalKnownHostsFile=/dev/null','-o','ClearAllForwardings=yes','-o','ForwardAgent=no','-o','ForwardX11=no','-o','PermitLocalCommand=no','-o','ControlMaster=no','-o','IdentitiesOnly=yes','-o','ConnectTimeout=10','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=2','-o','BatchMode=yes','-o','PasswordAuthentication=no','-o','KbdInteractiveAuthentication=no','-o','PreferredAuthentications=publickey','-o','HostKeyAlgorithms=ssh-ed25519',*(['-o','BindAddress='+HXS.SERVER_IP] if HXS.SERVER_IP else []),'-i',str(HOME/'id_ed25519'),'root@'+fqdn]
 if route and route[0]=='windows':
  user,known,key,pin=route[1]
  args[args.index('UserKnownHostsFile='+str(P/'managed'/(host+'.known_hosts')))]= 'UserKnownHostsFile='+known
  args[args.index('-i')+1]=key
  args[-1:]=['-l',user,fqdn,'powershell.exe -NoLogo -NoProfile']
 if route and route[0]=='windows-password':
  known,pin=route[1];user=windows_account(login)
  args[args.index('UserKnownHostsFile='+str(P/'managed'/(host+'.known_hosts')))]= 'UserKnownHostsFile='+known
  for a,b in [('BatchMode=yes','BatchMode=no'),('PasswordAuthentication=no','PasswordAuthentication=yes'),('PreferredAuthentications=publickey','PreferredAuthentications=password')]:args[args.index(a)]=b
  i=args.index('-i');del args[i:i+2]
  args[-1:]=['-o','PubkeyAuthentication=no','-o','NumberOfPasswordPrompts=1','-o','IdentityAgent=none','-l',user,fqdn,'powershell.exe -NoLogo -NoProfile']
 return args
def verify(p,auth):
 if not isinstance(p,str) or not 1<=len(p)<=256:return False
 return hmac.compare_digest(hashlib.pbkdf2_hmac('sha256',p.encode(),bytes.fromhex(auth['salt']),600000).hex(),auth['hash'])
def resize(fd,cols,rows):
 if type(cols)!=int or type(rows)!=int or not 20<=cols<=400 or not 5<=rows<=160:raise ValueError('invalid size')
 fcntl.ioctl(fd,termios.TIOCSWINSZ,struct.pack('HHHH',rows,cols,0,0))
async def ready(fd,write=False):
 loop=asyncio.get_running_loop(); f=loop.create_future(); add=loop.add_writer if write else loop.add_reader; remove=loop.remove_writer if write else loop.remove_reader
 def wake():
  if not f.done():f.set_result(None)
 add(fd,wake)
 try:await f
 finally:remove(fd)
async def pty_read(fd):
 while True:
  try:return os.read(fd,16384)
  except BlockingIOError:await ready(fd)
  except OSError as e:
   if e.errno==errno.EIO:return b''
   raise
async def pty_write(fd,data):
 while data:
  try:n=os.write(fd,data);data=data[n:]
  except BlockingIOError:await ready(fd,True)

def spawn(host,route=None,login=None):
 master,slave=pty.openpty()
 try:
  resize(master,100,28);os.set_blocking(master,False)
  proc=subprocess.Popen(ssh_args(host,route,login),stdin=slave,stdout=slave,stderr=slave,close_fds=True,env={'PATH':'/usr/bin:/bin','HOME':str(HOME),'TERM':'xterm-256color','LANG':'C.UTF-8'})
  return master,proc
 except BaseException:os.close(master);raise
 finally:os.close(slave)
async def stop(proc):
 if proc.poll() is None:
  try:
   if os.getpgid(proc.pid)==proc.pid:os.killpg(proc.pid,signal.SIGHUP)
   else:proc.terminate()
  except ProcessLookupError:pass
  try:await asyncio.wait_for(asyncio.to_thread(proc.wait),3)
  except asyncio.TimeoutError:
   try:proc.kill()
   except ProcessLookupError:pass
   await asyncio.to_thread(proc.wait)

def recording_rows():
 """HX SESSION RECORDINGS 1.0: every recording with its device's client and portal share."""
 rows=session_record.listing();shares={e['id']:e for e in hxrecshare.entries()}
 try:m=hxclients.mapping();names=hxclients.names()
 except Exception:m,names={},{}
 now=time.time()
 for x in rows:
  c=hxclients.client_of(x.get('host',''),m);x['client']=c;x['client_name']=names.get(c,'')
  e=shares.get(x['id']);x['shared']=e if e and (e.get('expires') or 0)>now else None
 return rows
class Broker:
 def __init__(self):self.sessions={};self.desktops=set();self.active=0;self.fail_until=0;self.login_lock=asyncio.Lock()
 def session(self,r):
  v=ops_identity(r.headers);t=ops_token(r.headers)
  return (t,(time.monotonic()+max(0,v['expires']-time.time()),v['user'])) if v and t else (None,None)
 @web.middleware
 async def guard(self,r,handler):
  if r.method in ('GET','HEAD'):return await self.guarded(r,handler)
  status=500 # HX RMM AUDIT 1.0.0: every change made through Remote (Script Library) goes to the audit log
  try:resp=await self.guarded(r,handler);status=resp.status;return resp
  except web.HTTPException as e:status=e.status;raise
  finally:await self.audit_request(r,status)
 async def audit_request(self,r,status):
  try:
   peer=r.transport.get_extra_info('peername')[0] if r.transport and r.transport.get_extra_info('peername') else ''
   if not private(peer,r.headers):return
   body=r.get('hx_body') # HX SECRETS VAULT 1.0.0: the JSON body the Script Library already read (secret values are never kept: hxaudit.summarize)
   if body is None and r.content_type=='application/json':
    try:body=await r.json()
    except Exception:body=None
   hxaudit.web_request('remote',r,ops_identity(r.headers),PREFIX,status,body)
  except Exception:pass
 async def guarded(self,r,handler):
  peer=r.transport.get_extra_info('peername')[0] if r.transport and r.transport.get_extra_info('peername') else ''
  if not private(peer,r.headers):raise web.HTTPForbidden()
  if not self.session(r)[0]:raise web.HTTPUnauthorized(text="Sign in to HyperX RMM")
  view=hxclients.view(ops_identity(r.headers),r.headers) # HX CLIENTS 1.0: a role limited to clients sees only its clients' devices
  if client_denied(view,r.path,r.query):return web.json_response({'error':'Not available to a role limited to clients'},status=403,headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'})
  if r.method not in ('GET','HEAD') or r.path.endswith('/ws'): # HX RMM ROLES 1.0.0: permissions, device scope and four-eyes approval
   body=None
   if r.method not in ('GET','HEAD') and r.content_type=='application/json':
    try:body=await r.json()
    except Exception:body=None
   if r.path==PREFIX+'tools/api/files/upload':body=dict(r.query) # HX DEVICE TOOLS 1.0.0: an upload names device, folder, name and SHA-256 in the URL (the body is the file)
   refusal=hxrbac.gate(ops_identity(r.headers),'remote',r.path,body,query=dict(r.query),client=r.headers.get('X-HX-Client',''))
   if refusal:return web.json_response(refusal.json(),status=refusal.status,headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'})
  if r.method not in ('GET','HEAD') or r.path.endswith('/ws'):
   if r.headers.get('Origin')!=ORIGIN:raise web.HTTPForbidden(text='Invalid origin')
  resp=await handler(r)
  if not view.all and not resp.prepared and isinstance(resp,web.Response) and resp.content_type=='application/json' and resp.body:
   try:resp.body=json.dumps(hxclients.restrict(json.loads(resp.body),view)).encode()
   except ValueError:pass
  if not resp.prepared:
   resp.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'SAMEORIGIN','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' wss://"+HOST+"; img-src 'self' data:; font-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'self'"})
  return resp
 async def status(self,r):
  auth=bool(self.session(r)[0]);host=r.query.get('host','');route=connection(host,time.time()) if auth else None;return web.json_response({'authenticated':auth,'managed_ready':bool(route),'protocol':'powershell' if route and route[0] in ('windows','windows-password','windows-agent') else 'bash' if route and route[0]=='linux-agent' else 'ssh' if route else None,'authentication':'password' if route and route[0]=='windows-password' else 'agent' if route and route[0] in ('windows-agent','linux-agent') else 'key' if route else None,'desktop':bool(auth) and desktop_route(host,time.time())})
 async def asset(self,r):
  name=r.match_info.get('name','terminal.html');paths={'terminal.html':APP/'terminal.html','terminal.js':APP/'terminal.js','terminal.css':APP/'terminal.css','xterm.js':APP/'vendor/xterm.js','xterm.css':APP/'vendor/xterm.css','fit.js':APP/'vendor/fit.js','desktop.html':APP/'desktop.html','desktop.js':APP/'desktop.js','desktop.css':APP/'desktop.css','transfer.js':APP/'transfer.js','audit.html':APP/'audit.html','audit.js':APP/'audit.js','audit.css':APP/'audit.css','scripts.html':APP/'scripts.html','scripts.js':APP/'scripts.js','vault.js':APP/'vault.js','scripts.css':APP/'scripts.css','player.html':APP/'player.html','player.js':APP/'player.js','player.css':APP/'player.css'}
  if name not in paths:raise web.HTTPNotFound()
  return web.FileResponse(paths[name])
 async def ws(self,r):
  token,sess=self.session(r)
  if not token:raise web.HTTPUnauthorized()
  host=r.query.get('host','')
  route=connection(host,time.time())
  if not route:raise web.HTTPForbidden(text='Device offline or approved SSH trust unavailable')
  login=None
  if route[0]=='windows-password':
   try:login=windows_account(r.query.get('user',''))
   except ValueError:raise web.HTTPBadRequest(text='A valid named Windows account is required')
  if self.active>=MAX_CONNECTIONS:raise web.HTTPTooManyRequests()
  if route[0] in ('windows-agent','linux-agent'):return await self.agent_ws(r,host,route,sess)
  ws=web.WebSocketResponse(heartbeat=20,max_msg_size=65536,compress=False);self.active+=1;fd=None;proc=None;tasks=[];started=time.monotonic();last=started;sid=secrets.token_hex(8)
  kind='ssh' if route[0]=='linux' else 'powershell-ssh';rec=None;extra={};result=None
  try:
   await ws.prepare(r);policy=session_policy.safe()
   # HX REMOTE EXTRAS 1.0.0: the person at the Linux desktop allows the session first, when the policy asks for it.
   consent=session_policy.consent('linux_terminal') if route[0]=='linux' else None
   if consent:
    await ws.send_bytes(b'\x1b[90m[Asking the person signed in on '+host.encode()+b' to allow this session...]\x1b[0m\r\n')
    try:answer=await asyncio.to_thread(request_consent,host,sess[1],consent,session_policy.recording('terminal'))
    except AgentShellError as e:answer='error';await ws.send_bytes(('\r\n['+str(e)+']\r\n').encode())
    extra['consent']=answer
    if not consent_allows(answer,consent):
     result='refused';session_audit.start(sid,kind,host,sess[1],r,**extra);LOG.warning('SSH consent refused id=%s host=%s answer=%s',sid,host,answer)
     if answer in CONSENT_TEXT:await ws.send_bytes(('\r\n['+CONSENT_TEXT['nobody-refused' if answer=='nobody' else answer]+']\r\n').encode())
     return ws
    await ws.send_bytes(('\x1b[90m['+CONSENT_TEXT[answer if answer=='allowed' else 'nobody-allowed']+']\x1b[0m\r\n').encode())
   try:rec=session_record.start(sid,'terminal',host,sess[1],policy)
   except OSError as e:
    result='refused';session_audit.start(sid,kind,host,sess[1],r,**extra);LOG.error('Recording unavailable id=%s host=%s: %s',sid,host,e)
    await ws.send_bytes(b'\r\n[Session recording is required but the recording could not be started; ask an administrator to check free disk space on the RMM server]\r\n');return ws
   if rec:extra['recorded']=True;rec.add(session_record.SIZE,b'{"cols":100,"rows":28}');await ws.send_bytes(b'\x1b[90m[This session is recorded]\x1b[0m\r\n')
   fd,proc=spawn(host,route,login);LOG.info('SSH opened id=%s host=%s operator=%s',sid,host,sess[1]);session_audit.start(sid,kind,host,sess[1],r,**extra)
   async def output():
    while b:=await pty_read(fd):
     if rec:rec.add(session_record.OUTPUT,b)
     await ws.send_bytes(b)
   async def input_():
    nonlocal last
    async for m in ws:
     if m.type==WSMsgType.BINARY:
      if m.data:last=time.monotonic();await pty_write(fd,m.data)
     elif m.type==WSMsgType.TEXT:
      try:
       d=json.loads(m.data)
       if set(d)!={'cols','rows'}:raise ValueError()
       resize(fd,d['cols'],d['rows'])
       if rec:rec.add(session_record.SIZE,json.dumps({'cols':d['cols'],'rows':d['rows']}).encode())
      except (TypeError,ValueError,KeyError):await ws.close(code=1008,message=b'invalid resize');return
     else:return
   async def monitor():
    while True:
     await asyncio.sleep(2);now=time.monotonic()
     if not self.session(r)[0] or now>=sess[0] or now-last>=IDLE or now-started>=7200 or not private(PROXY,r.headers):return
     try:
      if not same_route(connection(host,time.time()),route):return
     except (OSError,ValueError,TypeError,AttributeError):return
   tasks=[asyncio.create_task(x()) for x in (output,input_,monitor)];await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
  except (OSError,ConnectionError,RuntimeError):session_audit.fail(sid);LOG.warning('SSH session failure id=%s host=%s',sid,host)
  finally:
   for t in tasks:t.cancel()
   if tasks:await asyncio.gather(*tasks,return_exceptions=True)
   if fd is not None:os.close(fd)
   if proc is not None:await stop(proc)
   self.active-=1;LOG.info('SSH closed id=%s host=%s duration=%ss',sid,host,round(time.monotonic()-started))
   if rec:rec.close(result or 'ended')
   session_audit.end(sid,kind,host,sess[1],r,time.monotonic()-started,result,**extra);await ws.close()
  return ws
 async def agent_ws(self,r,host,route,sess):
  ws=web.WebSocketResponse(heartbeat=20,max_msg_size=65536,compress=False);self.active+=1;sock=None;writer=None;tasks=[];started=time.monotonic();last=started;sid=secrets.token_hex(8);reason='ended';rec=None;extra={}
  lin=route[0]=='linux-agent';skind='agent-bash' if lin else 'powershell'   # HX LINUX AGENT CHANNEL 1.0
  try:
   await ws.prepare(r)
   # HX HELP 1.0.0: the person signed in at the Windows console allows PowerShell first (through the HyperX Help app),
   # when the policy asks for it.
   consent=session_policy.consent('linux_terminal' if lin else 'windows_terminal')
   if consent:
    await ws.send_bytes(b'\x1b[90m[Asking the person signed in on '+host.encode()+b' to allow this session...]\x1b[0m\r\n')
    try:answer=await asyncio.to_thread(request_consent,host,sess[1],consent,session_policy.recording('terminal'))
    except AgentShellError as e:answer='error';await ws.send_bytes(('\r\n['+str(e)+']\r\n').encode())
    extra['consent']=answer
    if not consent_allows(answer,consent):
     reason='refused';session_audit.start(sid,skind,host,sess[1],r,**extra);LOG.warning('Agent shell consent refused id=%s host=%s answer=%s',sid,host,answer)
     if answer in CONSENT_TEXT:await ws.send_bytes(('\r\n['+(CONSENT_WINDOWS_UNAVAILABLE if answer=='unavailable' and not lin else CONSENT_TEXT['nobody-refused' if answer=='nobody' else answer])+']\r\n').encode())
     return ws
    await ws.send_bytes(('\x1b[90m['+CONSENT_TEXT[answer if answer=='allowed' else 'nobody-allowed']+']\x1b[0m\r\n').encode())
   try:rec=session_record.start(sid,'terminal',host,sess[1],session_policy.safe()) # HX REMOTE EXTRAS 1.0.0
   except OSError as e:
    reason='refused';session_audit.start(sid,skind,host,sess[1],r);LOG.error('Recording unavailable id=%s host=%s: %s',sid,host,e)
    await ws.send_bytes(b'\r\n[Session recording is required but the recording could not be started; ask an administrator to check free disk space on the RMM server]\r\n');return ws
   if rec:extra['recorded']=True;rec.add(session_record.SIZE,b'{"cols":100,"rows":28}')
   LOG.info('Agent shell requested id=%s host=%s operator=%s',sid,host,sess[1]);session_audit.start(sid,skind,host,sess[1],r,**extra)
   if rec:await ws.send_bytes(b'\x1b[90m[This session is recorded]\x1b[0m\r\n')
   await ws.send_bytes(b'\x1b[90m[Requesting '+(b'a root shell' if lin else b'PowerShell')+b' from the HyperX agent on '+host.encode()+b'...]\x1b[0m\r\n')
   try:sock=await asyncio.to_thread(request_agent_shell,host,sess[1])
   except AgentShellError as e:
    reason='refused';LOG.warning('Agent shell refused id=%s host=%s reason=%s',sid,host,e);await ws.send_bytes(('\r\n['+str(e)+']\r\n').encode());return ws
   sock.setblocking(False);reader,writer=await asyncio.open_connection(sock=sock);sock=None
   writer.write(b'HXSHELL1\n');await writer.drain();LOG.info('Agent shell opened id=%s host=%s operator=%s',sid,host,sess[1])
   async def output():
    while b:=await reader.read(16384):
     if rec:rec.add(session_record.OUTPUT,b)
     await ws.send_bytes(b)
   async def input_():
    nonlocal last
    async for m in ws:
     if m.type==WSMsgType.BINARY:
      if m.data:
       last=time.monotonic()
       for i in range(0,len(m.data),16384):writer.write(frame(0,m.data[i:i+16384]))
       await writer.drain()
     elif m.type==WSMsgType.TEXT:
      try:
       d=json.loads(m.data)
       if set(d)!={'cols','rows'} or type(d['cols'])!=int or type(d['rows'])!=int or not 20<=d['cols']<=400 or not 5<=d['rows']<=160:raise ValueError()
       writer.write(frame(1,struct.pack('>HH',d['cols'],d['rows'])));await writer.drain()
       if rec:rec.add(session_record.SIZE,json.dumps({'cols':d['cols'],'rows':d['rows']}).encode())
      except (TypeError,ValueError,KeyError):await ws.close(code=1008,message=b'invalid resize');return
     else:return
   async def monitor():
    while True:
     await asyncio.sleep(2);now=time.monotonic()
     if not self.session(r)[0] or now>=sess[0] or now-last>=IDLE or now-started>=7200 or not private(PROXY,r.headers):return
     try:
      if not same_route(connection(host,time.time()),route):return
     except (OSError,ValueError,TypeError,AttributeError):return
   tasks=[asyncio.create_task(x()) for x in (output,input_,monitor)];await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
  except (OSError,ConnectionError,RuntimeError):reason='failure';LOG.warning('Agent shell failure id=%s host=%s',sid,host)
  finally:
   for t in tasks:t.cancel()
   if tasks:await asyncio.gather(*tasks,return_exceptions=True)
   if writer is not None:
    try:
     writer.write(frame(2));await asyncio.wait_for(writer.drain(),2)
    except Exception:pass
    writer.close()
   if sock is not None:sock.close()
   self.active-=1;LOG.info('Agent shell closed id=%s host=%s operator=%s result=%s duration=%ss',sid,host,sess[1],reason,round(time.monotonic()-started))
   if rec:rec.close(reason)
   session_audit.end(sid,skind,host,sess[1],r,time.monotonic()-started,reason,**extra);await ws.close()
  return ws
 async def desktop_ws(self,r):
  token,sess=self.session(r)
  if not token:raise web.HTTPUnauthorized()
  host=r.query.get('host','')
  if not desktop_route(host,time.time()):raise web.HTTPForbidden(text='Remote desktop not enabled for this device, or the agent is not online')
  if self.active>=MAX_CONNECTIONS:raise web.HTTPTooManyRequests()
  if host in self.desktops:raise web.HTTPConflict(text='A remote desktop session to this device is already open')
  ws=web.WebSocketResponse(heartbeat=20,max_msg_size=65536,compress=False);self.active+=1;self.desktops.add(host);sock=None;writer=None;tasks=[];started=time.monotonic();last=started;sid=secrets.token_hex(8);reason='ended';sent=[0];xs={'feats':None,'up':{},'n_up':0,'n_dl':0,'clip_in':0,'clip_out':0};rec=None;extra={}
  # HX REMOTE EXTRAS 1.0.0: with consent on, nothing from the screen reaches the browser (or the recording) and no
  # input reaches the device until the agent reports that the signed-in user allowed the session.
  policy=session_policy.safe();consent=session_policy.consent('windows_desktop');xs['ok']=consent is None
  try:
   await ws.prepare(r)
   try:rec=session_record.start(sid,'desktop',host,sess[1],policy)
   except OSError as e:
    reason='refused';session_audit.start(sid,'desktop',host,sess[1],r);LOG.error('Recording unavailable id=%s host=%s: %s',sid,host,e)
    await ws.send_bytes(b'\x04Session recording is required but the recording could not be started; ask an administrator to check free disk space on the RMM server');return ws
   if rec:extra['recorded']=True
   LOG.info('Agent desktop requested id=%s host=%s operator=%s',sid,host,sess[1]);session_audit.start(sid,'desktop',host,sess[1],r,**extra)
   await ws.send_bytes(b'\x11'+json.dumps({'recording':bool(rec),'consent':consent is not None,'timeout':consent['timeout'] if consent else None}).encode())
   await ws.send_bytes(b'\x04'+('Requesting remote desktop from the HyperX agent on '+host+'...').encode())
   try:sock=await asyncio.to_thread(request_agent_shell,host,sess[1],'desktop')
   except AgentShellError as e:
    reason='refused';LOG.warning('Agent desktop refused id=%s host=%s reason=%s',sid,host,e);await ws.send_bytes(b'\x04'+str(e).encode());return ws
   sock.setblocking(False);reader,writer=await asyncio.open_connection(sock=sock,limit=1<<20);sock=None
   flags=(1 if windows_desktop.banner() else 0)|(2 if consent else 0)|(4 if consent and consent['unattended']=='allow' else 0)|(8 if rec else 0)
   writer.write(b'HXDESK1\n'+frame(19,bytes([flags]+([consent['timeout']] if consent else []))+sess[1].encode('utf-8','replace')[:64]));await writer.drain()
   if consent:await ws.send_bytes(b'\x04'+('Waiting for the person signed in on '+host+' to allow the session...').encode())
   LOG.info('Agent desktop opened id=%s host=%s operator=%s',sid,host,sess[1])
   async def features(force=False):
    f=desktop_features(host)
    if f==xs['feats'] and not force:return
    xs['feats']=f
    if f is not None:writer.write(frame(20,bytes([int(f['files'])|int(f['clipboard'])<<1])));await writer.drain()
    await ws.send_bytes(b'\x10'+json.dumps(f if f is not None else {'files':False,'clipboard':False,'agent':'1.6.0 required'}).encode())
   await features(True)
   async def output():
    nonlocal reason
    try:
     while True:
      h=await reader.readexactly(5);n=int.from_bytes(h[1:],'big')
      if h[0] not in DESKTOP_TYPES or n>DESKTOP_MAX:LOG.warning('Agent desktop protocol error id=%s host=%s',sid,host);return
      body=await reader.readexactly(n);f=xs['feats']
      if h[0]==9:
       answer={1:'allowed',2:'declined',3:'timeout',4:'nobody-allowed',5:'nobody-refused'}.get(body[0] if body else 0,'declined')
       extra['consent']=answer;LOG.info('Agent desktop consent id=%s host=%s operator=%s answer=%s',sid,host,sess[1],answer)
       await ws.send_bytes(b'\x04'+CONSENT_TEXT[answer].encode())
       if answer in ('allowed','nobody-allowed'):xs['ok']=True;continue
       reason='refused';return
      if not xs['ok'] and h[0]!=4:continue
      if rec and h[0] in session_record.DESKTOP_TYPES:rec.add(h[0],body)
      if h[0]>=6 and (not f or not f['clipboard' if h[0]==6 else 'files']):continue
      if h[0]==6:xs['clip_out']+=1
      if h[0]==7 and n<65536:file_event(body)
      await ws.send_bytes(h[:1]+body);sent[0]+=n
    except asyncio.IncompleteReadError:return
   async def input_():
    nonlocal last
    async for m in ws:
     if m.type not in (WSMsgType.TEXT,WSMsgType.BINARY):return
     info={}
     if not xs['ok']:continue  # HX REMOTE EXTRAS 1.0.0: no input before the user allowed the session
     try:
      if m.type==WSMsgType.BINARY:data,active=desktop_chunk(m.data,xs['feats'],xs['up']),True
      else:data,active=desktop_input(m.data,xs['feats'],info)
      d=info.get('msg')
      if d and d['t']=='up':
       if len(xs['up'])>=XFER_OPEN or d['id'] in xs['up']:raise FeatureOff('Too many uploads at once')
       xs['up'][d['id']]={'size':d['z'],'got':0,'name':d['n']}
       LOG.info('Agent desktop upload requested id=%s host=%s operator=%s name=%r folder=%r bytes=%s',sid,host,sess[1],d['n'],d['p'],d['z'])
      elif d and d['t']=='ux':xs['up'].pop(d['id'],None)
      elif d and d['t']=='dl':LOG.info('Agent desktop download requested id=%s host=%s operator=%s path=%r',sid,host,sess[1],d['p'])
      elif d and d['t']=='c' and d['f']&2:xs['clip_in']+=1
     except FeatureOff as e:await ws.send_bytes(b'\x04'+str(e).encode());continue
     except (TypeError,ValueError,KeyError,UnicodeError):await ws.close(code=1008,message=b'invalid input');return
     if data is None:continue
     if active:last=time.monotonic()
     writer.write(data);await writer.drain()
   async def monitor():
    while True:
     await asyncio.sleep(2);now=time.monotonic()
     if not self.session(r)[0] or now>=sess[0] or now-last>=IDLE or now-started>=7200 or not private(PROXY,r.headers):return
     if not desktop_route(host,time.time()):return
     if not xs['ok'] and now-started>consent['timeout']+75:
      await ws.send_bytes(b'\x04No consent answer from the agent on '+host.encode()+b'; update the agent on this device');return
     await features()
   def file_event(body):
    try:e=json.loads(body)
    except ValueError:return
    if not isinstance(e,dict) or e.get('op') not in ('up','dl') or e.get('state') not in ('done','error','cancelled'):return
    if e['op']=='up':
     u=xs['up'].pop(e.get('id'),None)
     if e['state']=='done':xs['n_up']+=1
    elif e['state']=='done':xs['n_dl']+=1
    LOG.info('Agent desktop %s %s id=%s host=%s operator=%s path=%r bytes=%s error=%r',('upload' if e['op']=='up' else 'download'),e['state'],sid,host,sess[1],e.get('path'),e.get('bytes'),e.get('error'))
   tasks=[asyncio.create_task(x()) for x in (output,input_,monitor)];await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
  except (OSError,ConnectionError,RuntimeError):reason='failure';LOG.warning('Agent desktop failure id=%s host=%s',sid,host)
  finally:
   try:
    for t in tasks:t.cancel()
    if tasks:await asyncio.gather(*tasks,return_exceptions=True)
    if writer is not None:
     try:
      writer.write(frame(2));await asyncio.wait_for(writer.drain(),2)
     except Exception:pass
   finally:
    if writer is not None:writer.close()
    if sock is not None:sock.close()
    if rec:rec.close(reason)
    self.active-=1;self.desktops.discard(host);LOG.info('Agent desktop closed id=%s host=%s operator=%s result=%s duration=%ss bytes=%s uploads=%s downloads=%s clipboard_in=%s clipboard_out=%s',sid,host,sess[1],reason,round(time.monotonic()-started),sent[0],xs['n_up'],xs['n_dl'],xs['clip_in'],xs['clip_out'])
    session_audit.end(sid,'desktop',host,sess[1],r,time.monotonic()-started,reason,sent[0],**extra);
   await ws.close()
  return ws
 async def audit_sessions(self,r):
  # HX OPS SECURITY 3.1.0: read-only audit list for administrators (same guard as every Remote route).
  return web.json_response({'sessions':await asyncio.to_thread(session_audit.sessions)})
 # HX REMOTE EXTRAS 1.0.0: recordings show screens and terminal output, so Read-only users never see them.
 def admin_only(self,r):
  if not hxrbac.is_admin(ops_identity(r.headers)):raise web.HTTPForbidden(text='Recordings are for HyperX RMM administrators')
 async def session_settings(self,r):
  return web.json_response(await asyncio.to_thread(session_policy.summary))
 async def recordings(self,r):
  self.admin_only(r);return web.json_response({'recordings':await asyncio.to_thread(recording_rows)})
 async def recording(self,r):
  self.admin_only(r);sid=r.match_info.get('sid','');p=session_record.path(sid);meta=session_record.info(sid)
  if not p or not meta:raise web.HTTPNotFound(text='Recording not found (it may have been deleted by the retention setting)')
  v=ops_identity(r.headers) or {}
  hxaudit.record('remote','recording.view',v.get('user',''),r.headers.get('X-HX-Client','')[:45],meta.get('host',''),'ok',{'id':sid,'session':meta.get('kind'),'operator':meta.get('operator')})
  return web.FileResponse(p,headers={'Content-Type':'application/octet-stream','Content-Disposition':'attachment; filename="'+sid+'.hxrec"'})
 async def recording_meta(self,r):
  self.admin_only(r);meta=session_record.info(r.match_info.get('sid',''))
  if not meta:raise web.HTTPNotFound(text='Recording not found (it may have been deleted by the retention setting)')
  meta['shared']=hxrecshare.get(meta['id']);return web.json_response(meta)
 async def recording_delete(self,r):
  self.admin_only(r);sid=r.match_info.get('sid','')
  if session_record.kept(sid) is not None:return web.json_response({'error':'This recording is kept for an audit. Release it first.'},status=409)
  if not await asyncio.to_thread(session_record.delete,sid):raise web.HTTPNotFound(text='Recording not found or still being recorded')
  await asyncio.to_thread(hxrecshare.unshare,sid)
  return web.json_response({'deleted':sid})
 # HX SESSION RECORDINGS 1.0: keep a recording for an audit (retention skips it), share it with the device's client
 async def recording_body(self,r):
  self.admin_only(r);sid=r.match_info.get('sid','');meta=session_record.info(sid)
  if not meta:raise web.HTTPNotFound(text='Recording not found (it may have been deleted by the retention setting)')
  try:d=await r.json()
  except Exception:d=None
  if not isinstance(d,dict):return None,meta,None
  return d,meta,(ops_identity(r.headers) or {}).get('user','')
 async def recording_keep(self,r):
  d,meta,actor=await self.recording_body(r)
  if d is None or type(d.get('keep')) is not bool:return web.json_response({'error':'Send {"keep": true} or {"keep": false}'},status=400)
  if d['keep']:
   reason=d.get('reason','')
   if not isinstance(reason,str) or len(reason)>300:return web.json_response({'error':'Keep the reason under 300 characters'},status=400)
   k=await asyncio.to_thread(session_record.keep,meta['id'],actor,reason)
  else:k=None;await asyncio.to_thread(session_record.release,meta['id'])
  return web.json_response({'id':meta['id'],'kept':k})
 async def recording_share(self,r):
  d,meta,actor=await self.recording_body(r)
  if d is None:return web.json_response({'error':'Send a JSON object'},status=400)
  if d.get('share') is False:
   await asyncio.to_thread(hxrecshare.unshare,meta['id']);return web.json_response({'id':meta['id'],'shared':None})
  client=hxclients.client_of(meta.get('host',''))
  try:
   e=await asyncio.to_thread(hxrecshare.share,meta,session_record.path(meta['id']),client,hxclients.names().get(client,''),actor,d.get('days',hxrecshare.DEFAULT_DAYS),d.get('note',''))
  except hxrecshare.Error as x:return web.json_response({'error':str(x)},status=400)
  except OSError as x:LOG.error('Recording share failed id=%s: %s',meta['id'],x);return web.json_response({'error':'The server could not copy the recording for the portal (disk full?)'},status=507)
  return web.json_response({'id':meta['id'],'shared':e})
 async def retention(self,app):
  async def loop():
   while True:
    try:
     gone=await asyncio.to_thread(session_record.prune,session_policy.safe())
     if gone:LOG.info('Recording retention deleted %s recording(s)',len(gone));hxaudit.record('remote','recording.retention','system','','','ok',{'deleted':len(gone)})
     ended=await asyncio.to_thread(hxrecshare.prune,lambda sid:session_record.path(sid) is not None)
     if ended:LOG.info('Ended %s recording share(s) (expired or deleted)',len(ended))
    except Exception as e:LOG.error('Recording retention failed: %s',e)
    await asyncio.sleep(3600)
  self.retention_task=asyncio.create_task(loop())
 def app(self):
  a=web.Application(middlewares=[self.guard],client_max_size=4096);a.router.add_get(PREFIX,self.asset);a.router.add_get(PREFIX+'status',self.status);a.router.add_get(PREFIX+'ws',self.ws);a.router.add_get(PREFIX+'desktop/ws',self.desktop_ws);a.router.add_get(PREFIX+'audit/sessions',self.audit_sessions);a.router.add_get(PREFIX+'sessions/policy',self.session_settings);a.router.add_get(PREFIX+'recordings',self.recordings);a.router.add_get(PREFIX+'recordings/{sid}/meta',self.recording_meta);a.router.add_get(PREFIX+'recordings/{sid}',self.recording);a.router.add_post(PREFIX+'recordings/{sid}/delete',self.recording_delete);a.router.add_post(PREFIX+'recordings/{sid}/keep',self.recording_keep);a.router.add_post(PREFIX+'recordings/{sid}/share',self.recording_share);a.on_startup.append(self.retention);lib=script_library.routes(a,PREFIX,self,globals());device_tools.routes(a,PREFIX,self,globals(),lib);endpoint_security.routes(a,PREFIX,self,globals(),lib);certificates.routes(a,PREFIX,self,globals(),lib);local_admin.routes(a,PREFIX,self,globals(),lib);a.router.add_get(PREFIX+'{name}',self.asset);return a
if __name__=='__main__':
 logging.basicConfig(level=logging.INFO,format='%(message)s');web.run_app(Broker().app(),host=BIND,port=PORT,access_log=None)
