"""Native Windows password SSH: verified enrolled host key, never agent-based login."""
import base64,json,os,stat,struct,time,subprocess
import hxsettings as HXS
# HyperX Ops ran a password-SSH pilot on one named Windows host before the agent shell existed. HX RMM uses the
# agent shell on every Windows host, so no host is a pilot (None turns the password route off everywhere).
PILOT=None
def key(v):
 if not isinstance(v,str) or len(v)>200:raise ValueError('Invalid SSH public key')
 parts=v.split(' ')
 if len(parts)!=2 or parts[0]!='ssh-ed25519':raise ValueError('Ed25519 required')
 raw=base64.b64decode(parts[1],validate=True)
 if len(raw)!=51 or raw[:19]!=struct.pack('>I',11)+b'ssh-ed25519'+struct.pack('>I',32):raise ValueError('Bad key blob')
 return 'ssh-ed25519 '+base64.b64encode(raw).decode()
def regular(p):
 s=p.lstat()
 if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_nlink!=1 or s.st_mode&0o022 or s.st_size>4096:raise ValueError('Unsafe pin file')
 return p
def paths(host,managed):return managed/('win-'+host+'.json'),managed/('win-'+host+'.known_hosts')
def report(host,kind,r,registry,conf,managed,put):
 if host!=PILOT or kind!='windows' or r.get('host')!=host or r.get('kind')!=kind or r.get('phase')!='windows_password_ready' or r.get('agent_version') not in ('1.0.0','1.1.0','1.2.0','1.3.0','1.4.0','1.5.0','1.6.0','1.7.0','1.8.0','1.9.0','1.9.1','2.0.0','2.0.1','2.0.2'):raise ValueError('Not authorized pilot')
 item=registry.get(host,{})
 if item.get('kind')!=kind or not item.get('key'):raise ValueError('No enrolled identity')
 identity=item['key'];pin=key(r.get('host_key'));path,known=paths(host,managed)
 if (conf/'windows-password.disabled').exists():return {'ok':False}
 # Do not silently replace host or enrolled device identity, including existing manual pins.
 old=json.loads(regular(path).read_text()) if path.exists() else None
 if old and (old.get('identity')!=identity or old.get('host_key')!=pin or old.get('status')=='identity_changed'):
  old.update(status='identity_changed',ready_until=0);put(path,json.dumps(old));return {'ok':False}
 manual=conf/'windows'/(host+'.known_hosts')
 expected=HXS.host_address(host)+' '+pin+'\n'
 if manual.exists() and regular(manual).read_text()!=expected:return {'ok':False}
 manual=conf/'known_hosts'
 if manual.is_file():
  result=subprocess.run(['/usr/bin/ssh-keygen','-F',HXS.host_address(host),'-f',str(manual)],capture_output=True,text=True,timeout=5)
  if result.returncode not in (0,1):raise ValueError('Cannot check pre-existing host pin')
  for line in result.stdout.splitlines():
   a=line.split()
   if not line.startswith('#') and (len(a)<3 or a[0].startswith('@') or (a[1]=='ssh-ed25519' and key(' '.join(a[1:3]))!=pin)):return {'ok':False}
 now=int(time.time());put(known,expected);put(path,json.dumps(dict(identity=identity,host_key=pin,status='ready',ready_until=now+180)));return {'ok':True}
def route(host,conf,now):
 if host!=PILOT or (conf/'windows-password.disabled').exists():raise ValueError('Password SSH disabled')
 path,known=paths(host,conf/'managed');d=json.loads(regular(path).read_text());pin=key(d['host_key'])
 if d.get('status')!='ready' or type(d.get('ready_until')) is not int or not 5<d['ready_until']-now<=180:raise ValueError('Windows SSH readiness expired')
 if regular(known).read_text()!=HXS.host_address(host)+' '+pin+'\n':raise ValueError('Host key pin mismatch')
 return str(known),pin
