"""Windows remote access: approved account + pinned SSH host key, never arbitrary destinations."""
import base64, json, pathlib, re, stat, struct, os
import hxsettings as HXS
NAME=re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
# Windows OpenSSH accepts domain\\user. Use -l instead of embedding it in host.
ACCOUNT=re.compile(r'(?:[a-z0-9][a-z0-9_.-]{0,31}\\)?[a-z0-9][a-z0-9_.-]{0,63}\Z')
def account(value):
    if not isinstance(value,str) or not ACCOUNT.fullmatch(value) or value.split('\\')[-1] in ('system','administrator','guest','krbtgt'):
        raise ValueError('Use an explicitly approved named Windows account (lowercase, optionally domain\\user)')
    return value

def host_key(value):
    if not isinstance(value,str) or len(value)>200:raise ValueError('Invalid public host key')
    parts=value.split()
    if len(parts)!=2 or parts[0]!='ssh-ed25519':raise ValueError('Ed25519 public host key required')
    raw=base64.b64decode(parts[1],validate=True)
    if len(raw)!=51 or raw[:19]!=struct.pack('>I',11)+b'ssh-ed25519'+struct.pack('>I',32):raise ValueError('Invalid Ed25519 key blob')
    return 'ssh-ed25519 '+base64.b64encode(raw).decode()

def regular(p,owner=None,private=False):
    s=p.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or (owner is not None and s.st_uid!=owner) or s.st_mode & (0o077 if private else 0o022):raise ValueError('Unsafe file permissions')
    return p

def profile(host,conf,home):
    """Return approved immutable connection description; never use browser-provided login or address."""
    if not isinstance(host,str) or not NAME.fullmatch(host):raise ValueError('Invalid enrolled device')
    p=conf/'windows'/ (host+'.json'); raw=regular(p,0).read_bytes()
    if len(raw)>4096:raise ValueError('Oversized profile')
    d=json.loads(raw)
    if set(d)!={'enabled','account','host_key'} or d['enabled'] is not True:raise ValueError('Windows access not approved')
    user=account(d['account']); pin=host_key(d['host_key']); known=conf/'windows'/(host+'.known_hosts')
    expected=HXS.host_address(host)+' '+pin+'\n'
    if regular(known,0).read_bytes()!=expected.encode():raise ValueError('Host pin does not match approved profile')
    key=regular(home/'windows'/host,private=True)
    if key.stat().st_uid!=os.geteuid():raise ValueError('Unexpected SSH identity owner')
    return (user,str(known),str(key),pin)
