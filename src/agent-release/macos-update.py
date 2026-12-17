#!/usr/bin/env python3
# HyperX RMM macOS agent: signed update check (the Linux updater with the macOS channel).
import base64, fcntl, json, os, pathlib, re, ssl, subprocess, sys, tempfile, urllib.request
BASE=pathlib.Path('/opt/hyperx-agent'); URL='__HX_OPS_URL__/agents/stable/macos.json'; LIMIT=2*1024*1024
# The server's self-signed certificate while it has one (empty once the URL has a publicly trusted certificate).
# The server sends its current certificate over the authenticated SSH command channel when it changes (tls.json).
PINNED='__HX_TLS_PEM_B64__'
def tls():
    c=ssl.create_default_context()
    # python.org's Python on macOS has no CA store of its own until 'Install Certificates' ran: add the system's.
    if os.path.isfile('/etc/ssl/cert.pem'): c.load_verify_locations(cafile='/etc/ssl/cert.pem')
    pem=base64.b64decode(PINNED).decode('ascii') if PINNED else ''
    try:
        d=json.loads((BASE/'tls.json').read_text())
        if isinstance(d,dict) and isinstance(d.get('pem'),str): pem=d['pem']
    except (OSError,ValueError): pass
    if pem:
        c.load_verify_locations(cadata=pem); c.verify_flags|=getattr(ssl,'VERIFY_X509_PARTIAL_CHAIN',0x80000)
    return c
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): raise ValueError('Redirect refused')
def ver(s):
    if not isinstance(s,str) or not re.fullmatch(r'(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})',s): raise ValueError('Invalid version')
    return tuple(map(int,s.split('.')))
def code_version(raw):
    m=re.findall(rb"\bVERSION='([0-9.]+)'",raw)
    if len(m)!=1: raise ValueError('Missing or ambiguous agent version')
    return m[0].decode()
def decode(blob, pub, directory):
    env=json.loads(blob); raw=base64.b64decode(env['manifest'],validate=True); sig=base64.b64decode(env['signature'],validate=True)
    if len(raw)>LIMIT or len(sig)!=384: raise ValueError('Invalid release envelope')
    (directory/'manifest').write_bytes(raw); (directory/'signature').write_bytes(sig)
    subprocess.run(['openssl','dgst','-sha256','-verify',str(pub),'-signature',str(directory/'signature'),str(directory/'manifest')],check=True,capture_output=True,timeout=15)
    m=json.loads(raw)
    if m['schema']!=1 or m['platform']!='macos': raise ValueError('Wrong release platform/schema')
    ver(m['version']); code=base64.b64decode(m['payload'],validate=True)
    if len(code)>512*1024 or code_version(code)!=m['version']: raise ValueError('Agent payload/version invalid')
    compile(code,'agent.py','exec'); return m['version'],code
def main():
    os.umask(0o077)
    if (BASE/'updates.disabled').exists(): print('Updates disabled'); return
    if not (BASE/'id_ed25519').is_file() or (BASE/'bootstrap').exists(): print('Enrollment incomplete'); return
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=tls()))
    with opener.open(URL,timeout=15) as r: blob=r.read(LIMIT+1)
    if len(blob)>LIMIT: raise ValueError('Release too large')
    current=BASE/'agent.py'
    # Verify before taking the exclusive lock; routine checks never contend with scans.
    with tempfile.TemporaryDirectory(dir=BASE,prefix='.update-') as td:
        d=pathlib.Path(td); version,code=decode(blob,BASE/'release-signing.pem',d)
        if ver(version)<=ver(code_version(current.read_bytes())): return
        with (BASE/'update.lock').open('a+b') as lock:
            try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError: print('New release available; agent busy, retry next minute'); return
            if (BASE/'updates.disabled').exists() or (BASE/'bootstrap').exists(): return
            old=current.read_bytes()
            if ver(version)<=ver(code_version(old)): return
            candidate=d/'candidate.py'; candidate.write_bytes(code)
            subprocess.run([sys.executable,str(candidate),'heartbeat'],check=True,timeout=180)
            backup=d/'previous.py'; backup.write_bytes(old); os.replace(backup,BASE/'agent.previous.py'); os.replace(candidate,current)
            print('Agent updated to',version)
if __name__=='__main__':
    try: main()
    except Exception as e: print('Update failed; current agent retained:',str(e),file=sys.stderr); sys.exit(1)
