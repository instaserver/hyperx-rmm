#!/usr/bin/env python3
"""Root-only release publisher. No endpoint private keys enter the update channel."""
import base64, fcntl, grp, hashlib, json, os, pathlib, re, secrets, shutil, subprocess, sys, tempfile, time
import hxsettings as HXS
from prepare_payload import render_text
import windows_msi
BASE=pathlib.Path('/opt/hyperx-rmm/agent-release'); ROOT=pathlib.Path('/var/lib/hyperx-rmm/agent-release'); SECRET=pathlib.Path('/etc/hyperx-rmm/agent-release'); BOOT=pathlib.Path('/etc/hyperx-rmm/ops/sentinel-enrollment/bootstrap'); AUTH=pathlib.Path('/var/lib/hxsentinel/.ssh/authorized_keys'); GROUP='hxagent-release'
PLATFORMS={'linux':('linux-agent.py','Install-HyperXAgent.sh','linux-install.template','linux-run.py','linux-update.py'), 'windows':('windows-agent.ps1','Install-HyperXAgent.ps1','windows-install.template','windows-run.ps1','windows-update.ps1'), 'macos':('macos-agent.py','Install-HyperXAgent-macOS.sh','macos-install.template','linux-run.py','macos-update.py')}
def b(x):return base64.b64encode(x).decode('ascii')
def run(*args):return subprocess.check_output(args,timeout=30)
def version(s):
    if not isinstance(s,str) or not re.fullmatch(r'(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})',s):raise ValueError('Invalid version')
    return tuple(map(int,s.split('.')))
def payload_version(platform,code):
    pat=rb"\bVERSION='([0-9.]+)'" if platform in ('linux','macos') else rb"\bversion='([0-9.]+)'"
    m=re.findall(pat,code)
    if len(m)!=1:raise ValueError('Invalid payload version marker')
    v=m[0].decode();version(v)
    if not code or len(code)>512*1024:raise ValueError('Payload too large')
    if platform in ('linux','macos'):compile(code,'agent.py','exec')
    return v
def key_material(key):
    pem=run('openssl','pkey','-in',str(key),'-pubout')
    mod=run('openssl','rsa','-in',str(key),'-noout','-modulus').decode().strip().split('=',1)[1]
    if len(mod)!=768:raise ValueError('Signing key must be RSA 3072')
    # The generated key uses the OpenSSL default exponent 65537; reject others.
    details=run('openssl','pkey','-in',str(key),'-text_pub','-noout').decode()
    if 'Exponent: 65537' not in details and 'exponent: 65537' not in details:raise ValueError('Unexpected RSA exponent')
    return pem,('<RSAKeyValue><Modulus>'+b(bytes.fromhex(mod))+'</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>').encode()
def envelope(platform,v,code,key):
    raw=json.dumps(dict(schema=1,platform=platform,version=v,payload=b(code)),separators=(',',':')).encode()
    sig=subprocess.run(['openssl','dgst','-sha256','-sign',str(key)],input=raw,capture_output=True,check=True,timeout=30).stdout
    return json.dumps(dict(manifest=b(raw),signature=b(sig)),separators=(',',':')).encode()
def build_installer(platform,code,pins,boot,public,base=BASE):
    _,_,template,runner,updater=PLATFORMS[platform]
    text=(base/template).read_text()
    for name,data in [('KNOWN',pins),('BOOT',boot),('AGENT',code),('RUNNER',render_text((base/runner).read_text()).encode()),('UPDATER',render_text((base/updater).read_text()).encode()),('SIGNING',public)]:
        marker='__'+name+'__'
        if text.count(marker)!=1:raise ValueError('Invalid template marker '+marker)
        text=text.replace(marker,b(data))
    return text.encode()
def publish(source,refresh=False):
    os.umask(0o077); gid=grp.getgrnam(GROUP).gr_gid
    with (SECRET/'publish.lock').open('a+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        key=SECRET/'signing.key'; public=key_material(key)
        pins='\n'.join(HXS.SERVER_ADDRESS+' '+' '.join(p.read_text().split()[:2]) for p in sorted(pathlib.Path('/etc/ssh').glob('ssh_host_*_key.pub'))).encode()+b'\n'
        if not pins.strip():raise ValueError('No SSH host pins')
        boot=None
        if BOOT.is_file():
            blob=run('ssh-keygen','-y','-f',str(BOOT)).decode().split()[1]
            # Disabled enrollment never blocks signed updates to existing agents.
            if any(line.endswith('ssh-ed25519 '+blob+' sentinel-bootstrap') for line in AUTH.read_text().splitlines()):boot=BOOT.read_bytes()
        current=ROOT/'current'; old=None
        if current.is_symlink():old=json.loads((current/'release.json').read_text())
        if refresh and not old:raise ValueError('No existing release')
        stage=pathlib.Path(tempfile.mkdtemp(prefix='.stage-',dir=ROOT)); versions={}; hashes={}
        try:
            for i,(platform,(filename,installer,*_)) in enumerate(PLATFORMS.items()):
                code=(current/filename if refresh else source/filename).read_bytes(); v=payload_version(platform,code); versions[platform]=v; hashes[platform]=hashlib.sha256(code).hexdigest()
                if old and platform in old['versions']:   # a platform new in this release (macOS) has nothing to compare
                    if version(v)<version(old['versions'][platform]):raise ValueError('Downgrade refused')
                    if v==old['versions'][platform] and hashes[platform]!=old['hashes'][platform]:raise ValueError('Changed payload requires a new version')
                (stage/filename).write_bytes(code); (stage/(platform+'.json')).write_bytes(envelope(platform,v,code,key))
                if boot is not None:(stage/installer).write_bytes(build_installer(platform,code,pins,boot,public[1] if platform=='windows' else public[0]))
            # HX MASS DEPLOYMENT 1.0: the same Windows installer as an MSI for Intune, Group Policy and msiexec. Never
            # blocks a release: without wixl, or if it fails, agents still update and the one-line install still works.
            msi=None
            if boot is not None and windows_msi.available():
                try:msi=windows_msi.build((stage/PLATFORMS['windows'][1]).read_bytes(),versions['windows'],stage/windows_msi.FILENAME)
                except (OSError,ValueError,subprocess.SubprocessError) as e:print('Windows MSI not built:',e)
            elif boot is not None:print('Windows MSI not built: install the wixl package (apt install wixl)')
            if len(set(versions.values()))!=1:raise ValueError('Publish matching Windows, Linux and macOS versions')
            (stage/'release.json').write_text(json.dumps(dict(schema=1,versions=versions,hashes=hashes,enrollment_downloads=boot is not None,windows_msi=msi,published=int(time.time())),indent=2)+'\n')
            for p in stage.iterdir():os.chown(p,0,gid);os.chmod(p,0o640)
            os.chown(stage,0,gid);os.chmod(stage,0o750)
            target=ROOT/('release-'+versions['linux']+'-'+secrets.token_hex(5));os.rename(stage,target)
            link=ROOT/('.current-'+secrets.token_hex(5));link.symlink_to(target.name);os.replace(link,current)
            # Retain no old bootstrap-bearing installers on the served channel.
            for p in ROOT.glob('release-*'):
                if p!=target and p.is_dir() and not p.is_symlink():shutil.rmtree(p)
            print('Published',versions['linux'],'to stable channel')
        finally:
            if stage.exists():shutil.rmtree(stage)
def proxy_probe(path,edge=False,head=False):
    # Through this server's own proxy, from its LAN address (an agent network address, as agents connect).
    args=['curl','--noproxy','*','--proto','=https','--resolve',HXS.OPS_HOST.split(':')[0]+':443:'+(HXS.SERVER_IP or '127.0.0.1'),'--max-time','15','-sS']
    import hxtls
    tls=hxtls.load()
    if tls:args+=['-k','--pinnedpubkey','sha256//'+tls['spki_sha256']]  # the self-signed certificate, pinned
    if edge:args+=['-H','CF-Ray: hyperx-probe']
    if head:args+=['-I','-o','/dev/null','-w','%{http_code}']
    else:args+=['-f']
    return run(*args,HXS.OPS_URL+path)
def verify_proxy(enabled):
    expected=json.loads((ROOT/'current/release.json').read_text())
    observed=json.loads(proxy_probe('/agents/stable/release.json'))
    if observed!=expected:raise ValueError('Proxy did not return current release metadata')
    msi=('/deploy/windows.msi',) if expected.get('windows_msi') else ()
    for path in ('/deploy/linux','/deploy/debian','/deploy/debain','/deploy/ubuntu','/deploy/windows','/deploy/macos')+msi:
        if proxy_probe(path,head=True)!=(b'200' if enabled else b'403'):raise ValueError('Unexpected proxy status for '+path)
        if proxy_probe(path,edge=True,head=True)!=b'403':raise ValueError('Cloudflare header guard failed for '+path)
    if proxy_probe('/agents/stable/release.json',edge=True,head=True)!=b'403':raise ValueError('Cloudflare update path guard failed')
    print('Trusted TLS proxy, expected route statuses and Cloudflare-header denial verified from '+HXS.SERVER_NAME+'. External isolation still requires operator verification.')
def main():
    if os.geteuid()!=0:raise SystemExit('Root required')
    cmd=sys.argv[1] if len(sys.argv)>1 else 'status'
    if cmd=='publish' and len(sys.argv)==3:publish(pathlib.Path(sys.argv[2]))
    elif cmd=='refresh-installers':publish(BASE,True)
    elif cmd=='status':
        data=json.loads((ROOT/'current/release.json').read_text());data['deployment_enabled']=(SECRET/'deployment.enabled').is_file();print(json.dumps(data,indent=2))
    elif cmd=='verify-proxy':verify_proxy((SECRET/'deployment.enabled').is_file())
    elif cmd in ('enable-deployment','disable-deployment'):
        if cmd=='enable-deployment' and sys.argv[2:]!=['--confirm-private']:
            raise SystemExit('First verify internal-only routing, Cloudflare path blocks and external denial. Then use enable-deployment --confirm-private.')
        flag=SECRET/'deployment.enabled'
        if cmd=='enable-deployment':
            if flag.exists():raise SystemExit('Deployment already enabled; run verify-proxy or disable-deployment first.')
            verify_proxy(False)
            fd,p=tempfile.mkstemp(dir=SECRET);os.fchown(fd,0,grp.getgrnam(GROUP).gr_gid);os.fchmod(fd,0o640);os.close(fd);os.replace(p,flag)
            try:verify_proxy(True)
            except BaseException:flag.unlink(missing_ok=True);raise
            print('LAN enrollment downloads enabled. Keep Cloudflare routes blocked.')
        else:
            flag.unlink(missing_ok=True);print('Enrollment downloads disabled; signed updates continue.')
    else:raise SystemExit('Usage: hxagent-release status|publish DIRECTORY|refresh-installers|verify-proxy|enable-deployment --confirm-private|disable-deployment')
if __name__=='__main__':main()
