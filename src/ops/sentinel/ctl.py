#!/usr/bin/env python3
import base64, os, pathlib, pwd, subprocess, sys, tempfile
import protocol as p
BASE=pathlib.Path(__file__).resolve().parent; SECRET=pathlib.Path('/etc/hyperx-rmm/ops/sentinel-enrollment')
def authwrite(lines):
    user=pwd.getpwnam('hxsentinel');p.atomic(p.AUTH,'\n'.join(lines)+'\n',owner=(user.pw_uid,user.pw_gid))
def export(rotate=False):
    SECRET.mkdir(mode=0o700,exist_ok=True);os.chmod(SECRET,0o700)
    key=SECRET/'bootstrap'
    with p.locked():
        lines,agents,boots=p.registry()
        if not rotate and key.exists():
            blob=p.key_blob(subprocess.check_output(['ssh-keygen','-y','-f',str(key)],text=True));p.need(boots==[blob],'Enrollment disabled or key mismatch; use rotate-enrollment')
        else:
            p.need(rotate or not boots,'Existing enrollment key unavailable; rotate explicitly')
            with tempfile.TemporaryDirectory(dir=SECRET) as t:
                path=pathlib.Path(t)/'key';subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-C','sentinel-bootstrap','-f',str(path)],check=True)
                blob=p.key_blob(path.with_suffix('.pub').read_text());os.replace(path,key)
            authwrite([l for l in lines if not p.BOOT.fullmatch(l)]+[f'restrict,command="/usr/bin/python3 {p.BIN} enroll" ssh-ed25519 {blob} sentinel-bootstrap'])
    # HyperX RMM: the enrollment key is all this writes. Installers are built by agent-release/release.py and
    # offered in the agent enrollment wizard (Phase 2); the old standalone installers are gone.
    print('Enrollment key ready:',key)
def main():
    p.need(os.geteuid()==0,'Root required');os.umask(0o077)
    cmd=sys.argv[1] if len(sys.argv)>1 else 'status'
    if cmd in ('export','rotate-enrollment'):export(cmd=='rotate-enrollment')
    elif cmd=='disable-enrollment':
        with p.locked():authwrite([l for l in p.registry()[0] if not p.BOOT.fullmatch(l)])
        print('New enrollment disabled; existing agents unchanged')
    elif cmd=='status':
        _,agents,boots=p.registry();print('Enrollment:', 'enabled' if boots else 'disabled');print('Agents:',len(agents));
        for h,r in sorted(agents.items()):print(h,r['kind'])
    elif cmd in ('revoke','allow-replacement'):
        p.need(len(sys.argv)==3 and p.HOST.fullmatch(sys.argv[2]),'Specify the host name in capitals');h=sys.argv[2];deny=p.HOME/'revoked.txt'
        with p.locked():
            lines,agents,_=p.registry();revoked=set(p.read_text(deny).splitlines()) if deny.exists() else set()
            if cmd=='revoke':
                revoked.add(h);p.atomic(deny,'\n'.join(sorted(revoked))+'\n',0o644);authwrite([l for l in lines if not (m:=p.ENTRY.fullmatch(l)) or m[1]!=h]);print('Revoked',h)
            else:
                p.need(h not in agents,'Revoke current identity first');revoked.discard(h);p.atomic(deny,'\n'.join(sorted(revoked))+'\n',0o644)
                for mode in ('heartbeat','patch'):(p.INBOX/(h+'.'+mode+'.json')).unlink(missing_ok=True)
                print('Replacement enrollment permitted:',h)
    else:raise ValueError('Usage: hxsentinelctl status|export|rotate-enrollment|disable-enrollment|revoke HOST|allow-replacement HOST')
if __name__=='__main__':
    try:main()
    except (ValueError,OSError) as e:raise SystemExit(str(e))
