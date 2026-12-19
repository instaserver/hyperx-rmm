#!/usr/bin/env python3
import json,os,select,signal,socket,sys
# HX WINDOWS AGENT SHELL 2.4.0
import protocol as p
# HX INVENTORY 1.0: software inventories are larger than heartbeats; every mode is still validated field by field.
REPORT_MAX=1048576
def shell_stream(head,host,kind):
    # Windows agent PowerShell stream, a macOS agent script stream (HX MACOS MANAGEMENT 1.0), or a Linux agent terminal
    # or script stream (HX LINUX AGENT CHANNEL 1.0). Identity comes from the forced command, never from the agent's claim.
    r=json.loads(head.decode('utf-8'));p.need(isinstance(r,dict) and r.get('mode')=='shell_attach' and r.get('host')==host and r.get('kind')==kind and kind in ('windows','macos','linux') and p.enrolled().get(host)==kind,'Agent identity mismatch')
    s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.settimeout(10);s.connect('/run/hyperx-command/agent.sock');s.sendall(json.dumps(dict(host=host,kind=kind,request=r),allow_nan=False).encode()+b'\n')
    signal.alarm(7200+300);s.setblocking(True);s.settimeout(None);watch=[0,s];out=sys.stdout.buffer.raw if hasattr(sys.stdout.buffer,'raw') else sys.stdout.buffer
    while s in watch:
        for f in select.select(watch,[],[],60)[0]:
            if f==0:
                b=os.read(0,65536)
                if b:s.sendall(b)
                else:watch.remove(0);s.shutdown(socket.SHUT_WR)
            else:
                b=s.recv(65536)
                if not b:watch.remove(s);break
                v=memoryview(b)
                while v:v=v[os.write(1,v):]
signal.alarm(20)
try:
    raw=b''
    while b'\n' not in raw and len(raw)<=REPORT_MAX:
        b=os.read(0,65536)
        if not b:break
        raw+=b
    head,sep,rest=raw.partition(b'\n')
    if len(sys.argv)==4 and sys.argv[1]=='report' and sep and not rest and b'"shell_attach"' in head:
        shell_stream(head,sys.argv[2],sys.argv[3]);sys.exit(0)
    while len(raw)<=REPORT_MAX:
        b=os.read(0,65536)
        if not b:break
        raw+=b
    p.need(len(raw)<=REPORT_MAX,'Report too large');r=json.loads(raw.decode('utf-8-sig'));p.need(isinstance(r,dict),'Invalid request')
    if sys.argv[1:]==['enroll']:
        if r=={'probe':True}:
            p.need(bool(p.registry()[2]),'Enrollment disabled');print('Sentinel enrollment available')
        else:print('Enrolled '+p.enroll(r))
    elif len(sys.argv)==4 and sys.argv[1]=='report':
        host,kind=sys.argv[2:]
        if r.get('mode') in ('command_poll','command_result','command_wait','command_accept','remote_trust'):
            p.need(r.get('host')==host and r.get('kind')==kind and p.enrolled().get(host)==kind,'Agent identity mismatch')
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
                signal.alarm(65);s.settimeout(55 if r.get('mode')=='command_wait' else 10);s.connect('/run/hyperx-command/agent.sock');s.sendall(json.dumps(dict(host=host,kind=kind,request=r),allow_nan=False).encode()+b'\n')
                with s.makefile('rb') as f: reply=f.readline(65537)
            p.need(0<len(reply)<=65536,'Invalid broker response');obj=json.loads(reply);p.need(isinstance(obj,dict) and 'error' not in obj,'Broker rejected request');print(json.dumps(obj))
        elif r.get('mode')=='help_status':   # HX HELP 1.0.0: end-user settings and this device's requests
            p.need(r.get('host')==host and r.get('kind')==kind and set(r)<={'mode','host','kind'},'Agent identity mismatch')
            print(json.dumps(p.help_status(host,kind),separators=(',',':')))
        elif r.get('mode')=='av_status':   # HX ANTIVIRUS 1.0: policy and signatures for the agent's protection engine
            p.need(r.get('host')==host and r.get('kind')==kind and set(r)<={'mode','host','kind','have'},'Agent identity mismatch')
            sys.stdout.write(json.dumps(p.av_status(host,kind,r),separators=(',',':')));sys.stdout.flush()
        else:print('Accepted '+p.receive(r,host,kind))
    else:raise ValueError('Invalid receiver mode')
except (ValueError,KeyError,TypeError,OSError):
    print('Sentinel rejected request (identity, registry, or report validation)',file=sys.stderr);sys.exit(1)
