"""Linux agent channel policy (HX LINUX AGENT CHANNEL 1.0): root-controlled host allowlist, never browser input.

The remote terminal, Script Library runs and device tools reach a Linux device through its agent when the device has
no SSH trust for the broker (sshd refuses root logins, or the trust lease is off): a signed, single-use shell_open or
script_open ticket makes the agent open one more connection over its enrolled SSH identity, and Command hands that
stream to the Remote broker. This file decides which Linux devices may be asked: /etc/hyperx-rmm/remote/linux-agent.json
({"enabled": true, "hosts": "all"} or a list of host names); linux-agent.disabled next to it turns it off everywhere.
"""
import json, pathlib, re, stat
NAME=re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
CONF=pathlib.Path('/etc/hyperx-rmm/remote')
POLICY=CONF/'linux-agent.json'
DISABLED=CONF/'linux-agent.disabled'
MIN_AGENT=(1,9,0)
VERSION=re.compile(r'(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\Z')
WIRE=re.compile(r'(?:shell|script)_open:[0-9a-f]{32}\Z')
TOKEN=re.compile(r'[0-9a-f]{32}\Z')

def agent_version_ok(value):
    return isinstance(value,str) and bool(VERSION.fullmatch(value)) and tuple(map(int,value.split('.')))>=MIN_AGENT

def load(policy=None):
    p=POLICY if policy is None else policy
    s=p.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_nlink!=1 or s.st_mode&0o022 or s.st_size>65536:raise ValueError('Unsafe Linux agent channel policy file')
    d=json.loads(p.read_bytes())
    if not isinstance(d,dict) or set(d)!={'enabled','hosts'} or type(d['enabled']) is not bool:raise ValueError('Invalid Linux agent channel policy')
    if d['hosts']=='all':return d
    if not isinstance(d['hosts'],list) or len(d['hosts'])>500:raise ValueError('Invalid Linux agent channel policy')
    if not all(isinstance(h,str) and NAME.fullmatch(h) for h in d['hosts']) or len(set(d['hosts']))!=len(d['hosts']):raise ValueError('Invalid Linux agent channel host list')
    return d

def allowed(host,policy=None,disabled=None):
    """True for a host covered by an enabled, root-owned policy ("all" or an explicit list)."""
    try:
        if not isinstance(host,str) or not NAME.fullmatch(host) or (DISABLED if disabled is None else disabled).exists():return False
        d=load(policy)
        return d['enabled'] is True and (d['hosts']=='all' or host in d['hosts'])
    except (OSError,ValueError,TypeError,AttributeError):return False
