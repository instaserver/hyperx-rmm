#!/usr/bin/env python3
"""Read-only agent fleet snapshot. No credentials or release payloads exported."""
import json, math, pathlib, re, sys, time
sys.path.insert(0,'/opt/hyperx-rmm/ops/sentinel')
VERSION='1.0.0'
ROOT=pathlib.Path('/var/lib/hyperx-rmm/ops')
RELEASE=pathlib.Path('/var/lib/hyperx-rmm/agent-release/current/release.json')
ENABLED=pathlib.Path('/etc/hyperx-rmm/agent-release/deployment.enabled')
LEGACY=pathlib.Path('/etc/hyperx-rmm/ops/compliance.json')
VER=re.compile(r'(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\Z')
HOST=re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
STATES=('current','update_available','offline','awaiting_heartbeat','not_enrolled','ahead','unknown')

PRODUCT=pathlib.Path('/opt/hyperx-rmm/RELEASE.json')

def labels():
    """Agent update number -> release label shown on screens (for example 1.0.0 -> 1.0.0-Build001)."""
    try:
        m=json.loads(PRODUCT.read_text()).get('agent_labels')
        return {k:v for k,v in m.items() if isinstance(k,str) and isinstance(v,str) and len(v)<=40} if isinstance(m,dict) else {}
    except (OSError,ValueError,AttributeError):return {}

def ver(value):
    return tuple(map(int,value.split('.'))) if isinstance(value,str) and VER.fullmatch(value) else None

def stamp(value):
    return value if type(value) in (float,int) and math.isfinite(value) and value>=0 else None

def fresh(r,now,limit):
    if not isinstance(r,dict):return False
    received,sampled=stamp(r.get('received')),stamp(r.get('sampled'))
    return received is not None and sampled is not None and 0<=now-received<=limit and -300<=now-sampled<=limit+300

def release_info(manifest,enabled,now):
    if not isinstance(manifest,dict) or manifest.get('schema')!=1:return dict(available=False,versions={},published=None,deployment_enabled=None)
    versions=manifest.get('versions'); published=stamp(manifest.get('published'))
    if not isinstance(versions,dict) or any(ver(versions.get(k)) is None for k in ('linux','windows')) or published is None or published>now+300:
        return dict(available=False,versions={},published=None,deployment_enabled=None)
    # A release published before macOS support has no macOS version.
    return dict(available=True,versions={k:versions[k] for k in ('linux','windows','macos') if ver(versions.get(k)) is not None},published=published,deployment_enabled=bool(enabled and manifest.get('enrollment_downloads') is True))

# HX OS REPORT: operating system name for All Devices.
def os_short(v):
    m=re.match(r'(\d+)(?:\.(\d+))?',v)
    return '.'.join(x for x in m.groups() if x) if m else v

def os_label(kind,o):
    """Short name ('Debian 13', 'Ubuntu 24.04', 'Proxmox VE 9.1', 'Windows Server 2022', 'Windows 11') and the full
    description shown on hover. (None, None) until the agent reports it (agents that do not report it yet)."""
    o=o if isinstance(o,dict) else {}
    g=lambda k:' '.join(o[k].split()) if isinstance(o.get(k),str) else ''
    if kind=='windows':
        cap=re.sub(r'^Microsoft\s+','',g('caption')); build=g('build')
        if not cap:return None,None
        detail=' '.join(x for x in (cap,g('display_version'),'(build '+build+')' if build else '') if x)
        m=re.search(r'\bWindows Server (\d{4}(?: R2)?)\b',cap)
        if m:return 'Windows Server '+m.group(1),detail
        m=re.search(r'\bWindows (\d+(?:\.\d)?)\b',cap)
        if m:
            v=m.group(1)
            # Some Windows 11 builds still call themselves Windows 10; build 22000 is the first Windows 11.
            if v=='10' and build.isdigit() and int(build)>=22000:v='11'
            return 'Windows '+v,detail
        return cap[:60],detail
    if kind=='macos':  # HX MACOS 1.0: 'macOS 15.2', 'macOS Sequoia 15.2 (24C101)'
        v=g('version_id')
        return ('macOS '+os_short(v),g('pretty') or 'macOS '+v) if v else (None,None)
    if kind=='linux':
        pretty,name,ver,product,pv=g('pretty'),re.sub(r'\s+GNU/Linux$','',g('name')),g('version_id'),g('product'),g('product_version')
        if product and pv:return product+' '+os_short(pv),product+' '+pv+(' on '+pretty if pretty else '')
        detail=pretty or ' '.join(x for x in (name,ver) if x) or None
        if name and ver:return name+' '+os_short(ver),detail
        if pretty:return re.sub(r'\s+GNU/Linux\b','',pretty)[:60],detail
        if name:return name[:60],detail
    return None,None

def build(expected,registered,reports,patches,manifest,enabled,now,limit,names=None):
    release=release_info(manifest,enabled,now);rows=[]
    names=labels() if names is None else names
    if release['available']:release['label']=names.get(release['versions'].get('linux'))
    for host,kind in sorted({**expected,**registered}.items()):
        r=reports.get(host); r=r if isinstance(r,dict) and r.get('host')==host and r.get('kind')==kind and r.get('mode')=='heartbeat' else {}
        enrolled=host in registered; received=stamp(r.get('received')); online=enrolled and fresh(r,now,limit)
        v=r.get('version') if ver(r.get('version')) is not None else None
        target=release['versions'].get(kind); relation='unknown'
        if v and target:
            relation='current' if ver(v)==ver(target) else 'update_available' if ver(v)<ver(target) else 'ahead'
        state= 'not_enrolled' if not enrolled else 'awaiting_heartbeat' if not r else 'offline' if not online else relation
        patch=patches.get(host); patch=patch if isinstance(patch,dict) and patch.get('host')==host and patch.get('kind')==kind and patch.get('mode')=='patch' else {}
        patch_state='not_reported'
        if enrolled and patch: patch_state='stale' if not fresh(patch,now,9*3600) else 'successful' if patch.get('ok') is True else 'failed'
        os_name,os_detail=os_label(kind,r.get('os')) if enrolled else (None,None)
        rows.append(dict(name=host,kind=kind,os=os_name,os_detail=os_detail,expected=host in expected,enrolled=enrolled,online=online,status=state,reported_version=v if enrolled else None,target_version=target,reported_label=names.get(v) if enrolled and v else None,target_label=names.get(target),last_seen=received if enrolled else None,patch_status=patch_state,patch_received=stamp(patch.get('received')) if enrolled else None))
    counts={s:sum(r['status']==s for r in rows) for s in STATES}
    counts.update(total=len(rows),expected=len(expected),enrolled=sum(r['enrolled'] for r in rows),online=sum(r['online'] for r in rows),outstanding=len(rows)-counts['current'])
    return dict(schema=1,version=VERSION,sampled=now,heartbeat_seconds=limit,collection_ok=True,release=release,counts=counts,agents=rows)

def read_manifest(p):
    try:return p.read_json(RELEASE,65536)
    except (OSError,ValueError,TypeError):return None

def collect():
    import protocol as p
    import collector
    now=time.time()
    try:
        cfg=collector.settings(); expected=dict(cfg['expected'])
        if LEGACY.exists():
            legacy=p.read_json(LEGACY)
            for kind in ('linux','windows'):
                for host in legacy.get(kind,[]):
                    if isinstance(host,str) and HOST.fullmatch(host):expected[host]=kind
        registered=p.enrolled()
        reports={h:p.report(h,'heartbeat') for h in registered};patches={h:p.report(h,'patch') for h in registered}
        if registered!=p.enrolled():raise ValueError('Enrollment registry changed during collection; retry')
        data=build(expected,registered,reports,patches,read_manifest(p),ENABLED.is_file(),time.time(),cfg['heartbeat_seconds'])
    except Exception:
        # Never keep presenting a previous healthy snapshot as current on registry/collector failure.
        data=dict(schema=1,version=VERSION,sampled=now,collection_ok=False,error='Fleet registry or configuration unavailable; see collector journal',release=release_info(None,False,now),counts={},agents=[])
        p.atomic(ROOT/'agent-fleet.json',json.dumps(data,allow_nan=False),0o644)
        raise
    p.atomic(ROOT/'agent-fleet.json',json.dumps(data,allow_nan=False),0o644)
    print('Agent Fleet:',data['counts']['enrolled'],'enrolled;',data['counts']['current'],'reported current;',data['counts']['outstanding'],'outstanding')
if __name__=='__main__':collect()
