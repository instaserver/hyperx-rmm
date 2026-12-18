#!/usr/bin/env python3
"""Native HyperX Operations. Independent source collection."""
import argparse, concurrent.futures, getpass, http.server, json, math, os, pathlib, re, socket, sqlite3, sys, time, urllib.parse, urllib.request
from datetime import datetime
from contextlib import closing
import hxsettings as HXS
ROOT=pathlib.Path(os.getenv('HX4_STATE','/var/lib/hyperx-rmm/ops'))
APP=pathlib.Path(__file__).resolve().parent
CONF=pathlib.Path('/etc/hyperx-rmm/ops/config.json')
# HyperX RMM: the optional Proxmox integration keeps its tokens in the hxproxmox connector only. The collector reads
# cluster, HA, host, storage and backup data through the connector's read-only relay (root only, fixed paths).
PROXMOX_SOCK='/run/hyperx-proxmox/control.sock'
def proxmox_request(data,timeout=45):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(timeout); s.connect(PROXMOX_SOCK); s.sendall(json.dumps(data).encode()+b'\n')
        with s.makefile('rb') as f: return json.loads(f.readline(24*1024*1024+65536))
_PX={'at':0,'v':None}
def proxmox_state():
    """{'pve': connected, 'pbs': connected}; asked at most every 20 s. Not installed or not running: neither."""
    if _PX['v'] is not None and 0<=time.time()-_PX['at']<20: return _PX['v']
    try:
        r=proxmox_request({'action':'status'},10); v={'pve':r.get('configured') is True,'pbs':(r.get('pbs') or {}).get('configured') is True,'status':r}
    except Exception: v={'pve':False,'pbs':False,'status':None}
    _PX.update(at=time.time(),v=v); return v
def proxmox_read(target,path):
    r=proxmox_request({'action':'read','target':target,'path':path},40)
    if not isinstance(r,dict) or 'data' not in r: raise RuntimeError((r or {}).get('error') if isinstance(r,dict) else 'Proxmox read failed')
    return r['data']
def pve_endpoints():
    # Compatibility name: truthy when Proxmox VE is connected.
    return ['connector'] if proxmox_state()['pve'] else []
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw): return None
OPENER=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
def get(url,headers=None,form=None):
    req=urllib.request.Request(url,headers=headers or {},data=urllib.parse.urlencode(form).encode() if form is not None else None)
    with OPENER.open(req,timeout=5) as r: return json.loads(r.read(8*1024*1024))
def number(v):
    try:
        if isinstance(v,bool): return None
        x=float(v); return x if math.isfinite(x) and x>=0 else None
    except (ValueError,TypeError): return None
def pct(v):
    v=number(v); return v if v is not None and v<=100 else None
def text(v,default='Unknown'):
    return str(v)[:240] if isinstance(v,(str,int,float)) and not isinstance(v,bool) else default
def level(v,warning=80): return 'unknown' if v is None else 'critical' if v>=90 else 'warning' if v>=warning else 'healthy'
def alert_level(v,kind):
    # Settings -> Warnings & thresholds: kind is cpu, memory or disk (device resources) or capacity (storage).
    import hxalerts
    return hxalerts.tiered(v,'storage.capacity_warning','storage.capacity_critical') if kind=='capacity' else hxalerts.tiered(v,'resource.%s_warning'%kind,'resource.%s_critical'%kind)
def state(v):
    s=str(v).lower()
    if s == '🔵 replication in progress': return 'healthy'
    if any(x in s for x in ('🔴','attention','critical','failed','no quorum','unavailable','offline','degraded','faulted','expired','low space','mount missing','suspended','removed','inactive','unavail')): return 'critical'
    if any(x in s for x in ('🟡','🟠','warning','late','stale','pending','syncing')): return 'warning'
    if any(x in s for x in ('⚪','unknown','partial','not configured','disabled','check manager','n/a')): return 'unknown'
    if any(x in s for x in ('🟢','healthy','quorate','online','success','active','current','idle')) or s=='ok': return 'healthy'
    return 'unknown'
def worst(states):
    return next((x for x in ('critical','warning','unknown','healthy') if x in states),'unknown')
def env():
    from native import config
    return config()['credentials']
def resolve(v,e):
    if not isinstance(v,str): return v
    m=re.fullmatch(r'\{\{(HOMEPAGE_(?:VAR|FILE)_[A-Za-z0-9_]+)\}\}',v)
    if m:
        val=e.get(m[1]); return None if m[1].startswith('HOMEPAGE_FILE_') else val
    return v if '{{' not in v else None
def httpsbase(v):
    u=urllib.parse.urlsplit(v or '')
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.query or u.fragment: raise ValueError('Trusted HTTPS endpoint required')
    return v.rstrip('/')
def safe_link(v):
    if not isinstance(v,str): return None
    try:
        u=urllib.parse.urlsplit(v)
        if u.scheme not in ('https','http') or not u.hostname or u.username or u.password or u.query or '\\' in v or any(ord(c)<32 for c in v): return None
        return v[:500]
    except ValueError: return None
def homepage(e):
    # Compatibility function name only; reads independent Ops configuration.
    # RMM 1.0: links come from the Application directory editor (hxappdir), which falls back to this file's list.
    from native import config
    import hxappdir
    return config()['widgets'],hxappdir.links()

def cap(kind,name,used=None,total=None,status='OK',usage=None,detail=''):
    used,total=number(used),number(total); usage=pct(usage)
    if usage is None and total and used is not None and used<=total: usage=round(100*used/total,2)
    return dict(kind=kind,name=text(name),used=used,total=total,percent=usage,status=text(status),level=worst([alert_level(usage,'capacity'),state(status)]),detail=text(detail,''))
def pve_extra(e):
    out={'storage':[],'guests':None,'status':'Unknown'}
    if not pve_endpoints(): return out
    def api(path):
        try: return proxmox_read('pve',path)
        except Exception: return None
    guests=api('/cluster/resources?type=vm')
    if isinstance(guests,list):
        g=[x for x in guests if x.get('type') in ('qemu','lxc') and x.get('template') not in (1,'1',True)]
        out['guests']={k:{'running':sum(x.get('status')=='running' for x in g if x.get('type')==k),'total':sum(x.get('type')==k for x in g)} for k in ('qemu','lxc')}
    nodes=api('/cluster/status')
    if not isinstance(nodes,list): return out
    rows=[x for x in nodes if x.get('type')=='node' and x.get('name')]; partial=not bool(rows)
    for node in rows:
        name=node['name']
        if node.get('online') not in (1,'1',True): out['storage'].append(cap('ZFS',name,status='Node offline')); partial=True; continue
        pools=api('/nodes/'+urllib.parse.quote(name,safe='')+'/disks/zfs')
        if isinstance(pools,list) and not pools: continue  # a node without ZFS (LVM, Ceph, ...): nothing to show
        if not isinstance(pools,list): out['storage'].append(cap('ZFS',name,status='Unknown')); partial=True; continue
        for p in pools:
            used=number(p.get('alloc')); total=number(p.get('size')); free=number(p.get('free'))
            if used is None and total is not None and free is not None and free<=total: used=total-free
            if total is None and used is not None and free is not None: total=used+free
            health=text(p.get('health',p.get('status')))
            out['storage'].append(cap('ZFS',name+' / '+text(p.get('name')),used,total,health,detail='Physical ZFS pool allocation'))
    out['status']='Partial' if partial else 'OK'; return out

def pbs_extra(e,widgets):
    if not proxmox_state()['pbs']: return []
    try:
        rows=proxmox_read('pbs','/status/datastore-usage')
        if not isinstance(rows,list) or not rows: raise ValueError()
        return [cap('PBS',text(x.get('store',x.get('name'))),x.get('used'),x.get('total'),'Unknown' if x.get('error') else 'OK',detail='PBS datastore usage') for x in rows]
    except Exception: return [cap('PBS','Proxmox Backup Server',status='Unknown',detail='API unavailable or permission denied')]
# Phase 5 integrations (optional; set up on Administration -> Integrations). Each returns nothing when not set up.
def _configured(mod):
    try: return __import__(mod).configured()
    except Exception: return False
def synology_extra():
    import hxsynology
    return hxsynology.collect(cap)
def mirror_extra():
    import hxmirror
    return hxmirror.collect(cap)
def ups_extra():
    import hxups
    return hxups.dashboard()
def portainer_extra():
    """Running and total containers over every Docker environment Portainer lists (its own snapshot counts)."""
    p=pathlib.Path(os.environ.get('HX_INTEGRATIONS_DIR','/etc/hyperx-rmm/integrations'))/'portainer.json'
    if not p.exists(): return None
    sys.path.insert(0,'/opt/hyperx-rmm/command') if '/opt/hyperx-rmm/command' not in sys.path else None
    import integrations
    envs=integrations.Portainer.configured().call('/endpoints')
    if not isinstance(envs,list): return None
    running=total=0; seen=False
    for e in envs:
        snaps=e.get('Snapshots') if isinstance(e,dict) else None
        if not isinstance(snaps,list) or not snaps or not isinstance(snaps[-1],dict): continue
        sn=snaps[-1]; r=sn.get('RunningContainerCount'); st=sn.get('StoppedContainerCount')
        if type(r) is int and type(st) is int and r>=0 and st>=0: running+=r; total+=r+st; seen=True
    return {'running':running,'total':total} if seen else None

def native_snapshot():
    import native
    return native.source(sys.modules[__name__])

def scrub(d,ts,now):
    summary=d.get('summary',{}); p=d.get('pve',{}); pom=d.get('pom',{}); npm=d.get('npm',{})
    servers=[]
    for r in d.get('servers',[]):
        cpu,ram,disk=[pct(r.get(k)) for k in ('cpu','memory','disk')]
        lev=worst([alert_level(cpu,'cpu'),alert_level(ram,'memory'),alert_level(disk,'disk'),state(r.get('status'))]); servers.append(dict(name=text(r.get('name')),status=text(r.get('status')),level=lev,cpu=cpu,memory=ram,disk=disk,disk_mount=text(r.get('disk_mount'))))
    jobs=[]
    for r in p.get('replication_jobs',[]):
        lev=r.get('level'); lev=lev if lev in ('healthy','warning','critical','disabled','unknown','unconfigured') else 'unknown'
        # HyperX V4: routine replication is activity, not a warning
        # Only the exact normal runtime state qualifies; late, initial, failed,
        # retrying, missing failure counters and unknown recovery points do not.
        if (lev == 'warning' and r.get('status') == 'Syncing'
                and r.get('running') is True and number(r.get('fail_count')) == 0
                and number(r.get('last_sync')) and r['last_sync'] != '0'):
            lev = 'replicating'
        jobs.append({**{k:text(r.get(k),'—') for k in ('name','vm_name','vmid','id','source','target','schedule','status','last_sync_label','label')},'level':lev,'last_sync':number(r.get('last_sync')),'age_seconds':number(r.get('age_seconds')),
                     'expected_seconds':number(r.get('expected_seconds')),'expected_source':r.get('expected_source') if r.get('expected_source') in ('default','template','vm') else None,'template':r.get('template') is True,'note':text(r.get('note'),'')})
    for job in jobs:
        if job['level']=='replicating':
            job['status']='Replication in progress'
            job['label']=job['label'].replace('🟡 Syncing','🔵 Replication in progress',1)
    counts={k:sum(j['level']==k for j in jobs) for k in ('healthy','warning','critical','disabled','unknown','unconfigured','replicating')}
    # V3 aggregates ordinary syncing into its Warning label. Clear only that
    # known source of the warning, not resource warnings or incomplete results.
    if (summary.get('state') == '🟠 Warning' and number(summary.get('warning')) == 0
            and p.get('replication_warning') is True and counts['replicating']
            and not counts['warning'] and not counts['critical']):
        summary=dict(summary, state='🔵 Replication in progress')
    return dict(sampled_at=now,source_epoch=ts,summary={k:text(summary.get(k)) for k in ('state','online','updated')},servers=servers,replication=jobs,replication_counts=counts,cluster={k:text(p.get(k)) for k in ('quorum','nodes','ha','replication','zfs','state')},ha=[{'name':text(x.get('name')),'label':text(x.get('label'))} for x in p.get('ha_rows',[])],pom={k:text(pom.get(k)) for k in ('state','sync','current','next','last','rx','elapsed','published','repository','activity')},npm={k:text(npm.get(k)) for k in ('state','enabled','disabled','total','certificates')})

def dbopen(read=False):
    path=ROOT/'history.sqlite3'; con=sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=5) if read else sqlite3.connect(path,timeout=10)
    con.row_factory=sqlite3.Row
    if not read:
        con.executescript('''CREATE TABLE IF NOT EXISTS metrics(ts INTEGER, name TEXT, metric TEXT, value REAL, PRIMARY KEY(name,metric,ts)); CREATE INDEX IF NOT EXISTS metrics_ts ON metrics(ts); CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts INTEGER, severity TEXT, subject TEXT, message TEXT); CREATE INDEX IF NOT EXISTS events_ts ON events(ts); CREATE TABLE IF NOT EXISTS observed(key TEXT PRIMARY KEY,value TEXT); CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT);''')
    return con

def record(con,s,now):
    last=con.execute("SELECT value FROM meta WHERE key='source_epoch'").fetchone(); fresh=s['source_epoch'] is not None and (not last or float(last[0])!=s['source_epoch'])
    initial=not con.execute("SELECT 1 FROM meta WHERE key='initialized'").fetchone()
    def event(sev,subject,msg): con.execute('INSERT INTO events(ts,severity,subject,message) VALUES(?,?,?,?)',(int(now),sev,subject,msg))
    def change(key,value,sev,subject,msg,first=False):
        value=str(value); old=con.execute('SELECT value FROM observed WHERE key=?',(key,)).fetchone()
        if (old and old[0]!=value) or (not old and first): event(sev,subject,msg)
        con.execute('INSERT OR REPLACE INTO observed VALUES(?,?)',(key,value))
    if initial: event('unknown','HyperX RMM','Monitoring started; history begins now')
    change('collector','online' if s['source_epoch'] else 'offline','healthy' if s['source_epoch'] else 'critical','HyperX RMM collector','Telemetry restored' if s['source_epoch'] else 'Telemetry unavailable or stale')
    if fresh:
        stamp=int(s['source_epoch'])
        # HyperX fast refresh: history cadence independent of live events
        last_sample=con.execute("SELECT value FROM meta WHERE key='history_last_sample_epoch'").fetchone()
        # On first upgrade, honor the newest existing server history sample.
        previous=int(last_sample[0]) if last_sample else con.execute("SELECT max(ts) FROM metrics WHERE metric IN ('cpu','memory','disk')").fetchone()[0]
        sample_due=previous is None or stamp-previous>=60
        sampled=False
        for r in s['servers']:
            if r.get('telemetry_source')=='HyperX RMM Agent': continue
            for metric in ('cpu','memory','disk'):
                if sample_due and r[metric] is not None:
                    con.execute('INSERT OR IGNORE INTO metrics VALUES(?,?,?,?)',(stamp,r['name'],metric,r[metric]))
                    sampled=True
            change('server:'+r['name'],r['level'],r['level'],r['name'],'Resource health changed to '+r['level'])
        if sampled:
            con.execute("INSERT OR REPLACE INTO meta VALUES('history_last_sample_epoch',?)",(str(stamp),))
        for j in s['replication']:
            key=j['id'] if j['id']!='—' else j['name']; change('rep:'+key,j['level'],j['level'],j['name'],'Replication state: '+j['status'])
            if j['last_sync'] and j['level'] not in ('unknown','disabled','unconfigured'):
                change('sync:'+key,int(j['last_sync']),'healthy',j['name'],'New successful replication timestamp observed')
        for k in ('quorum','ha','zfs'):
            v=s['cluster'][k]; change('cluster:'+k,v,state(v),'Cluster '+k,v)
        for key,v in [('NPM API',s['npm']['state'])]+([('Mirror health',s['pom'].get('state')),('Mirror synchronization',s['pom'].get('sync'))] if s.get('pom') else []): change(key,v,state(v),key,v)
        con.execute("INSERT OR REPLACE INTO meta VALUES('source_epoch',?)",(str(s['source_epoch']),))
    # Use actual agent receipt time, independently of the source snapshot cadence.
    for r in s['servers']:
        io=r.pop('_io',None) or {}  # disk performance goes to the history only, never into the snapshot
        if r.get('telemetry_source')!='HyperX RMM Agent': continue
        if r.get('metric_epoch') is not None:
            for metric in ('cpu','memory','disk'):
                if r[metric] is not None: con.execute('INSERT OR IGNORE INTO metrics VALUES(?,?,?,?)',(int(r['metric_epoch']),r['name'],metric,r[metric]))
            con.executemany('INSERT OR IGNORE INTO metrics VALUES(?,?,?,?)',[(int(r['metric_epoch']),r['name'],k,v) for k,v in io.items()])
        change('server:'+r['name'],r['level'],r['level'],r['name'],'Resource health changed to '+r['level'])
    for r in (s.get('ups') or {}).get('rows',[]): change('ups:'+r['name'],r['label'].replace(', charging',''),r['level'],'UPS '+r['name'],r['label'])
    if s.get('storage_epoch'):
        for r in s['storage']:
            n=r['kind']+' / '+r['name']
            if r['percent'] is not None: con.execute('INSERT OR IGNORE INTO metrics VALUES(?,?,?,?)',(int(s['storage_epoch']),n,'capacity',r['percent']))
            change('storage:'+n,r['level'],r['level'],n,'Capacity alerts excluded by policy' if r.get('capacity_alert_excluded') else 'Storage health: '+r['level'])
    con.execute("INSERT OR REPLACE INTO meta VALUES('initialized','1')")
    # Hourly and daily rollups keep long history; raw samples and their retention follow Settings -> Metric history.
    import hxhistory; hxhistory.rollup(con,now,'metrics','name')
    cutoff=int(now-31*86400); con.execute('DELETE FROM events WHERE ts<?',(cutoff,)); con.execute('DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 15000)')
    con.execute("INSERT OR REPLACE INTO meta VALUES('snapshot',?)",(json.dumps(s,ensure_ascii=False,allow_nan=False),)); con.commit()

def follow_certificate():
    # Certificates are managed in Nginx Proxy Manager. Pin whatever this server's proxy serves for the HyperX RMM
    # URL while it is not publicly trusted; agents receive changes over their SSH channel.
    try:
        import hxtls
        state=hxtls.refresh(urllib.parse.urlsplit(HXS.OPS_URL).hostname)
        if state in ('changed','public'): print('HyperX RMM certificate: '+state)
    except Exception as e: print('Certificate check skipped: '+type(e).__name__)

def collect():
    follow_certificate()
    d,ts,errors=native_snapshot(); now=time.time(); s=scrub(d,ts,now); s['native_errors']=errors; s['source']='HyperX RMM Agent'; s['integrations']={'proxmox':bool(pve_endpoints()),'pbs':proxmox_state()['pbs']}
    from sentinel.resource_bridge import overlay, config_threshold
    overlay(s,now,config_threshold(pathlib.Path('/etc/hyperx-rmm/ops/sentinel.json')))
    from native import config as native_config
    existing={r['name'] for r in s['servers']}
    for name in native_config()['expected']:
        if name not in existing: s['servers'].append(dict(name=name,status='Agent not reporting',level='critical',cpu=None,memory=None,disk=None,disk_mount='Unknown',telemetry_source='HyperX RMM Agent'))
    try: e=env(); widgets,links=homepage(e); s['links']=links; s['links_state']='OK'
    except Exception: e={}; widgets={}; s['links']=[]; s['links_state']='Unknown'
    cfg=json.loads(CONF.read_text()) if CONF.exists() else {}
    with closing(dbopen()) as con:
        prev=con.execute("SELECT value FROM meta WHERE key='snapshot'").fetchone(); old=json.loads(prev[0]) if prev else {}
        # Storage and supplementary endpoints only once every five minutes; no old readings on a failed refresh.
        if old.get('storage_epoch') and 0<=now-old['storage_epoch']<300:
            for k in ('storage','storage_epoch','guests','containers','extra_state'): s[k]=old.get(k)
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
                pve=ex.submit(pve_extra,e); pbs=ex.submit(pbs_extra,e,widgets)
                syn=ex.submit(synology_extra); port=ex.submit(portainer_extra)  # Phase 5 integrations
                
                def result(f,default):
                    try: return f.result()
                    except Exception: return default
                px=result(pve,{'storage':[],'guests':None,'status':'Unknown'}); s.update(storage=px['storage']+result(pbs,[]),storage_epoch=now,guests=px['guests'],containers=None,extra_state=px['status'])
                s['storage']+=result(syn,[]); s['containers']=result(port,None)
                if not px['storage'] and pve_endpoints() and px['status']!='OK': s['storage'].insert(0,cap('ZFS','Proxmox pools',status='Unknown'))
        # The package mirror is read on every collection (live sync progress, like HyperX Ops); one small GET.
        try: s['pom'],mrows=mirror_extra()
        except Exception: s['pom'],mrows={},[]
        s['storage']=[r for r in (s['storage'] or []) if r.get('kind')!='Mirror']+mrows
        try: s['ups']=ups_extra()  # UPS (NUT): the UPS monitor in hxcommand keeps the live state; read it on every collection
        except Exception: s['ups']=None
        s['integrations'].update(synology=_configured('hxsynology'),mirror=_configured('hxmirror'),portainer=s.get('containers') is not None,ups=bool(s['ups']))
        s['overall']=worst(([state(s['summary']['state']),state(s['npm']['state'])]+([state(s['pom'].get('state'))] if s['pom'] else [])+([state(s['cluster']['state']),state(s['cluster']['quorum']),state(s['cluster']['ha']),state(s['cluster']['zfs']),state(s['cluster']['replication']),state(s['extra_state'])] if pve_endpoints() else []) if ts else ['critical'])+[r['level'] for r in s['servers']]+[r['level'] for r in s['storage']]+[r['level'] for r in (s.get('ups') or {}).get('rows',[])]+[j['level'] for j in s['replication'] if j['level'] not in ('disabled','unconfigured')]+(['unknown'] if (pve_endpoints() and s['guests'] is None) or s['links_state']!='OK' else []))
        if s['overall']=='healthy' and s['replication_counts'].get('replicating'):
            s['overall']='replicating'
        if s['overall']=='replicating':
            s['summary']['state']='🔵 Replication in progress'
        try: s['hosts'],s['hosts_epoch'],s['hosts_state']=hosts_collect(e,old,now) # HX OPS HOSTS 1.0.0
        except Exception: s['hosts'],s['hosts_epoch'],s['hosts_state']=[],now,'Proxmox host data unavailable'
        record(con,s,now)
    (ROOT/'history.sqlite3').chmod(0o644)
    try:
        import compliance  # Protection & compliance page: certificates and agent patch scans
        compliance.collect(ROOT,sys.modules[__name__],bool(pve_endpoints()))
    except Exception as x: print('Compliance collection failed: '+type(x).__name__)
    print('HyperX RMM collection: '+s['overall']+'; direct source issues: '+str(len(errors)))

def snapshot():
    with closing(dbopen(True)) as con:
        row=con.execute("SELECT value FROM meta WHERE key='snapshot'").fetchone()
        if not row: raise ValueError()
        s=json.loads(row[0]); now=time.time(); s['server_now']=now
        s['fresh']=s['source_epoch'] is not None and 0<=now-s['source_epoch']<=180 and 0<=now-s['sampled_at']<=180
        if not s['fresh']:
            s['overall']='critical'; s['servers']=[]; s['replication']=[]; s['replication_counts']={}; s['cluster']={}; s['ha']=[]; s['pom']={}; s['npm']={}; s['summary']={}; s['storage']=[]; s['guests']=None; s['containers']=None; s['ups']=None
        elif not s.get('storage_epoch') or not 0<=now-s['storage_epoch']<=600: s['storage']=[]; s['guests']=None; s['containers']=None; s['overall']=worst([s['overall'],'unknown'])
        for r in s['servers']:
            if r.get('telemetry_source')=='HyperX RMM Agent' and r.get('metric_epoch') is not None and not 0<=now-r['metric_epoch']<=s.get('agent_heartbeat_seconds',240):
                import hxalerts
                lev=hxalerts.level('agent.offline'); r.update(cpu=None,memory=None,disk=None,disk_mount='Unknown',level=lev,status='Agent stale',metric_epoch=None)
                if lev!='healthy': s['overall']=worst([s['overall'],lev])
        if not s['fresh'] or not 0<=now-(number(s.get('hosts_epoch')) or 0)<=HOSTS_MAX_AGE: s['hosts']=[]; s['hosts_state']='Proxmox host data stale' if s.get('hosts_epoch') else s.get('hosts_state','Not collected yet') # HX OPS HOSTS 1.0.0
        s['events']=[dict(x) for x in con.execute('SELECT ts,severity,subject,message FROM events ORDER BY id DESC LIMIT 40')]
        s['series']=[dict(x) for x in con.execute("SELECT DISTINCT name,metric FROM metrics WHERE metric NOT LIKE 'io:%' ORDER BY name,metric")]  # disk performance: device page
        import hxhistory; s['history_start']=hxhistory.oldest(con); s['history_retention']=hxhistory.load()
        # HX compliance extension: separate read-only data, independent of live health.
        try:
            comp=json.loads((ROOT/'compliance.json').read_text())
            if not 0<=now-comp['sampled']<=1800: comp={'sampled':comp.get('sampled'),'stale':True}
        except FileNotFoundError: comp=None  # no compliance source yet (new install)
        except Exception: comp={'stale':True}
        s['compliance']=comp
        s['fleet']=fleet_summary(now)
        return s

FLEET_KEYS=('name','kind','online','status','reported_version','target_version','last_seen','patch_status')
def fleet_summary(now):
    """Enrolled agents for the overview: counts, release and one short row per device (from the Agent Fleet file)."""
    try:
        f=json.loads((ROOT/'agent-fleet.json').read_text())
        if f.get('collection_ok') is not True or not 0<=now-number(f.get('sampled'))<=600: return None
        rows=[{k:a.get(k) for k in FLEET_KEYS} for a in f.get('agents',[]) if isinstance(a,dict) and a.get('enrolled') is True][:500]
        rel=f.get('release') if isinstance(f.get('release'),dict) else {}
        return dict(sampled=f['sampled'],counts=f.get('counts') or {},agents=rows,
                    release=dict(versions=rel.get('versions') or {},deployment_enabled=rel.get('deployment_enabled') is True))
    except (OSError,ValueError,TypeError,AttributeError): return None

def history(name,metric,days):
    # 24 hours to 30 days from the samples; 90 days, a year and five years from the hourly and daily rollups (hxhistory).
    import hxhistory
    if days not in hxhistory.RANGES or metric not in ('cpu','memory','disk','capacity') or not name or len(name)>240: raise ValueError()
    with closing(dbopen(True)) as con: return hxhistory.series(con,name,metric,days,time.time())

def device_history(name,days):
    """The device page's Performance tab: CPU, memory and disk performance (total and each disk) for one range,
    bucketed like /api/history. Values come as lists, one per bucket from `start` every `step` seconds."""
    import hxhistory
    if days not in hxhistory.RANGES or not name or len(name)>240: raise ValueError()
    now=time.time(); since=int(now)-days*86400
    def pack(x): return dict(avg=[None if p['avg'] is None else round(p['avg'],3) for p in x['points']],peak=[None if p['peak'] is None else round(p['peak'],3) for p in x['points']])
    with closing(dbopen(True)) as con:
        found=set()
        # Which disks this device has reported in the range: the daily rollup (small) and the newest raw samples.
        for q,args in (("SELECT DISTINCT metric FROM metrics_day WHERE name=? AND ts>=? AND metric LIKE 'io:%'",(name,since//86400*86400)),
                       ("SELECT DISTINCT metric FROM metrics WHERE name=? AND ts>=? AND metric LIKE 'io:%'",(name,int(now)-7200))):
            try: found.update(m for (m,) in con.execute(q,args))
            except sqlite3.OperationalError: pass  # no rollups yet on a new install
        cpu=hxhistory.series(con,name,'cpu',days,now)
        out=dict(name=name,days=days,step=cpu['step'],source=cpu['source'],start=cpu['points'][0]['ts'] if cpu['points'] else None,
                 cpu=pack(cpu),memory=pack(hxhistory.series(con,name,'memory',days,now)),total=None,disks=[])
        disks=sorted({m.split(':',2)[2] for m in found if m.count(':')>=2})[:32]
        for disk in ['']+disks:
            series={}
            for field in ('read_mbps','write_mbps','read_iops','write_iops','latency_ms'):
                metric='io:'+field+(':'+disk if disk else '')
                if metric in found: series[field]=pack(hxhistory.series(con,name,metric,days,now))
            if not series: continue
            if disk: out['disks'].append(dict(name=disk,**series))
            else: out['total']=series
        return out

FILES={'/':('index.html','text/html; charset=utf-8'),'/index.html':('index.html','text/html; charset=utf-8'),'/app.js':('app.js','application/javascript; charset=utf-8'),'/style.css':('style.css','text/css; charset=utf-8'),'/manifest.webmanifest':('manifest.webmanifest','application/manifest+json'),'/sw.js':('sw.js','application/javascript'),'/hx-logo.png':('hx-logo.png','image/png'),'/hx-datacenter.png':('hx-datacenter.png','image/png'),'/hx-favicon.ico':('hx-favicon.ico','image/x-icon'),'/icon-192.png':('icon-192.png','image/png'),'/icon-512.png':('icon-512.png','image/png')}
import socket
from identity_session import identity as ops_identity, token as ops_token, read_only as ops_read_only
# (Outside /etc/hyperx-rmm/ops, which the Ops unit makes inaccessible to this service.)
# HX OPS SECURITY 3.1.0: the dashboard and its actions (rolling reboots) follow the same
# administrator-workstation list as sign-in. The mode is chosen at install time by a probe through
# Nginx Proxy Manager that proves which client-address header the proxy overwrites (and so cannot be forged).
import ipaddress
ADMIN_ACCESS=pathlib.Path('/etc/hyperx-rmm/ops-access/admin-access.json'); ADMIN_LIST=pathlib.Path('/etc/hyperx-rmm/identity/private-console.json')
EDGE_HEADERS=('CF-Connecting-IP','CF-Connecting-IPv6','CF-Ray','CF-Visitor','CF-Worker','True-Client-IP','CF-Access-Jwt-Assertion')
def client_address(headers,mode):
    if mode=='hx':
        a=headers.get_all('X-HX-Client') or []; b=headers.get_all('X-HX-Transport') or []
        if len(a)!=1 or len(b)!=1: return None
        a=ipaddress.IPv4Address(a[0].strip()); return a if a==ipaddress.IPv4Address(b[0].strip()) else None
    if mode=='real-ip':
        a=headers.get_all('X-Real-IP') or []
        return ipaddress.IPv4Address(a[0].strip()) if len(a)==1 else None
    return None
def client_probe(headers):
    out={}
    for mode in ('hx','real-ip'):
        try: v=client_address(headers,mode); out[mode]=str(v) if v else None
        except ValueError: out[mode]=None
    return out
def admin_access(peer,proxy,headers):
    """True when the request comes from an administrator workstation (or the check is not configured)."""
    try:
        if not ADMIN_ACCESS.exists(): return True
        cfg=json.loads(ADMIN_ACCESS.read_text()); mode=cfg.get('mode')
        if mode=='off': return True
        if mode not in ('hx','real-ip') or peer!=proxy or any(headers.get(x) for x in EDGE_HEADERS): return False
        try: nets=json.loads(ADMIN_LIST.read_text())['admin_ipv4']
        except (OSError,ValueError,KeyError,TypeError): nets=cfg['admin_ipv4']
        if not isinstance(nets,list) or not 1<=len(nets)<=8: return False
        a=client_address(headers,mode)
        return a is not None and any(a in ipaddress.IPv4Network(n,strict=True) for n in nets) and HXS.admin_network(a)
    except Exception: return False

# HX Sentinel 1.1.0 — read-only endpoint
FILES['/sentinel.js']=('sentinel.js','application/javascript; charset=utf-8')
FILES['/sentinel.css']=('sentinel.css','text/css; charset=utf-8')
# HX Agent Fleet 1.0.0 — read-only sanitized snapshot
FILES['/fleet.js']=('fleet.js','application/javascript; charset=utf-8')
FILES['/networks.js']=('networks.js','application/javascript; charset=utf-8')
FILES['/backups.js']=('backups.js','application/javascript; charset=utf-8'); FILES['/backups.css']=('backups.css','text/css; charset=utf-8')
FILES['/notify.js']=('notify.js','application/javascript; charset=utf-8')
FILES['/notify.css']=('notify.css','text/css; charset=utf-8')
FILES['/push.js']=('push.js','application/javascript; charset=utf-8'); FILES['/push.css']=('push.css','text/css; charset=utf-8')  # HX RMM PUSH 1.0.0
# Uptime probes page and Settings -> Metric history
FILES['/probes.js']=('probes.js','application/javascript; charset=utf-8')
FILES['/probes.css']=('probes.css','text/css; charset=utf-8')
FILES['/alerts.js']=('alerts.js','application/javascript; charset=utf-8')
FILES['/fleet.css']=('fleet.css','text/css; charset=utf-8')
# HX OPS HOSTS 1.0.0 BEGIN
# HX OPS HOSTS 1.0.0: Virtualization hosts overview. Read-only Proxmox node status plus the last 15 minutes of each
# node's RRD (1-minute averages: CPU, memory, network, IO wait, load). It uses the Proxmox API token the collector
# already holds for cluster and ZFS status (Sys.Audit); no new privilege, secret or service. It runs in the collector
# only (refreshed at most every 25 s); the web service just serves the stored snapshot. A failed refresh shows as
# unavailable, never as old readings.
HOSTS_REFRESH=25; HOSTS_WINDOW=900; HOSTS_MAX_AGE=180
def hosts_number(v,scale=1.0,top=None):
    v=number(v)
    if v is None: return None
    v=v*scale; return None if top is not None and v>top else round(v,3)
def hosts_row(api,name,online,now):
    row=dict(name=text(name),online=online,level='critical' if not online else 'unknown',status='Node offline' if not online else 'Unavailable',
             uptime=None,cpu=None,cpus=None,cpu_model=None,memory=None,mem_used=None,mem_total=None,swap=None,rootfs=None,iowait=None,
             load=None,pve=None,kernel=None,net_in=None,net_out=None,series=[])
    if not online: return row
    q='/nodes/'+urllib.parse.quote(name,safe='')
    st=api(q+'/status'); rrd=api(q+'/rrddata?timeframe=hour&cf=AVERAGE')
    if isinstance(st,dict):
        mem=st.get('memory') if isinstance(st.get('memory'),dict) else {}; swap=st.get('swap') if isinstance(st.get('swap'),dict) else {}
        root=st.get('rootfs') if isinstance(st.get('rootfs'),dict) else {}; info=st.get('cpuinfo') if isinstance(st.get('cpuinfo'),dict) else {}
        used,total=number(mem.get('used')),number(mem.get('total'))
        kernel=st.get('current-kernel') if isinstance(st.get('current-kernel'),dict) else {}
        load=st.get('loadavg') if isinstance(st.get('loadavg'),list) else []
        row.update(uptime=number(st.get('uptime')),cpu=hosts_number(st.get('cpu'),100,100),cpus=number(info.get('cpus')),cpu_model=text(info.get('model'),None),
                   mem_used=used,mem_total=total,memory=round(100*used/total,2) if used is not None and total and used<=total else None,
                   swap=round(100*number(swap['used'])/number(swap['total']),2) if number(swap.get('used')) is not None and number(swap.get('total')) else None,
                   rootfs=round(100*number(root['used'])/number(root['total']),2) if number(root.get('used')) is not None and number(root.get('total')) else None,
                   iowait=hosts_number(st.get('wait'),100,100),load=[x for x in (number(v) for v in load[:3]) if x is not None] or None,
                   pve=text(st.get('pveversion'),None),kernel=text(kernel.get('release') or st.get('kversion'),None))
    if isinstance(rrd,list):
        pts=[]
        for p in rrd:
            if not isinstance(p,dict): continue
            t=number(p.get('time'))
            if t is None or not now-HOSTS_WINDOW-90<=t<=now+60: continue
            used,total=number(p.get('memused')),number(p.get('memtotal'))
            pts.append(dict(t=int(t),cpu=hosts_number(p.get('cpu'),100,100),memory=round(100*used/total,2) if used is not None and total and used<=total else None,
                            net_in=hosts_number(p.get('netin')),net_out=hosts_number(p.get('netout')),iowait=hosts_number(p.get('iowait'),100,100),load=hosts_number(p.get('loadavg'))))
        pts.sort(key=lambda p:p['t']); row['series']=pts[-16:]
        last=next((p for p in reversed(row['series']) if p['net_in'] is not None or p['net_out'] is not None),None)
        if last: row.update(net_in=last['net_in'],net_out=last['net_out'])
    if isinstance(st,dict):
        row['status']='Online'; row['level']=worst([alert_level(row['cpu'],'cpu'),alert_level(row['memory'],'memory')]+(['unknown'] if not row['series'] else []))
    elif row['series']: row['status']='Node status unavailable'
    return row
def hosts_collect(e,old,now):
    prev=number(old.get('hosts_epoch'))
    if prev and 0<=now-prev<HOSTS_REFRESH and isinstance(old.get('hosts'),list): return old['hosts'],prev,text(old.get('hosts_state'))
    if not pve_endpoints(): return [],now,'Proxmox VE not connected'
    def api(path):
        try: return proxmox_read('pve',path)
        except Exception: return None
    status=api('/cluster/status')
    if not isinstance(status,list): return [],now,'Proxmox cluster status unavailable'
    nodes=sorted(((str(x['name']),x.get('online') in (1,'1',True)) for x in status if isinstance(x,dict) and x.get('type')=='node' and isinstance(x.get('name'),str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,62}',x['name'])),key=lambda x:x[0].upper())
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex: rows=list(ex.map(lambda n:hosts_row(api,n[0],n[1],now),nodes))
    return rows,now,'OK' if rows and all(r['status']=='Online' and r['series'] for r in rows) else 'Partial' if rows else 'No Proxmox nodes reported'
# HX OPS HOSTS 1.0.0 END
# HX OPS PROXMOX 1.0.0: VM status and snapshots. The Proxmox token lives only in the hxproxmox service; Ops relays
# requests to it over a local socket (group hxops-proxmox) and adds the signed-in user for its log.
FILES['/proxmox.js']=('proxmox.js','application/javascript; charset=utf-8')
FILES['/proxmox.css']=('proxmox.css','text/css; charset=utf-8')
FILES['/start.js']=('start.js','application/javascript; charset=utf-8')
FILES['/start.css']=('start.css','text/css; charset=utf-8')
FILES['/pxsetup.js']=('pxsetup.js','application/javascript; charset=utf-8')
FILES['/pxhealth.js']=('pxhealth.js','application/javascript; charset=utf-8') # HX PROXMOX HEALTH 1.0
FILES['/pxhealth.css']=('pxhealth.css','text/css; charset=utf-8')
FILES['/pxnet.js']=('pxnet.js','application/javascript; charset=utf-8') # HX PROXMOX NETWORKS 1.0
FILES['/pxnet.css']=('pxnet.css','text/css; charset=utf-8')
FILES['/pxmanage.js']=('pxmanage.js','application/javascript; charset=utf-8') # HX PROXMOX MANAGEMENT 1.0
FILES['/pxmanage.css']=('pxmanage.css','text/css; charset=utf-8')
FILES['/pxsetup.css']=('pxsetup.css','text/css; charset=utf-8')
# RMM 1.0: product logos, the Application directory and its icon library (Simple Icons, CC0).
for _f in ('hx-brand.js','hx-icons.js','hx-os.js','appdir.js'): FILES['/'+_f]=(_f,'application/javascript; charset=utf-8')
for _f in ('hx-brand.css','appdir.css','enroll.css'): FILES['/'+_f]=(_f,'text/css; charset=utf-8')
FILES['/layout.js']=('layout.js','application/javascript; charset=utf-8'); FILES['/devicehub.js']=('devicehub.js','application/javascript; charset=utf-8'); FILES['/dashboard.js']=('dashboard.js','application/javascript; charset=utf-8'); FILES['/alertcenter.js']=('alertcenter.js','application/javascript; charset=utf-8'); FILES['/layout.css']=('layout.css','text/css; charset=utf-8')  # HX RMM LAYOUT 2.0
# HX DEVICE GROUPS 1.0.0: tags, static and dynamic device groups, custom fields (src/common/hxgroups.py).
FILES['/groups.js']=('groups.js','application/javascript; charset=utf-8')
FILES['/groups.css']=('groups.css','text/css; charset=utf-8')
# HX DEVICE DOCS 1.0.0: notes, runbooks, links and attachments per device (src/common/hxdocs.py).
FILES['/docs.js']=('docs.js','application/javascript; charset=utf-8')
FILES['/docs.css']=('docs.css','text/css; charset=utf-8')
# HX DEVICE TOOLS 1.0.0: the device page's Tools tab (data from the Remote broker, /updates/remote/tools/api/).
FILES['/tools.js']=('tools.js','application/javascript; charset=utf-8')
FILES['/tools.css']=('tools.css','text/css; charset=utf-8')
# HX ENDPOINT SECURITY 1.0.0: Antivirus & encryption card and Protection > Recovery keys (data from the Remote broker, /updates/remote/security/api/).
FILES['/endsec.js']=('endsec.js','application/javascript; charset=utf-8')
FILES['/endsec.css']=('endsec.css','text/css; charset=utf-8')
# HX SSL AUTOMATION 1.0.0: Certificate Management (data from the Remote broker, /updates/remote/certs/api/).
FILES['/certs.js']=('certs.js','application/javascript; charset=utf-8')
FILES['/certs.css']=('certs.css','text/css; charset=utf-8')
# HX LOCAL ADMIN PASSWORDS 1.0.0: Security > Local admin passwords and the device card (data from the Remote broker, /updates/remote/laps/api/).
FILES['/laps.js']=('laps.js','application/javascript; charset=utf-8')
FILES['/laps.css']=('laps.css','text/css; charset=utf-8')
# HX ANTIVIRUS 1.0: Security > HyperX Anti-Virus and the device card (data from HyperX Command, /updates/command/av/api/).
FILES['/av.js']=('av.js','application/javascript; charset=utf-8')
FILES['/av.css']=('av.css','text/css; charset=utf-8')
FILES['/recordings.js']=('recordings.js','application/javascript; charset=utf-8') # HX SESSION RECORDINGS 1.0
FILES['/recordings.css']=('recordings.css','text/css; charset=utf-8')
# HX FILE BACKUP 1.0: the device page's Backup tab (data from HyperX Command, src/command/file_backup.py).
FILES['/filebackup.js']=('filebackup.js','application/javascript; charset=utf-8')
FILES['/filebackup.css']=('filebackup.css','text/css; charset=utf-8')
# HX RMM LAYOUT 2.1: Virtualization › Hosts (every platform, Add host wizard) and Backups › Device backups.
FILES['/navhubs.js']=('navhubs.js','application/javascript; charset=utf-8')
FILES['/navhubs.css']=('navhubs.css','text/css; charset=utf-8')
# HX HELP 1.0.0: help requests from the HyperX Help app on devices (src/common/hxhelp.py).
FILES['/help.js']=('help.js','application/javascript; charset=utf-8')
FILES['/help.css']=('help.css','text/css; charset=utf-8')
# HX ASSET LIFECYCLE 1.0: warranties, licenses, hardware age and refresh planning (src/common/hxlifecycle.py).
FILES['/lifecycle.js']=('lifecycle.js','application/javascript; charset=utf-8')
FILES['/lifecycle.css']=('lifecycle.css','text/css; charset=utf-8')
def lifecycle_view(view,ident,local):
    import hxlifecycle,hxrbac
    out=hxlifecycle.overview()
    if not view.all: # the client switcher or a client-limited role: only these devices, and licenses assigned to them
        out['devices']=[r for r in out['devices'] if view.sees(r['name'])]
        out['licenses']=[l for l in out['licenses'] if any(view.sees(h) for h in l['devices'])]
        out['plan']=hxlifecycle.plan(out['devices'],out['settings'],hxlifecycle.today())
        out['summary']=hxlifecycle.summary(out['devices'],out['licenses'])
    out['read_only']=local or not hxrbac.can(ident,'devices')
    out['settings_read_only']=local or not hxrbac.can(ident,'settings')
    return out
def groups_meta():
    import hxgroups
    return {'colors':list(hxgroups.COLORS),'field_types':list(hxgroups.FIELD_TYPES),'ops':{k:list(v) for k,v in hxgroups.OPS.items()}}
# HX API ACCESS 1.0.0: Administration > API & webhooks (served data comes from HyperX Command).
FILES['/api.js']=('api.js','application/javascript; charset=utf-8')
FILES['/api.css']=('api.css','text/css; charset=utf-8')
# HX AUTOMATION 1.0: workflows (src/common/hxautomation.py). The engine runs as root on hyperx-rmm-automation.timer;
# the dashboard saves workflows and records approval decisions in the shared store.
FILES['/automation.js']=('automation.js','application/javascript; charset=utf-8')
FILES['/automation.css']=('automation.css','text/css; charset=utf-8')
def automation_view(read_only):
    import hxautomation, hxgroups
    out=hxautomation.snapshot()
    try: out['groups']=[{'id':g['id'],'name':g['name'],'kind':g['kind']} for g in hxgroups.snapshot()['groups']]
    except Exception: out['groups']=[]
    try:
        import hxprobes
        out['probes']=[{'id':x['id'],'name':x['name']} for x in hxprobes.load().get('probes',[])]
    except Exception: out['probes']=[]
    try: out['policies']=[{'id':p['id'],'name':p['name']} for p in __import__('hxpolicies').read()[0]] # HX POLICIES 1.0
    except Exception: out['policies']=[]
    out['read_only']=read_only
    return out
# HX POLICIES 1.0: policies (monitors, patch ring, alert routing per client, site or group) and maintenance windows
# (src/common/hxpolicies.py). Sentinel, Patch Center and the automation engine read them.
FILES['/policies.js']=('policies.js','application/javascript; charset=utf-8')
FILES['/policies.css']=('policies.css','text/css; charset=utf-8')
# HX POSTURE 1.0: security posture page.
FILES['/posture.js']=('posture.js','application/javascript; charset=utf-8')
FILES['/posture.css']=('posture.css','text/css; charset=utf-8')
# HX CONFIG CHECKS 1.0: Configuration checks page.
FILES['/checks.js']=('checks.js','application/javascript; charset=utf-8')
FILES['/checks.css']=('checks.css','text/css; charset=utf-8')
# HX INVENTORY 1.0 + HX VULNERABILITY INTELLIGENCE 1.0: software inventory and vulnerability findings, written by
# hyperx-rmm-vuln (ops/vuln/hxvuln.py). Read-only here.
FILES['/vuln.js']=('vuln.js','application/javascript; charset=utf-8')
FILES['/vuln.css']=('vuln.css','text/css; charset=utf-8')
INVENTORY_DB=ROOT/'inventory.db'
def inventory_db():
    if not INVENTORY_DB.exists(): raise FileNotFoundError('No inventory yet')
    con=sqlite3.connect('file:'+str(INVENTORY_DB)+'?mode=ro',uri=True,timeout=5); con.row_factory=sqlite3.Row; return con
def inventory_host(name):
    if not re.fullmatch(r'[A-Z0-9][A-Z0-9-]{0,62}',name or ''): raise ValueError('Invalid device name')
    with closing(inventory_db()) as con:
        h=con.execute('SELECT * FROM hosts WHERE host=?',(name,)).fetchone()
        if not h: return dict(host=name,found=False,packages=[])
        pk=[dict(r) for r in con.execute('SELECT name,version,arch,source,source_version,vendor FROM packages WHERE host=? ORDER BY name COLLATE NOCASE LIMIT 10000',(name,))]
    d=dict(h); d.update(found=True,os=json.loads(d['os'] or '{}'),hardware=json.loads(d['hardware'] or '{}'),hotfixes=json.loads(d['hotfixes'] or '[]'),truncated=bool(d['truncated']),packages=pk)
    return d
def inventory_search(q):
    q=(q or '').strip()
    if not 2<=len(q)<=80 or any(ord(c)<32 for c in q): raise ValueError('Search for 2 to 80 characters')
    like='%'+q.replace('\\','\\\\').replace('%','\\%').replace('_','\\_')+'%'
    with closing(inventory_db()) as con:
        rows=[dict(r) for r in con.execute("SELECT p.host,h.kind,p.name,p.version,p.vendor,p.source FROM packages p JOIN hosts h ON h.host=p.host WHERE p.name LIKE ? ESCAPE '\\' OR p.source LIKE ? ESCAPE '\\' ORDER BY p.name COLLATE NOCASE,p.host LIMIT 2001",(like,like))]
    return dict(query=q,rows=rows[:2000],truncated=len(rows)>2000)
# HX REPORTS 1.0: scheduled PDF and CSV reports (src/common/hxreports.py). The dashboard saves schedules and builds
# downloads; hyperx-rmm-reports.timer (root) sends them by e-mail.
# HX CLIENTS 1.0: what a role limited to clients may read (filtered to its devices); everything else is refused.
CLIENT_ROUTES=('/api/clients','/api/status','/api/agent-fleet','/api/posture','/api/checks','/api/vulnerabilities','/api/inventory',
               '/api/inventory/host','/api/inventory/search','/api/groups','/api/docs','/api/docs/counts','/api/docs/file','/api/history',
               '/api/device-history','/api/alerts','/api/help','/api/help/screenshot','/api/lifecycle','/api/lifecycle/device','/api/psa',
               '/api/itdocs','/api/itdocs/search')
HOST_ROUTES={'/api/help/screenshot':'host','/api/lifecycle/device':'host','/api/inventory/host':'name','/api/docs':'host','/api/docs/file':'host','/api/history':'name','/api/device-history':'name'}   # one device, named in the query
CLIENT_KINDS={'/api/status':'status','/api/agent-fleet':'fleet','/api/posture':'posture','/api/checks':'checks','/api/vulnerabilities':'vulnerabilities'}
FILES['/clients.js']=('clients.js','application/javascript; charset=utf-8'); FILES['/clients.css']=('clients.css','text/css; charset=utf-8')
# HX PORTAL 1.0: the client portal's accounts and settings (Administrators), and the technicians' phone app at /m/.
FILES['/portaladmin.js']=('portaladmin.js','application/javascript; charset=utf-8'); FILES['/portaladmin.css']=('portaladmin.css','text/css; charset=utf-8')
for _p in ('/m','/m/'): FILES[_p]=('mobile.html','text/html; charset=utf-8')
FILES['/mobile.js']=('mobile.js','application/javascript; charset=utf-8'); FILES['/mobile.css']=('mobile.css','text/css; charset=utf-8'); FILES['/mobile.webmanifest']=('mobile.webmanifest','application/manifest+json')
FILES['/reports.js']=('reports.js','application/javascript; charset=utf-8')
# HX PSA 1.0: tickets, time entries, SLA timers and the per-client billing summary (src/common/hxpsa.py).
FILES['/psa.js']=('psa.js','application/javascript; charset=utf-8'); FILES['/psa.css']=('psa.css','text/css; charset=utf-8')
# HX ACCOUNTING 1.0: billable time to QuickBooks Online, QuickBooks Desktop and Xero as import files (src/common/hxaccounting.py).
FILES['/accounting.js']=('accounting.js','application/javascript; charset=utf-8'); FILES['/accounting.css']=('accounting.css','text/css; charset=utf-8')
# HX IT DOCS 1.0: knowledge base, client documents, checklists and the password vault (src/common/hxitdocs.py).
FILES['/itdocs.js']=('itdocs.js','application/javascript; charset=utf-8'); FILES['/itdocs.css']=('itdocs.css','text/css; charset=utf-8')
def itdocs_scopes(who):
    # The person's Scope for each IT documentation permission (None: not held), so the page marks what they may do.
    import hxitdocs, hxrbac
    if not who: return {}
    s=hxitdocs.scope_of(who)
    return {k:(s if hxrbac.can(who,p,hxrbac.STOP) else None) for k,p in (('docs','itdocs'),('reveal','passwords'),('edit','passwords.edit'))}
def psa_billing_allowed(session):
    # The billing summary shows rates and amounts for every client: not for roles limited to clients or device groups.
    import hxrbac
    r=hxrbac.role_of(session); return r.get('clients') is None and r.get('groups') is None
FILES['/reports.css']=('reports.css','text/css; charset=utf-8')
def report_download(q):
    """(file name, MIME type, bytes) for Reports > Download: one PDF, or CSV (a ZIP when more than one report)."""
    import hxreports
    one=lambda k,d='':(q.get(k,[d])[0] or d)[:200]
    kinds=[k for k in one('kinds').split(',') if k]; fmt=one('format','pdf'); freq=one('frequency','weekly')
    if fmt not in hxreports.FORMATS or freq not in hxreports.FREQUENCIES: raise hxreports.Error('Invalid report request')
    report=hxreports.build(kinds,one('group') or None,freq)
    items=hxreports.files(report,[fmt])
    if len(items)==1: return items[0]
    return hxreports.bundle(items,'hyperx-reports-csv-'+time.strftime('%Y-%m-%d')+'.zip')
PROXMOX_POST=('snapshot','delete','verify','setup','settings','link','forget','pbs_setup','pbs_forget','net_label','manage_setup','manage_forget','zfs_create','zfs_destroy','vlan_create','vlan_delete')
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.0'
    def store_failed(self, what):
        # The reply names the journal, so the reason has to be there: the traceback goes to stderr (journald).
        import traceback
        sys.stderr.write('%s %s: %s\n%s'%(self.command,urllib.parse.urlsplit(self.path).path,what,traceback.format_exc())); sys.stderr.flush()
        self.lifecycle_reply({'error':what+'; see the hyperx-rmm-ops journal'},503)
    def lifecycle_reply(self, obj, status=200):
        raw=json.dumps(obj).encode(); self.send_response(status); self.send_header('Content-Type','application/json'); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Content-Length',str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def proxmox_get(self,u):
        q=urllib.parse.parse_qs(u.query); name=u.path[len('/api/proxmox/'):]
        try:
            if name=='status': d={'action':'status'}
            elif name=='vms': d={'action':'vms'}
            elif name=='vm': d={'action':'vm','host':q.get('host',[''])[0][:64]}
            elif name=='job': d={'action':'job','id':q.get('id',[''])[0][:64]}
            elif name=='features': d={'action':'features'}
            elif name=='health': d={'action':'health','force':q.get('force',[''])[0]=='1'}
            elif name=='networks': d={'action':'networks','force':q.get('force',[''])[0]=='1'}
            elif name=='manage': d={'action':'manage'}
            elif name=='zfs-candidates': d={'action':'zfs_candidates'}
            elif name=='cluster-plan': d={'action':'cluster_plan',**{k:q.get(k,[''])[0][:200] for k in ('kind','name','node','address','domain','link0','link1') if q.get(k,[''])[0]}}
            else: self.send_error(404); return
            r=proxmox_request(d,120 if name in ('health','networks','cluster-plan') else 30)
        except (FileNotFoundError,ConnectionRefusedError):
            # The optional Proxmox integration is not set up: say so instead of failing.
            if name in ('status','vms'): self.lifecycle_reply({'configured':False,'state':'not_configured'}); return
            self.lifecycle_reply({'error':'Proxmox connector not running (hxproxmox.service)'},503); return
        except Exception: self.lifecycle_reply({'error':'Proxmox connector not running (hxproxmox.service)'},503); return
        self.lifecycle_reply(r,400 if isinstance(r,dict) and r.get('error') and 'state' not in r else 200)
    def proxmox_post(self,actor):
        host=HXS.OPS_HOST.lower()
        if self.client_address[0]!=self.server.lifecycle_proxy or self.client_address[0] in ('127.0.0.1',HXS.BIND) and HXS.PROXY not in ('127.0.0.1',HXS.BIND) or self.headers.get('Host','').lower()!=host or self.headers.get('Origin')!=HXS.OPS_URL or self.headers.get('Content-Type','').split(';')[0]!='application/json' or self.headers.get('X-HX-Proxmox')!='1': self.send_error(403); return
        try:
            length=int(self.headers.get('Content-Length','0')); assert 0<length<=16384
            data=json.loads(self.rfile.read(length)); assert isinstance(data,dict) and data.get('action') in PROXMOX_POST
            data['actor']=actor['user']; data.pop('wait',None); self.hx_body=data
        except Exception: self.lifecycle_reply({'error':'Invalid request'},400); return
        try: r=proxmox_request(data,45)
        except Exception: self.lifecycle_reply({'error':'Proxmox connector not running or busy (hxproxmox.service)'},503); return
        self.lifecycle_reply(r,400 if isinstance(r,dict) and r.get('error') and 'state' not in r else 200)
    def groups_post(self,actor):
        # HX DEVICE GROUPS 1.0.0. Same-origin JSON only, from the console (the custom header cannot be sent cross-site).
        import hxgroups
        host=HXS.OPS_HOST.lower()
        if self.client_address[0]!=self.server.lifecycle_proxy or self.headers.get('Host','').lower()!=host or self.headers.get('Origin')!=HXS.OPS_URL or self.headers.get('Content-Type','').split(';')[0]!='application/json' or self.headers.get('X-HX-Groups')!='1': self.send_error(403); return
        try:
            length=int(self.headers.get('Content-Length','0')); assert 0<length<=65536
            data=json.loads(self.rfile.read(length)); assert isinstance(data,dict) and isinstance(data.get('action'),str)
            self.hx_body=data # HX RMM AUDIT 1.0.0: the audit record names the groups action
        except Exception: self.lifecycle_reply({'error':'Invalid request'},400); return
        try: r=hxgroups.apply(data['action'],data,actor['user']+' @ '+self.headers.get('X-HX-Client','?'))
        except hxgroups.Error as e: self.lifecycle_reply({'error':str(e)[:300]},400); return
        except Exception: self.store_failed('Device groups store unavailable'); return
        self.lifecycle_reply(r)
    def clients_post(self,actor):
        # HX CLIENTS 1.0: Administrators only (hxrbac classifies /api/clients as admin). Same-origin JSON only.
        import hxclients
        if self.client_address[0]!=self.server.lifecycle_proxy or self.headers.get('Host','').lower()!=HXS.OPS_HOST.lower() or self.headers.get('Origin')!=HXS.OPS_URL or self.headers.get('Content-Type','').split(';')[0]!='application/json' or self.headers.get('X-HX-Clients')!='1': self.send_error(403); return
        try:
            length=int(self.headers.get('Content-Length','0')); assert 0<length<=262144
            data=json.loads(self.rfile.read(length)); assert isinstance(data,dict) and isinstance(data.get('action'),str)
            self.hx_body=data # HX RMM AUDIT 1.0.0: the audit record names the clients action
        except Exception: self.lifecycle_reply({'error':'Invalid request'},400); return
        try: r=hxclients.apply(data['action'],data,actor['user']+' @ '+self.headers.get('X-HX-Client','?'))
        except hxclients.Error as e: self.lifecycle_reply({'error':str(e)[:300]},400); return
        except Exception: self.store_failed('Clients store unavailable'); return
        self.lifecycle_reply(r)
    def reports_post(self,actor):
        # HX REPORTS 1.0. Same-origin JSON only, from the console (the custom header cannot be sent cross-site).
        import hxreports
        host=HXS.OPS_HOST.lower()
        if self.client_address[0]!=self.server.lifecycle_proxy or self.headers.get('Host','').lower()!=host or self.headers.get('Origin')!=HXS.OPS_URL or self.headers.get('Content-Type','').split(';')[0]!='application/json' or self.headers.get('X-HX-Reports')!='1': self.send_error(403); return
        try:
            length=int(self.headers.get('Content-Length','0')); assert 0<length<=524288 # HX CLIENT REPORTS 1.0: the branding carries a logo (up to 300 KB)
            data=json.loads(self.rfile.read(length)); assert isinstance(data,dict) and isinstance(data.get('action'),str)
            assert length<=16384 or data['action']=='branding_save'
            self.hx_body={k:v for k,v in data.items() if k!='branding'} if data['action']=='branding_save' else data # HX RMM AUDIT 1.0.0: the audit record names the reports action, never the logo
        except Exception: self.lifecycle_reply({'error':'Invalid request'},400); return
        try: r=hxreports.apply(data['action'],data,actor['user']+' @ '+self.headers.get('X-HX-Client','?'))
        except hxreports.Error as e: self.lifecycle_reply({'error':str(e)[:300]},400); return
        except Exception: self.store_failed('Report schedules unavailable'); return
        self.lifecycle_reply(r) # HX SECURITY REVIEW 1.7.0: a saved change answered nothing, so the page showed an error
    def policies_post(self,actor):
        # HX POLICIES 1.0: the Settings permission (hxrbac). Same-origin JSON only (the custom header cannot be sent cross-site).
        import hxpolicies
        if self.client_address[0]!=self.server.lifecycle_proxy or self.headers.get('Host','').lower()!=HXS.OPS_HOST.lower() or self.headers.get('Origin')!=HXS.OPS_URL or self.headers.get('Content-Type','').split(';')[0]!='application/json' or self.headers.get('X-HX-Policies')!='1': self.send_error(403); return
        try:
            length=int(self.headers.get('Content-Length','0')); assert 0<length<=65536
            data=json.loads(self.rfile.read(length)); assert isinstance(data,dict) and isinstance(data.get('action'),str)
            self.hx_body=data # HX RMM AUDIT 1.0.0: the audit record names the policies action
        except Exception: self.lifecycle_reply({'error':'Invalid request'},400); return
        try: r=hxpolicies.apply(data['action'],data,actor['user']+' @ '+self.headers.get('X-HX-Client','?'))
        except hxpolicies.Error as e: self.lifecycle_reply({'error':str(e)[:300]},400); return
        except Exception: self.store_failed('Policies store unavailable'); return
        self.lifecycle_reply(r)
    def automation_post(self,actor):
        # HX AUTOMATION 1.0. Same-origin JSON only, from the console (the custom header cannot be sent cross-site).
        import hxautomation
        host=HXS.OPS_HOST.lower()
        if self.client_address[0]!=self.server.lifecycle_proxy or self.headers.get('Host','').lower()!=host or self.headers.get('Origin')!=HXS.OPS_URL or self.headers.get('Content-Type','').split(';')[0]!='application/json' or self.headers.get('X-HX-Automation')!='1': self.send_error(403); return
        try:
            length=int(self.headers.get('Content-Length','0')); assert 0<length<=65536
            data=json.loads(self.rfile.read(length)); assert isinstance(data,dict) and isinstance(data.get('action'),str)
            self.hx_body=data # HX RMM AUDIT 1.0.0: the audit record names the automation action
        except Exception: self.lifecycle_reply({'error':'Invalid request'},400); return
        try: r=hxautomation.apply(data['action'],data,actor['user']+' @ '+self.headers.get('X-HX-Client','?'))
        except hxautomation.Error as e: self.lifecycle_reply({'error':str(e)[:300]},400); return
        except Exception: self.store_failed('Automation store unavailable'); return
        self.lifecycle_reply(r)
    def psa_post(self,actor):
        # HX PSA 1.0. Same-origin JSON only, from the console (the custom header cannot be sent cross-site). hxrbac let
        # the request through on the Tickets and time (or Settings) permission; hxpsa checks the ticket's client and
        # device against the role.
        import hxpsa
        if self.client_address[0]!=self.server.lifecycle_proxy or self.headers.get('Host','').lower()!=HXS.OPS_HOST.lower() or self.headers.get('Origin')!=HXS.OPS_URL or self.headers.get('Content-Type','').split(';')[0]!='application/json' or self.headers.get('X-HX-PSA')!='1': self.send_error(403); return
        try:
            length=int(self.headers.get('Content-Length','0')); assert 0<length<=65536
            data=json.loads(self.rfile.read(length)); assert isinstance(data,dict) and isinstance(data.get('action'),str)
            self.hx_body={k:v for k,v in data.items() if k not in ('text','description')} # HX RMM AUDIT 1.0.0: the action, ticket and minutes, not the note itself
        except Exception: self.lifecycle_reply({'error':'Invalid request'},400); return
        try: r=hxpsa.apply(data['action'],data,actor['user']+' @ '+self.headers.get('X-HX-Client','?'),hxpsa.scope_of(actor))
        except hxpsa.Error as e: self.lifecycle_reply({'error':str(e)[:300]},400); return
        except Exception: self.store_failed('Tickets store unavailable'); return
        self.lifecycle_reply(r)
    def accounting_post(self,actor):
        # HX ACCOUNTING 1.0. Same-origin JSON only, from the console (the custom header cannot be sent cross-site). hxrbac let
        # the request through on Settings (customer names, export settings) or Tickets and time (making a file); the
        # export holds every client's rates and amounts, so it is not for roles limited to clients or device groups.
        import hxaccounting
        if self.client_address[0]!=self.server.lifecycle_proxy or self.headers.get('Host','').lower()!=HXS.OPS_HOST.lower() or self.headers.get('Origin')!=HXS.OPS_URL or self.headers.get('Content-Type','').split(';')[0]!='application/json' or self.headers.get('X-HX-Accounting')!='1': self.send_error(403); return
        if not psa_billing_allowed(actor): self.lifecycle_reply({'error':'The accounting export is not available to a role limited to clients or device groups'},403); return
        try:
            length=int(self.headers.get('Content-Length','0')); assert 0<length<=65536
            data=json.loads(self.rfile.read(length)); assert isinstance(data,dict) and isinstance(data.get('action'),str)
            self.hx_body=data # HX RMM AUDIT 1.0.0: the action, target, month and clients
        except Exception: self.lifecycle_reply({'error':'Invalid request'},400); return
        try: r=hxaccounting.apply(data['action'],data,actor['user']+' @ '+self.headers.get('X-HX-Client','?'))
        except hxaccounting.Error as e: self.lifecycle_reply({'error':str(e)[:300]},400); return
        except Exception: self.store_failed('Accounting store unavailable'); return
        self.lifecycle_reply(r)
    def itdocs_post(self,actor):
        # HX IT DOCS 1.0. Same-origin JSON only, from the console (the custom header cannot be sent cross-site). hxrbac let
        # the request through on IT documentation, Reveal passwords or Manage passwords; hxitdocs checks the item's
        # client and device against the role, and a reveal is audited (and confirmed) before the value is returned.
        import hxitdocs
        if self.client_address[0]!=self.server.lifecycle_proxy or self.headers.get('Host','').lower()!=HXS.OPS_HOST.lower() or self.headers.get('Origin')!=HXS.OPS_URL or self.headers.get('Content-Type','').split(';')[0]!='application/json' or self.headers.get('X-HX-ITDocs')!='1': self.send_error(403); return
        try:
            length=int(self.headers.get('Content-Length','0')); assert 0<length<=262144
            data=json.loads(self.rfile.read(length)); assert isinstance(data,dict) and isinstance(data.get('action'),str)
            self.hx_body={k:v for k,v in data.items() if k not in ('password','body','notes','steps')} # HX RMM AUDIT 1.0.0: never the password, nor long text
        except Exception: self.lifecycle_reply({'error':'Invalid request'},400); return
        try: r=hxitdocs.apply(data['action'],data,actor['user']+' @ '+self.headers.get('X-HX-Client','?'),hxitdocs.scope_of(actor))
        except hxitdocs.Error as e: self.lifecycle_reply({'error':str(e)[:300]},400); return
        except Exception: self.store_failed('IT documentation store unavailable'); return
        self.lifecycle_reply(r)
    def incidents_post(self,actor):
        # HX SMART ALERTING 1.0: acknowledge an open Sentinel incident (hxcorrelate). Same-origin JSON only.
        import hxcorrelate
        host=HXS.OPS_HOST.lower()
        if self.client_address[0]!=self.server.lifecycle_proxy or self.headers.get('Host','').lower()!=host or self.headers.get('Origin')!=HXS.OPS_URL or self.headers.get('Content-Type','').split(';')[0]!='application/json' or self.headers.get('X-HX-Incidents')!='1': self.send_error(403); return
        try:
            length=int(self.headers.get('Content-Length','0')); assert 0<length<=4096
            data=json.loads(self.rfile.read(length)); assert isinstance(data,dict)
            self.hx_body=data # HX RMM AUDIT 1.0.0: the audit record names the incident
        except Exception: self.lifecycle_reply({'error':'Invalid request'},400); return
        try:
            s=json.loads((ROOT/'sentinel.json').read_text()) if (ROOT/'sentinel.json').exists() else {}
            r=hxcorrelate.acknowledge(data.get('action'),data.get('key'),s.get('incidents') or [],actor['user']+' @ '+self.headers.get('X-HX-Client','?'),data.get('note',''))
        except ValueError as e: self.lifecycle_reply({'error':str(e)[:300]},400); return
        except Exception: self.store_failed('Incident store unavailable'); return
        self.lifecycle_reply(r)
    def docs_post(self,actor):
        # HX DEVICE DOCS 1.0.0. Same-origin only (the custom header cannot be sent cross-site). JSON changes, or one raw
        # file (application/octet-stream, up to 10 MB) for /api/docs/upload?host=...&name=...
        import hxdocs
        u=urllib.parse.urlsplit(self.path); upload=u.path=='/api/docs/upload'
        ctype=self.headers.get('Content-Type','').split(';')[0]
        if self.client_address[0]!=self.server.lifecycle_proxy or self.headers.get('Host','').lower()!=HXS.OPS_HOST.lower() or self.headers.get('Origin')!=HXS.OPS_URL or self.headers.get('X-HX-Docs')!='1' or ctype!=('application/octet-stream' if upload else 'application/json'): self.send_error(403); return
        who=actor['user']+' @ '+self.headers.get('X-HX-Client','?')
        try:
            length=int(self.headers.get('Content-Length','0'))
            if upload:
                q=urllib.parse.parse_qs(u.query); host=q.get('host',[''])[0]; name=q.get('name',[''])[0]; note=q.get('note',[''])[0]
                self.hx_body={'host':host,'file':name[:120],'size':length} # HX RMM AUDIT 1.0.0
                if not 0<length<=hxdocs.MAX_FILE: self.lifecycle_reply({'error':'Attachments can be up to %d MB'%(hxdocs.MAX_FILE//1048576)},413); return
                data=self.rfile.read(length)
                if len(data)!=length: raise ValueError()
            else:
                if not 0<length<=262144: raise ValueError()
                data=json.loads(self.rfile.read(length))
                if not isinstance(data,dict) or not isinstance(data.get('action'),str): raise ValueError()
                self.hx_body=data # HX RMM AUDIT 1.0.0: the audit record names the docs action and device
        except Exception: self.lifecycle_reply({'error':'Invalid request'},400); return
        try: r={'id':hxdocs.upload(host,name,data,who,note)} if upload else hxdocs.apply(data['action'],data,who)
        except hxdocs.Error as e: self.lifecycle_reply({'error':str(e)[:300]},400); return
        except Exception: self.store_failed('Device documentation store unavailable'); return
        self.lifecycle_reply(r)
    def lifecycle_post(self,actor):
        # HX ASSET LIFECYCLE 1.0. Same-origin JSON only, from the console (the custom header cannot be sent cross-site).
        import hxlifecycle,hxclients
        if self.client_address[0]!=self.server.lifecycle_proxy or self.headers.get('Host','').lower()!=HXS.OPS_HOST.lower() or self.headers.get('Origin')!=HXS.OPS_URL or self.headers.get('Content-Type','').split(';')[0]!='application/json' or self.headers.get('X-HX-Lifecycle')!='1': self.send_error(403); return
        try:
            length=int(self.headers.get('Content-Length','0')); assert 0<length<=262144
            data=json.loads(self.rfile.read(length)); assert isinstance(data,dict) and isinstance(data.get('action'),str)
            self.hx_body=data # HX RMM AUDIT 1.0.0: the audit record names the lifecycle action
        except Exception: self.lifecycle_reply({'error':'Invalid request'},400); return
        view=hxclients.view(actor,self.headers)
        if view.limited: # a client-limited role changes only its own devices' records, never licenses or settings
            if data['action'] not in ('asset_save','asset_forget') or not view.sees(str(data.get('host','')).upper()): self.lifecycle_reply({'error':'Not available to a role limited to clients'},403); return
        try: r=hxlifecycle.apply(data['action'],data,actor['user']+' @ '+self.headers.get('X-HX-Client','?'))
        except hxlifecycle.Error as e: self.lifecycle_reply({'error':str(e)[:300]},400); return
        except Exception: self.store_failed('Asset lifecycle store unavailable'); return
        self.lifecycle_reply(r)
    def docs_file(self,u):
        # HX DEVICE DOCS 1.0.0: attachments are always downloaded as opaque bytes, never shown inside the console.
        import hxdocs
        q=urllib.parse.parse_qs(u.query)
        try: name,raw=hxdocs.attachment(q.get('host',[''])[0],int(q.get('id',['0'])[0]))
        except (ValueError,TypeError): self.send_error(404); return
        ascii_name=re.sub(r'[^A-Za-z0-9._ -]+','_',name)[:120] or 'attachment'
        self.send_response(200); self.send_header('Content-Type','application/octet-stream'); self.send_header('Content-Length',str(len(raw)))
        self.send_header('Content-Disposition','attachment; filename="%s"; filename*=UTF-8\'\'%s'%(ascii_name,urllib.parse.quote(name,safe='')))
        for k,v in (('Cache-Control','no-store'),('X-Content-Type-Options','nosniff'),('X-Frame-Options','DENY'),('Referrer-Policy','no-referrer'),('Content-Security-Policy',"default-src 'none'; sandbox")): self.send_header(k,v)
        self.end_headers(); self.wfile.write(raw)
    def help_post(self,actor):
        # HX HELP 1.0.0: replies, notes, states and the app's settings. Same-origin JSON only.
        import hxhelp
        if self.client_address[0]!=self.server.lifecycle_proxy or self.headers.get('Host','').lower()!=HXS.OPS_HOST.lower() or self.headers.get('Origin')!=HXS.OPS_URL or self.headers.get('X-HX-Help')!='1' or self.headers.get('Content-Type','').split(';')[0]!='application/json': self.send_error(403); return
        try:
            length=int(self.headers.get('Content-Length','0'))
            if not 0<length<=65536: raise ValueError()
            data=json.loads(self.rfile.read(length))
            if not isinstance(data,dict) or not isinstance(data.get('action'),str): raise ValueError()
            self.hx_body={k:v for k,v in data.items() if k!='text'} # HX RMM AUDIT 1.0.0: the action and request, not the reply text
        except Exception: self.lifecycle_reply({'error':'Invalid request'},400); return
        try: r=hxhelp.apply(data['action'],data,actor['user']+' @ '+self.headers.get('X-HX-Client','?'))
        except hxhelp.Error as e: self.lifecycle_reply({'error':str(e)[:300]},400); return
        except Exception: self.store_failed('Help request store unavailable'); return
        self.lifecycle_reply(r)
    def portal_post(self,actor):
        # HX PORTAL 1.0: client portal accounts and settings. Administrators only (hxrbac classifies /api/portal as admin).
        import hxportal
        if self.client_address[0]!=self.server.lifecycle_proxy or self.headers.get('Host','').lower()!=HXS.OPS_HOST.lower() or self.headers.get('Origin')!=HXS.OPS_URL or self.headers.get('X-HX-Portal')!='1' or self.headers.get('Content-Type','').split(';')[0]!='application/json': self.send_error(403); return
        try:
            length=int(self.headers.get('Content-Length','0'))
            if not 0<length<=16384: raise ValueError()
            data=json.loads(self.rfile.read(length))
            if not isinstance(data,dict) or not isinstance(data.get('action'),str): raise ValueError()
            self.hx_body={k:v for k,v in data.items() if k!='settings'} # HX RMM AUDIT 1.0.0: the action and account
        except Exception: self.lifecycle_reply({'error':'Invalid request'},400); return
        try: r=hxportal.apply(data['action'],data,actor['user']+' @ '+self.headers.get('X-HX-Client','?'))
        except hxportal.Error as e: self.lifecycle_reply({'error':str(e)[:300]},400); return
        except Exception: self.store_failed('Client portal store unavailable'); return
        if r.get('invite'): r['link']=HXS.OPS_URL+'/portal/#invite='+r['invite'] # shown once to the Administrator; only its hash is kept
        self.lifecycle_reply(r)
    def onboarding_post(self,actor):
        # HX ONBOARDING 1.0: skip a step, tick one by hand, hide or show the guide. Same-origin JSON only; hxrbac let it
        # through on the Settings permission (Read-only users are refused before this runs).
        import hxonboarding
        if self.client_address[0]!=self.server.lifecycle_proxy or self.headers.get('Host','').lower()!=HXS.OPS_HOST.lower() or self.headers.get('Origin')!=HXS.OPS_URL or self.headers.get('Content-Type','').split(';')[0]!='application/json' or self.headers.get('X-HX-Onboarding')!='1': self.send_error(403); return
        try:
            length=int(self.headers.get('Content-Length','0')); assert 0<length<=2048
            data=json.loads(self.rfile.read(length)); assert isinstance(data,dict) and isinstance(data.get('action'),str)
            self.hx_body=data # HX RMM AUDIT 1.0.0: the action and step
        except Exception: self.lifecycle_reply({'error':'Invalid request'},400); return
        try: r=hxonboarding.apply(data['action'],data,actor['user']+' @ '+self.headers.get('X-HX-Client','?'))
        except hxonboarding.Error as e: self.lifecycle_reply({'error':str(e)[:300]},400); return
        except Exception: self.store_failed('Checklist store unavailable'); return
        self.lifecycle_reply(r)
    def help_screenshot(self,u):
        # HX HELP 1.0.0: a JPEG or PNG the agent checked by its first bytes; never sniffed, never framed.
        import hxhelp
        q=urllib.parse.parse_qs(u.query)
        try: mime,raw=hxhelp.screenshot(q.get('id',[''])[0],q.get('host',[''])[0])
        except (ValueError,TypeError): self.send_error(404); return
        self.send_response(200); self.send_header('Content-Type',mime); self.send_header('Content-Length',str(len(raw)))
        for k,v in (('Cache-Control','no-store'),('X-Content-Type-Options','nosniff'),('X-Frame-Options','DENY'),('Referrer-Policy','no-referrer'),('Content-Security-Policy',"default-src 'none'; sandbox")): self.send_header(k,v)
        self.end_headers(); self.wfile.write(raw)
    def send_response(self,code,message=None): self.hx_status=code; super().send_response(code,message)
    def do_POST(self):
        self.hx_body=self.hx_status=None
        try: self.handle_post()
        finally: # HX RMM AUDIT 1.0.0: Proxmox snapshots, backups and settings changed from the dashboard
            if admin_access(self.client_address[0],self.server.lifecycle_proxy,self.headers):
                import hxaudit; hxaudit.web_request('ops',self,ops_identity(self.headers),'/api/')
    def handle_post(self):
        if not admin_access(self.client_address[0],self.server.lifecycle_proxy,self.headers): self.send_error(403); return
        actor=ops_identity(self.headers)
        if not actor:self.send_error(401);return
        import hxrbac # HX RMM ROLES 1.0.0: the role's permissions decide every change (groups: Device groups; Proxmox: Proxmox)
        refusal=hxrbac.gate(actor,'ops',self.path,hxrbac.peek_json(self),client=self.headers.get('X-HX-Client',''))
        if refusal: self.lifecycle_reply(refusal.json(),refusal.status); return
        if self.path=='/api/proxmox': self.proxmox_post(actor); return # HX OPS PROXMOX 1.0.0
        if self.path=='/api/groups': self.groups_post(actor); return # HX DEVICE GROUPS 1.0.0
        if self.path=='/api/clients': self.clients_post(actor); return # HX CLIENTS 1.0
        if self.path=='/api/reports': self.reports_post(actor); return # HX REPORTS 1.0
        if self.path=='/api/automation': self.automation_post(actor); return # HX AUTOMATION 1.0
        if self.path=='/api/psa': self.psa_post(actor); return # HX PSA 1.0
        if self.path=='/api/itdocs': self.itdocs_post(actor); return # HX IT DOCS 1.0
        if self.path=='/api/accounting': self.accounting_post(actor); return # HX ACCOUNTING 1.0
        if self.path=='/api/policies': self.policies_post(actor); return # HX POLICIES 1.0
        if self.path=='/api/incidents': self.incidents_post(actor); return # HX SMART ALERTING 1.0
        if self.path=='/api/docs' or self.path.startswith('/api/docs/upload?'): self.docs_post(actor); return # HX DEVICE DOCS 1.0.0
        if self.path=='/api/help': self.help_post(actor); return # HX HELP 1.0.0
        if self.path=='/api/lifecycle': self.lifecycle_post(actor); return # HX ASSET LIFECYCLE 1.0
        if self.path=='/api/portal': self.portal_post(actor); return # HX PORTAL 1.0
        if self.path=='/api/onboarding': self.onboarding_post(actor); return # HX ONBOARDING 1.0
        self.send_error(404)
    def do_GET(self):
        if self.client_address[0] not in self.server.allowed or self.headers.get('Host','').split(':')[0].lower() not in self.server.hosts: self.send_error(403); return
        u=urllib.parse.urlsplit(self.path)
        if u.path=='/api/client-probe' and self.client_address[0]==self.server.lifecycle_proxy: self.lifecycle_reply(client_probe(self.headers)); return
        local=self.client_address[0] in ('127.0.0.1',HXS.BIND) and self.client_address[0]!=self.server.lifecycle_proxy
        if not local and not admin_access(self.client_address[0],self.server.lifecycle_proxy,self.headers): self.send_error(403,'HyperX RMM is limited to the administrator workstations'); return
        if not local and not ops_identity(self.headers):
            if u.path in ('/','/index.html','/m','/m/'):
                self.send_response(303);self.send_header('Location','/auth/?next=m' if u.path.startswith('/m') else '/auth/');self.send_header('Cache-Control','no-store');self.send_header('Content-Length','0');self.end_headers()
            else:self.send_error(401)
            return
        # HX CLIENTS 1.0: a role limited to clients sees only its clients' devices, and no whole-server page; the client
        # switcher in the header narrows everyone else's view the same way.
        import hxclients
        view=hxclients.View() if local else hxclients.view(ops_identity(self.headers),self.headers)
        if view.limited and u.path not in FILES and (view.denied(u.path,CLIENT_ROUTES) or u.path in HOST_ROUTES and not view.sees(urllib.parse.parse_qs(u.query).get(HOST_ROUTES[u.path],[''])[0])):
            self.lifecycle_reply({'error':'Not available to a role limited to clients'},403); return
        try:
            if u.path=='/api/clients':
                d=hxclients.snapshot(only=view.clients if view.limited else None)
                raw=json.dumps({**d,'selected':hxclients.selected(self.headers),'limited':view.limited,'can_edit':not local and __import__('hxrbac').is_admin(ops_identity(self.headers))},allow_nan=False).encode(); mime='application/json; charset=utf-8'
            elif u.path=='/api/psa': # HX PSA 1.0: tickets of the clients this person sees (the switcher narrows them too)
                import hxpsa, hxrbac
                q=urllib.parse.parse_qs(u.query); t=q.get('ticket',[''])[0]; who=None if local else ops_identity(self.headers)
                d=hxpsa.snapshot(clients=None if view.all else set(view.clients or []),ticket=int(t) if t.isdigit() else None,status='all' if q.get('status',[''])[0]=='all' else 'active')
                d.update(user=(who or {}).get('user',''),can_work=bool(who) and hxrbac.can(who,'tickets',hxrbac.STOP),can_settings=bool(who) and hxrbac.can(who,'settings'),
                         can_billing=local or psa_billing_allowed(who),is_admin=bool(who) and hxrbac.is_admin(who))
                raw=json.dumps(d,allow_nan=False).encode(); mime='application/json; charset=utf-8'
            elif u.path=='/api/itdocs': # HX IT DOCS 1.0: what this person sees (never a password); the switcher narrows it too
                import hxitdocs, hxrbac
                q=urllib.parse.parse_qs(u.query); who=None if local else ops_identity(self.headers)
                one=lambda k: int(q.get(k,[''])[0]) if q.get(k,[''])[0].isdigit() else None
                d=hxitdocs.snapshot(clients=None if view.all else set(view.clients or []),article=one('article'),run=one('run'),**itdocs_scopes(who))
                d.update(user=(who or {}).get('user',''),can_docs=bool(who) and hxrbac.can(who,'itdocs',hxrbac.STOP),
                         can_reveal=bool(who) and hxrbac.can(who,'passwords',hxrbac.STOP),can_edit_passwords=bool(who) and hxrbac.can(who,'passwords.edit',hxrbac.STOP),
                         reveal_approval=bool(who) and hxrbac.needs_approval(who,'passwords'),whole=not who or hxitdocs.scope_of(who).whole)
                raw=json.dumps(d,allow_nan=False).encode(); mime='application/json; charset=utf-8'
            elif u.path=='/api/itdocs/search': # HX IT DOCS 1.0: articles containing every word
                import hxitdocs
                q=urllib.parse.parse_qs(u.query).get('q',[''])[0][:200]
                raw=json.dumps({'query':q,'articles':hxitdocs.search(q,None if view.all else set(view.clients or []))},allow_nan=False).encode(); mime='application/json; charset=utf-8'
            elif u.path=='/api/accounting': # HX ACCOUNTING 1.0: the export preview of a month, customer names and export history
                import hxaccounting, hxrbac
                who=None if local else ops_identity(self.headers)
                if not local and not psa_billing_allowed(who): self.lifecycle_reply({'error':'The accounting export is not available to a role limited to clients or device groups'},403); return
                q=urllib.parse.parse_qs(u.query); month=q.get('month',[time.strftime('%Y-%m')])[0][:7]; target=q.get('target',['qbo'])[0][:8]
                try: d=hxaccounting.snapshot(target,month)
                except hxaccounting.Error as e: self.lifecycle_reply({'error':str(e)},400); return
                d.update(can_export=local or (bool(who) and hxrbac.can(who,'tickets',hxrbac.STOP)),can_settings=bool(who) and hxrbac.can(who,'settings'))
                raw=json.dumps(d,allow_nan=False).encode(); mime='application/json; charset=utf-8'
            elif u.path=='/api/psa/billing': # HX PSA 1.0: JSON, or CSV with format=csv
                import hxpsa
                if not local and not psa_billing_allowed(ops_identity(self.headers)): self.lifecycle_reply({'error':'The billing summary is not available to a role limited to clients or device groups'},403); return
                q=urllib.parse.parse_qs(u.query); month=q.get('month',[time.strftime('%Y-%m')])[0][:7]
                try: rep=hxpsa.billing(month,None if view.all else set(view.clients or []))
                except hxpsa.Error as e: self.lifecycle_reply({'error':str(e)},400); return
                if q.get('format',[''])[0]=='csv':
                    raw=hxpsa.billing_csv(rep); self.send_response(200); self.send_header('Content-Type','text/csv; charset=utf-8'); self.send_header('Content-Length',str(len(raw)))
                    self.send_header('Content-Disposition','attachment; filename="hyperx-billing-%s.csv"'%rep['month'])
                    for k,v in (('Cache-Control','no-store'),('X-Content-Type-Options','nosniff'),('X-Frame-Options','DENY'),('Referrer-Policy','no-referrer'),('Content-Security-Policy',"default-src 'none'; sandbox")): self.send_header(k,v)
                    self.end_headers(); self.wfile.write(raw); return
                raw=json.dumps(rep,allow_nan=False).encode(); mime='application/json; charset=utf-8'
            elif u.path.startswith('/api/proxmox/'): # HX OPS PROXMOX 1.0.0
                self.proxmox_get(u); return
            elif u.path=='/api/remote-map': # HX REMOTE DISCOVERY 1.5.1
                raw=(ROOT/'remote-map.json').read_bytes(); mime='application/json; charset=utf-8'
            elif u.path in ('/api/groups','/api/groups/preview'): # HX DEVICE GROUPS 1.0.0
                import hxgroups
                try:
                    if u.path=='/api/groups': out={**hxgroups.snapshot(),**groups_meta(),'read_only':local or not __import__('hxrbac').can(ops_identity(self.headers),'devices')}
                    else: out={'members':hxgroups.preview(json.loads(urllib.parse.parse_qs(u.query).get('rules',['null'])[0][:16384]))}
                except ValueError as e: self.lifecycle_reply({'error':str(e)[:300] if isinstance(e,hxgroups.Error) else 'Invalid rules'},400); return
                raw=json.dumps(out,allow_nan=False).encode(); mime='application/json; charset=utf-8'
            elif u.path=='/api/reports': # HX REPORTS 1.0: schedules (everyone sees them; changes need the Settings permission)
                import hxreports
                raw=json.dumps({**hxreports.snapshot(),'read_only':local or not __import__('hxrbac').can(ops_identity(self.headers),'settings')},allow_nan=False).encode(); mime='application/json; charset=utf-8'
            elif u.path=='/api/reports/logo': # HX CLIENT REPORTS 1.0: the report logo (a JPEG the browser made), for the Reports page
                import hxreports
                raw=hxreports.branding(logo=True).get('logo')
                if not raw: self.send_error(404); return
                self.send_response(200); self.send_header('Content-Type','image/jpeg'); self.send_header('Content-Length',str(len(raw))); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Content-Security-Policy',"default-src 'none'; sandbox"); self.end_headers(); self.wfile.write(raw); return
            elif u.path=='/api/reports/download': # HX REPORTS 1.0: a report built now, for everyone who can see the dashboard
                import hxreports
                try: name,mime,raw=report_download(urllib.parse.parse_qs(u.query))
                except ValueError as e: self.lifecycle_reply({'error':str(e)[:300] if isinstance(e,hxreports.Error) else 'Invalid report request'},400); return
                self.send_response(200); self.send_header('Content-Type',mime); self.send_header('Content-Length',str(len(raw))); self.send_header('Content-Disposition','attachment; filename="%s"'%re.sub(r'[^A-Za-z0-9._-]','',name)); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Content-Security-Policy',"default-src 'none'; sandbox"); self.end_headers(); self.wfile.write(raw); return
            elif u.path=='/api/automation': # HX AUTOMATION 1.0
                raw=json.dumps(automation_view(local or not __import__('hxrbac').can(ops_identity(self.headers),'settings')),allow_nan=False).encode(); mime='application/json; charset=utf-8'
            elif u.path=='/api/policies': # HX POLICIES 1.0: everyone who sees every client reads them; changes need Settings
                import hxpolicies
                raw=json.dumps({**hxpolicies.snapshot(),'read_only':local or not __import__('hxrbac').can(ops_identity(self.headers),'settings')},allow_nan=False).encode(); mime='application/json; charset=utf-8'
            elif u.path=='/api/docs/file': # HX DEVICE DOCS 1.0.0
                self.docs_file(u); return
            elif u.path in ('/api/docs','/api/docs/counts'): # HX DEVICE DOCS 1.0.0: Read-only users read documentation too
                import hxdocs
                try: out=hxdocs.counts() if u.path.endswith('/counts') else {**hxdocs.device(urllib.parse.parse_qs(u.query).get('host',[''])[0]),'read_only':local or not __import__('hxrbac').can(ops_identity(self.headers),'devices')}
                except hxdocs.Error as e: self.lifecycle_reply({'error':str(e)[:300]},400); return
                raw=json.dumps(out,allow_nan=False).encode(); mime='application/json; charset=utf-8'
            elif u.path=='/api/portal': # HX PORTAL 1.0: everyone who sees the console reads it; only Administrators change it
                import hxportal, hxrbac
                raw=json.dumps({**hxportal.admin_view(),'can_edit':not local and hxrbac.is_admin(ops_identity(self.headers))},allow_nan=False).encode(); mime='application/json; charset=utf-8'
            elif u.path=='/api/help/screenshot': # HX HELP 1.0.0
                self.help_screenshot(u); return
            elif u.path=='/api/help': # HX HELP 1.0.0: everyone who sees the dashboard reads requests; changes need Help requests
                import hxhelp, hxrbac
                ident=ops_identity(self.headers)
                out=hxhelp.snapshot()
                out.update(read_only=local or 'helpdesk' not in hxrbac.role_of(ident)['permissions'],can_settings=not local and hxrbac.can(ident,'settings'),me=(ident or {}).get('user',''))
                raw=json.dumps(out,allow_nan=False).encode(); mime='application/json; charset=utf-8'
            elif u.path in ('/api/lifecycle','/api/lifecycle/device'): # HX ASSET LIFECYCLE 1.0: Read-only users read it too
                import hxlifecycle
                ident=None if local else ops_identity(self.headers)
                try: out=lifecycle_view(view,ident,local) if u.path=='/api/lifecycle' else {**hxlifecycle.device(urllib.parse.parse_qs(u.query).get('host',[''])[0]),'read_only':local or not __import__('hxrbac').can(ident,'devices')}
                except hxlifecycle.Error as e: self.lifecycle_reply({'error':str(e)[:300]},400); return
                raw=json.dumps(out,allow_nan=False).encode(); mime='application/json; charset=utf-8'
            elif u.path=='/api/agent-fleet':
                raw=(ROOT/'agent-fleet.json').read_bytes(); mime='application/json; charset=utf-8'
            elif u.path=='/api/certificate':
                # Pins for the enrollment commands while the URL uses a certificate that is not publicly trusted.
                import hxtls
                r=hxtls.load()
                raw=json.dumps({'pinned':bool(r),'sha256':r['sha256'] if r else '','spki_sha256':r['spki_sha256'] if r else '','npm_url':'http://'+HXS.SERVER_IP+':81' if HXS.SERVER_IP else ''}).encode(); mime='application/json; charset=utf-8'
            elif u.path=='/api/posture': # HX POSTURE 1.0: written by the Sentinel collector
                f=ROOT/'posture.json'
                raw=f.read_bytes() if f.exists() else json.dumps({'schema':1,'waiting':True,'hosts':[]}).encode(); mime='application/json; charset=utf-8'
            elif u.path=='/api/checks': # HX CONFIG CHECKS 1.0: written by the Sentinel collector
                f=ROOT/'checks.json'
                raw=f.read_bytes() if f.exists() else json.dumps({'schema':1,'waiting':True,'hosts':[],'checks':[]}).encode(); mime='application/json; charset=utf-8'
            elif u.path in ('/api/vulnerabilities','/api/inventory'): # HX VULNERABILITY INTELLIGENCE 1.0
                f=ROOT/('vulnerabilities.json' if u.path=='/api/vulnerabilities' else 'inventory.json')
                raw=f.read_bytes() if f.exists() else json.dumps({'schema':1,'waiting':True,'enabled':False,'hosts':[] if u.path=='/api/inventory' else {}}).encode(); mime='application/json; charset=utf-8'
            elif u.path in ('/api/inventory/host','/api/inventory/search'):
                q=urllib.parse.parse_qs(u.query)
                try: d=inventory_host(q.get('name',[''])[0]) if u.path.endswith('/host') else inventory_search(q.get('q',[''])[0])
                except ValueError as e: self.lifecycle_reply({'error':str(e)},400); return
                except FileNotFoundError: self.lifecycle_reply({'error':'No software inventory yet. Agents send it after their next patch scan.'},404); return
                raw=json.dumps(d,allow_nan=False).encode(); mime='application/json; charset=utf-8'
            elif u.path=='/api/sentinel':
                raw=(ROOT/'sentinel.json').read_bytes(); mime='application/json; charset=utf-8'
            elif u.path=='/api/incidents': # HX SMART ALERTING 1.0: open incidents in groups, with acknowledgements
                import hxcorrelate
                s=json.loads((ROOT/'sentinel.json').read_text()) if (ROOT/'sentinel.json').exists() else {}
                raw=json.dumps(hxcorrelate.view(s),allow_nan=False).encode(); mime='application/json; charset=utf-8'
            elif u.path=='/api/onboarding': # HX ONBOARDING 1.0: what people decided on the getting-started checklist
                import hxonboarding, hxrbac
                who=None if local else ops_identity(self.headers)
                d=hxonboarding.load(); d.update(steps_order=list(hxonboarding.STEPS),manual=sorted(hxonboarding.MANUAL),required=sorted(hxonboarding.REQUIRED),
                                                can_edit=bool(who) and hxrbac.can(who,'settings'),is_admin=bool(who) and hxrbac.is_admin(who))
                raw=json.dumps(d,allow_nan=False).encode(); mime='application/json; charset=utf-8'
            elif u.path=='/api/alerts': # Settings -> Warnings & thresholds (read; Update Center saves)
                import hxalerts
                raw=json.dumps(hxalerts.public()).encode(); mime='application/json; charset=utf-8'
            elif u.path=='/api/status': raw=json.dumps(snapshot(),ensure_ascii=False,allow_nan=False).encode(); mime='application/json; charset=utf-8'
            elif u.path=='/api/device-history':
                q=urllib.parse.parse_qs(u.query); raw=json.dumps(device_history(q.get('name',[''])[0],int(q.get('days',['1'])[0])),allow_nan=False).encode(); mime='application/json'
            elif u.path=='/api/history':
                q=urllib.parse.parse_qs(u.query); raw=json.dumps(history(q.get('name',[''])[0],q.get('metric',[''])[0],int(q.get('days',['1'])[0])),allow_nan=False).encode(); mime='application/json'
            elif u.path in FILES:
                f,mime=FILES[u.path]; raw=(APP/'web'/f).read_bytes()
            else: self.send_error(404); return
            if not view.all and mime.startswith('application/json') and u.path not in ('/api/clients','/api/policies','/api/psa','/api/psa/billing','/api/accounting','/api/itdocs','/api/itdocs/search'): # HX POLICIES 1.0: server-wide settings, not device data; HX PSA 1.0: hxpsa filters by client itself; HX IT DOCS 1.0: so does hxitdocs
                raw=json.dumps(hxclients.restrict(json.loads(raw),view,CLIENT_KINDS.get(u.path)),allow_nan=False).encode()
        except (ValueError,TypeError): self.send_error(400 if u.path in ('/api/history','/api/device-history') else 503); return
        except Exception: self.send_error(503); return
        self.send_response(200); self.send_header('Content-Type',mime); self.send_header('Content-Length',str(len(raw))); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('X-Frame-Options','DENY'); self.send_header('Referrer-Policy','no-referrer'); self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"); self.end_headers(); self.wfile.write(raw)
    def log_message(self,*args): pass

def serve(bind,port,proxy,host):
    srv=http.server.ThreadingHTTPServer((bind,port),Handler); srv.allowed={'127.0.0.1',bind,proxy}; srv.lifecycle_proxy=proxy; srv.hosts={host.lower(),bind,'localhost','127.0.0.1'}; srv.serve_forever()
if __name__=='__main__':
    parser=argparse.ArgumentParser(); parser.add_argument('action',choices=('collect','serve')); parser.add_argument('--bind',default=HXS.BIND); parser.add_argument('--port',type=int,default=61211); parser.add_argument('--proxy',default=HXS.PROXY); parser.add_argument('--host',default=HXS.OPS_HOST); a=parser.parse_args()
    if a.action=='collect': collect()
    else: serve(a.bind,a.port,a.proxy,a.host)
