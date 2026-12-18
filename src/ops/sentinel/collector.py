#!/usr/bin/env python3
"""Read-only Sentinel collection, incident correlation and bounded history."""
import concurrent.futures as cf, json, os, pathlib, sqlite3, sys, time, urllib.request, urllib.parse, ssl
sys.path.insert(0,'/opt/hyperx-rmm/ops')
import protocol as p
import hxsettings as HXS
ROOT=pathlib.Path('/var/lib/hyperx-rmm/ops'); CONF=pathlib.Path('/etc/hyperx-rmm/ops/sentinel.json'); STATE=pathlib.Path('/var/lib/hyperx-rmm/sentinel-state')
DEFAULT={'expected':{},'endpoints':{},'thresholds':{'warning':80,'critical':90},'heartbeat_seconds':240,'notify':False}
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw): return None
OPENER=urllib.request.build_opener(NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
def settings():
    cfg={**DEFAULT,**(p.read_json(CONF) if CONF.exists() else {})}
    p.need(type(cfg['heartbeat_seconds']) is int and 120<=cfg['heartbeat_seconds']<=1800,'Invalid heartbeat threshold')
    p.need(0<cfg['thresholds']['warning']<cfg['thresholds']['critical']<=100,'Invalid thresholds')
    p.need(isinstance(cfg['expected'],dict) and len(cfg['expected'])<=500 and all(p.HOST.fullmatch(h) and k in ('linux','windows','unknown') for h,k in cfg['expected'].items()),'Invalid expected agent list')
    p.need(isinstance(cfg['endpoints'],dict) and len(cfg['endpoints'])<=40,'Invalid endpoint list')
    import hxalerts
    if hxalerts.FILE.exists():
        cfg['alerts']=hxalerts.load(); cfg['heartbeat_seconds']=hxalerts.seconds('agent.offline',cfg['alerts'])
    return cfg
def load(path):
    try:return p.read_json(path,16*1024*1024)
    except Exception:return {}
def level(v,cfg,kind=None):
    # Settings -> Warnings & thresholds (hxalerts) once an administrator saved it; until then sentinel.json's thresholds.
    if kind and cfg.get('alerts'):
        import hxalerts
        return hxalerts.tiered(v,'resource.%s_warning'%kind,'resource.%s_critical'%kind,cfg['alerts'])
    return 'unknown' if v is None else 'critical' if v>=cfg['thresholds']['critical'] else 'warning' if v>=cfg['thresholds']['warning'] else 'healthy'
def hxalerts_level(key,cfg):
    if not cfg.get('alerts'): return 'critical'
    import hxalerts
    return hxalerts.level(key,cfg['alerts'])
def policy_resolver():
    # HX POLICIES 1.0: policies (per-device alert thresholds, notification routing) and maintenance windows.
    try:
        import hxpolicies
        return hxpolicies.Resolver()
    except Exception as e:
        print('Policies not read:',type(e).__name__); return None
def active_maintenance(pol,now):
    # HX POLICIES 1.0: devices in an open maintenance window. Their incidents neither open nor notify.
    try: return pol.maintenance(now) if pol else set()
    except Exception as e: print('Maintenance windows not read:',type(e).__name__); return set()
def host_alerts(pol,h,cfg):
    # HX POLICIES 1.0: the device's own monitor thresholds; cfg itself when no policy sets any.
    if not pol: return cfg
    import hxalerts
    base=cfg.get('alerts') or hxalerts.load()
    try: mine=pol.alerts(h,base)
    except Exception: return cfg
    return cfg if mine is base else dict(cfg,alerts=mine,heartbeat_seconds=hxalerts.seconds('agent.offline',mine))
def incident_host(key,known):
    head,_,rest=str(key).partition(':')
    if head in ('agent','patch'): return rest
    return head if head in known else None

def probe(item):
    name,url=item; begin=time.monotonic()
    try:
        u=urllib.parse.urlsplit(url); p.need(u.scheme=='https' and u.hostname and not u.username and not u.password and not u.fragment and not u.query,'HTTPS endpoint required')
        with OPENER.open(urllib.request.Request(url,method='GET',headers={'User-Agent':'HyperX-Sentinel/1.0'}),timeout=6) as r: code=r.status
        lev='healthy' if 200<=code<300 else 'unknown'; msg=f'HTTP {code}'
    except urllib.error.HTTPError as e:
        code=e.code; lev='unknown' if code in (401,403) or 300<=code<400 else 'critical';msg=f'HTTP {code} (authentication or redirect not followed)' if lev=='unknown' else f'HTTP {code}'
    except ssl.SSLError: code=None;lev='critical';msg='TLS failure'
    except urllib.error.URLError as e: code=None;lev='critical';msg='TLS failure' if isinstance(e.reason,ssl.SSLError) else 'HTTPS probe failed'
    except Exception:code=None;lev='critical';msg='HTTPS probe failed'
    return dict(name=name,url=url,level=lev,status=msg,ms=round((time.monotonic()-begin)*1000),code=code)

def open_db(path):
    con=sqlite3.connect(path,timeout=5); con.row_factory=sqlite3.Row
    con.executescript('''CREATE TABLE IF NOT EXISTS incidents(key TEXT PRIMARY KEY,subject TEXT,level TEXT,message TEXT,state TEXT,first REAL,last REAL,bad INTEGER,good INTEGER); CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,ts REAL,key TEXT,subject TEXT,level TEXT,message TEXT); CREATE TABLE IF NOT EXISTS metrics(ts INTEGER,host TEXT,metric TEXT,value REAL,PRIMARY KEY(ts,host,metric)); CREATE INDEX IF NOT EXISTS metrics_time ON metrics(ts);''');return con

def advance(con,observations,now):
    # Two consecutive bad/good observations; unknown never resolves a live incident.
    changes=[]
    for key,(subject,lev,msg,suppress) in observations.items():
        old=con.execute('SELECT * FROM incidents WHERE key=?',(key,)).fetchone(); state=old['state'] if old else 'clear';bad=old['bad'] if old else 0; good=old['good'] if old else 0; first=old['first'] if old else now
        if suppress:
            bad=good=0
        elif lev in ('critical','warning'):
            bad+=1;good=0
            if state!='open' and bad>=2: state='open';first=now;changes.append((key,subject,lev,'Opened: '+msg))
            elif state=='open' and old and old['level']!=lev:changes.append((key,subject,lev,'Severity changed: '+msg))
        elif lev=='healthy':
            good+=1;bad=0
            if state=='open' and good>=2:state='clear';changes.append((key,subject,'healthy','Resolved: '+msg))
        else:bad=good=0
        # Preserve active incident severity while data is unknown or intentionally suppressed.
        storedlev=old['level'] if old and state=='open' and (suppress or lev=='unknown') else lev
        storedmsg=old['message'] if old and state=='open' and (suppress or lev=='unknown') else msg
        con.execute('INSERT OR REPLACE INTO incidents VALUES(?,?,?,?,?,?,?,?,?)',(key,subject,storedlev,storedmsg,state,first,now,min(bad,2),min(good,2)))
    for key,subject,lev,msg in changes:con.execute('INSERT INTO events(ts,key,subject,level,message) VALUES(?,?,?,?,?)',(now,key,subject,lev,msg))
    return changes

def build(con,cfg,registered,reports,ops,comp,lc,endpoints,now,probes=None,backup=None,netdev=None,policies=False):
    pol=policy_resolver() if policies is False else policies
    obs={};hosts=[]; suppress=active_maintenance(pol,now)
    # HX SMART ALERTING 1.0: each device's learned normal (hxbaselines). Never blocks the rest of the run.
    try:
        import hxbaselines; bl=hxbaselines.Baselines(con,now,cfg.get('alerts'))
    except Exception as e:bl=None;print('Learned baselines not read:',type(e).__name__)
    expected={**cfg['expected'],**registered}
    def add(key,subject,lev,msg,s=False):obs[key]=(subject,lev,msg,s or incident_host(key,expected) in suppress)
    add('collector:ops','HyperX RMM telemetry','healthy' if ops.get('fresh') else 'critical','Source fresh' if ops.get('fresh') else 'HyperX RMM telemetry stale or unavailable')
    for h,kind in sorted(expected.items()):
        hcfg=host_alerts(pol,h,cfg)  # HX POLICIES 1.0: thresholds from the device's policies
        r=reports.get(h) or {}; age=now-r.get('received',0); fresh=h in registered and 0<=age<=hcfg['heartbeat_seconds'] and -300<=now-r.get('sampled',0)<=hcfg['heartbeat_seconds']+300
        status='online' if fresh else 'awaiting deployment' if h not in registered else 'offline / stale' if r else 'awaiting heartbeat'
        lev='healthy' if fresh else (hxalerts_level('agent.offline',hcfg) if h in registered else 'unknown'); muted=h in suppress
        add('agent:'+h,h,lev,status,muted)
        row=dict(name=h,kind=kind,registered=h in registered,status=status,level=lev,maintenance=muted,age=round(age) if r else None,version=r.get('version'),cpu=None,memory=None,disks={},services={},checks={},network={},advanced={})
        if fresh:
            for metric in ('cpu','memory'):
                v=r.get(metric);row[metric]=v;add(h+':'+metric,h+' '+metric,level(v,hcfg,metric),f'{v}% utilization' if v is not None else 'No sample')
            for mount,v in r.get('disks',{}).items():add(h+':disk:'+mount,h+' '+mount,level(v,hcfg,'disk'),f'{v}% filesystem used')
            for name,v in r.get('services',{}).items():add(h+':service:'+name,h+' '+name,'healthy' if v=='running' else 'critical' if v=='stopped' else 'unknown',v)
            for name,v in r.get('checks',{}).items():add(h+':check:'+name,h+' '+name,v,v)
            for k in ('disks','services','checks','network','uptime','advanced'):row[k]=r.get(k,{} if k!='uptime' else None)
            if bl:
                base={'disks':{}}
                for metric in ('cpu','memory'):
                    lev,msg,info=bl.usage(h,metric,hcfg.get('alerts'));base[metric]=info;add(h+':baseline:'+metric,h+' '+metric+' vs normal',lev,msg)
                for mount,v in (row['disks'] or {}).items():
                    lev,msg,info=bl.disk(h,mount,v,hcfg.get('alerts'));base['disks'][mount]=info;add(h+':forecast:'+mount,h+' '+mount+' growth',lev,msg)
                row['baseline']=base
            vals={k:r.get(k) for k in ('cpu','memory')};vals.update({'disk:'+k:v for k,v in row['disks'].items()}); vals.update({'network:'+k:v for k,v in row['network'].items()})
            for k,v in vals.items():
                if v is not None:con.execute('INSERT OR IGNORE INTO metrics VALUES(?,?,?,?)',(int(r['received'])//60*60,h,k,v))
        # Actual measured 15-minute means; missing samples remain gaps in UI.
        row['trend']=[dict(x) for x in con.execute("SELECT (ts/900)*900 AS ts,metric,round(avg(value),1) AS value FROM metrics WHERE host=? AND ts>=? AND metric IN ('cpu','memory') GROUP BY ts/900,metric ORDER BY ts",(h,int(now-86400)))]
        hosts.append(row)
    # Existing collectors remain authoritative for cluster and backup evidence.
    if ops.get('fresh'):
        cluster=ops.get('cluster',{}); q=str(cluster.get('quorum','')).lower(); qlev='critical' if any(x in q for x in ('no quorum','not quorate','lost','failed')) else 'healthy' if any(x in q for x in ('quorate','yes','ok')) else 'unknown'
        if (ops.get('integrations') or {}).get('proxmox'):add('cluster:quorum','Cluster quorum',qlev,cluster.get('quorum','Unknown'))
        for r in ops.get('replication',[]):
            if r['level'] not in ('disabled','unconfigured'):add('rep:'+str(r['id']),r['name'],r['level'],'Replication '+r['status'])
        for r in ops.get('storage',[]):add('storage:'+r['kind']+':'+r['name'],r['name'],r['level'],r['kind']+' '+str(r['status'])+(f" · {r['percent']}%" if r.get('percent') is not None else ''))
        for name in ('pom','npm'):
            if not ops.get(name):continue  # HyperX RMM: the package mirror is an optional integration
            v=ops.get(name,{}).get('state','Unknown'); l=str(v).lower();lev='critical' if any(x in l for x in ('offline','failed','critical','unavailable')) else 'healthy' if any(x in l for x in ('healthy','online','ok','active','current')) else 'unknown';add('ops:'+name,name.upper(),lev,str(v))
    if not comp.get('stale') and 0<=now-comp.get('sampled',0)<=1800:
        for r in comp.get('certificates',{}).get('rows',[]):add('tls:'+r['name'],r['name'],r['level'],r['status'])
        for r in comp.get('backups',{}).get('rows',[]):
            if r['level']!='disabled':add('backup:'+str(r['vmid']),r['name'],r['level'],r['status'])
        for r in comp.get('updates',[]):
            if r['level'] in ('critical','warning','healthy','unknown'):add('patch:'+r['name'],r['name'],r['level'],r['status'])
    elif comp:add('collector:compliance','Compliance collector','critical','Stale or unavailable')  # none yet on a new install
    if comp and not comp.get('stale') and 0<=now-comp.get('sampled',0)<=1800:add('collector:compliance','Compliance collector','healthy','Source fresh')
    for r in endpoints:
        muted=False
        r['maintenance']=muted; add('https:'+r['name'],r['name'],r['level'],r['status'],muted)
    record_probes(con,probes,add,now)
    record_netdev(con,netdev,add)
    # HyperX RMM's own backup (hxbackup): critical when the last run failed or the newest backup is too old.
    if backup:add('rmm:self-backup','HyperX RMM self-backup',backup[0],backup[1])
    # HX HIGH AVAILABILITY 1.0: the warm standby's lag and agent relays that lost their link (warnings only).
    try:
        import hxha
        sb=hxha.standby_health(now=now)
        if sb:add('rmm:standby','HyperX RMM warm standby',sb[0],sb[1])
        for key,subject,lev,msg in hxha.relay_health(now=now):add(key,subject,lev,msg)
    except Exception as e:print('High availability status not read:',type(e).__name__)
    # Incidents opened by automation workflows (hxautomation), until an administrator closes them on the Automation page.
    try:
        import hxautomation
        for key,subject,lev,msg in hxautomation.sentinel_observations(now):add(key,subject,lev,msg)
    except Exception as e:print('Automation incidents not read:',type(e).__name__)
    changes=advance(con,obs,now)
    close_removed_probes(con,probes,now)
    close_removed_netdev(con,netdev,now)
    # Hourly and daily rollups for long history (and probe uptime); raw retention follows Settings -> Metric history.
    import hxhistory; hxhistory.rollup(con,now,'metrics','host')
    con.execute('DELETE FROM events WHERE ts<?',(now-90*86400,))
    con.execute("DELETE FROM incidents WHERE state='clear' AND last<?",(now-90*86400,))
    inc=[]
    for r in con.execute("SELECT * FROM incidents WHERE state='open' ORDER BY CASE level WHEN 'critical' THEN 0 ELSE 1 END, first"):
        item=dict(r);o=obs.get(r['key']);item['observation']='maintenance' if o and o[3] else 'unavailable' if not o or o[1]=='unknown' else 'current';inc.append(item)
    con.commit()
    return dict(version='1.1.0',sampled=now,hosts=hosts,endpoints=endpoints,probes=probe_rows(con,probes,now),probe_error=(probes or {}).get('error'),incidents=inc,events=[dict(r) for r in con.execute('SELECT * FROM events ORDER BY id DESC LIMIT 100')],suppressed=sorted(suppress),observations=len(obs),metric_samples=con.execute('SELECT count(*) FROM metrics').fetchone()[0]),changes

# Uptime probes (hxprobes, configured on the Uptime probes page). Each run checks the due probes; a failing probe, and
# one whose incident is still open, is checked on every run, so an incident opens or resolves after two checks in a row.
PROBE_STATE=STATE/'probes.json'
def run_probes(con,now):
    import hxprobes
    cfg=hxprobes.load()
    try:last=json.loads(PROBE_STATE.read_text())
    except (OSError,ValueError):last={}
    last=last if isinstance(last,dict) else {}
    sig=lambda pr:json.dumps(pr,sort_keys=True)
    last={k:v for k,v in last.items() if isinstance(v,dict) and any(pr['id']==k and v.get('sig')==sig(pr) for pr in cfg['probes'])}
    confirming={r[0][len('probe:'):] for r in con.execute("SELECT key FROM incidents WHERE key LIKE 'probe:%' AND state='open'")}
    due=[pr for pr in cfg['probes'] if hxprobes.due(pr,last.get(pr['id']),now,pr['id'] in confirming)]
    with cf.ThreadPoolExecutor(max_workers=16) as pool:fresh={r['id']:dict(r,sig=sig(pr)) for pr,r in zip(due,pool.map(hxprobes.run,due))}
    state={**last,**fresh}
    p.atomic(PROBE_STATE,json.dumps(state,allow_nan=False))
    return dict(items=[dict(probe=pr,result=state.get(pr['id']),fresh=pr['id'] in fresh) for pr in cfg['probes']],error=cfg.get('error'))

def record_probes(con,probes,add,now):
    for item in (probes or {}).get('items',[]):
        pr,r=item['probe'],item['result']
        if not (pr['enabled'] and r and item['fresh']):continue
        add('probe:'+pr['id'],pr['name'],r['level'],r['status'])
        stamp=int(r['checked'])//60*60
        if r.get('up') is not None:con.execute('INSERT OR REPLACE INTO metrics VALUES(?,?,?,?)',(stamp,'probe:'+pr['id'],'up',100 if r['up'] else 0))
        if r.get('ms') is not None:con.execute('INSERT OR REPLACE INTO metrics VALUES(?,?,?,?)',(stamp,'probe:'+pr['id'],'ms',r['ms']))

def close_removed_probes(con,probes,now):
    # A deleted or paused probe cannot resolve its own incident: close it with a note, without a notification.
    keep={'probe:'+i['probe']['id'] for i in (probes or {}).get('items',[]) if i['probe']['enabled']}
    for r in con.execute("SELECT key,subject FROM incidents WHERE key LIKE 'probe:%' AND state='open'").fetchall():
        if r['key'] in keep:continue
        con.execute("UPDATE incidents SET state='clear',bad=0,good=0,last=? WHERE key=?",(now,r['key']))
        con.execute('INSERT INTO events(ts,key,subject,level,message) VALUES(?,?,?,?,?)',(now,r['key'],r['subject'],'healthy','Closed: probe removed or paused'))

def probe_rows(con,probes,now):
    import hxhistory
    out=[]
    for item in (probes or {}).get('items',[]):
        pr,r=item['probe'],item['result'] or {}; key='probe:'+pr['id']
        row={k:pr[k] for k in ('id','name','kind','target','port','enabled','interval','severity')}
        row.update({k:r.get(k) for k in ('level','status','ms','up','checked','code','loss','cert_days','cert_expires')})
        if not pr['enabled']:row.update(level='disabled',status='Paused')
        elif not r:row.update(level='unknown',status='Waiting for the first check')
        row['uptime']={str(d):hxhistory.average(con,key,'up',d*86400,now,'host') for d in (1,7,30,90)}
        row['days']=[dict(ts=x[0],up=round(x[1],2)) for x in con.execute("SELECT ts,avg FROM metrics_day WHERE name=? AND metric='up' AND ts>=? ORDER BY ts",(key,int(now)//86400*86400-29*86400))]
        row['trend']=[dict(ts=x[0],ms=x[1]) for x in con.execute("SELECT (ts/900)*900,round(avg(value),1) FROM metrics WHERE host=? AND metric='ms' AND ts>=? GROUP BY ts/900 ORDER BY 1",(key,int(now-86400)))]
        out.append(row)
    return out

# Network devices (hxnetdev, Monitoring -> Network devices). Like the probes: each run polls the devices that are due,
# and a device that fails or has an open incident is polled on every run, so incidents open and resolve after two
# checks in a row. A device that does not answer keeps its other checks (ports, supplies, battery) open as unknown.
NETDEV_STATE=STATE/'network-devices.json'
def run_netdev(con,now):
    import hxnetdev
    cfg=hxnetdev.load()
    try:last=json.loads(NETDEV_STATE.read_text())
    except (OSError,ValueError):last={}
    prev=last if isinstance(last,dict) else {}
    sig=lambda d:json.dumps(d,sort_keys=True)
    last={k:v for k,v in prev.items() if isinstance(v,dict) and any(d['id']==k and v.get('sig')==sig(d) for d in cfg['devices'])}
    failing={r[0].split(':')[1] for r in con.execute("SELECT key FROM incidents WHERE key LIKE 'netdev:%' AND state='open'")}
    due=[d for d in cfg['devices'] if hxnetdev.due(d,last.get(d['id']),now,d['id'] in failing)]
    with cf.ThreadPoolExecutor(max_workers=16) as pool:polled=list(pool.map(lambda d:hxnetdev.poll(d,now),due))
    fresh={}
    for d,r in zip(due,polled):
        checks=hxnetdev.evaluate(d,r); old=prev.get(d['id']) if isinstance(prev.get(d['id']),dict) and prev[d['id']].get('kind')==d['kind'] else {}
        if not r.get('up'):
            # Keep the facts and checks of the last answer, the checks as unknown, so their incidents stay open.
            keep=[dict(c,level='unknown',message='Device not answering') for c in old.get('checks',[])[1:]]
            r={**{k:v for k,v in old.items() if k in ('system','interfaces','printer','ups')},**r}; checks=checks+keep
        fresh[d['id']]=dict(r,checks=checks,sig=sig(d),kind=d['kind'])
    state={**last,**fresh}
    p.atomic(NETDEV_STATE,json.dumps(state,allow_nan=False))
    rows=[]
    for d in cfg['devices']:
        r=state.get(d['id'])
        if not d['enabled']:row=dict(hxnetdev.summary(d,{},[]),level='disabled',status='Paused')
        elif not r:row=hxnetdev.summary(d,{},[])
        else:row=hxnetdev.summary(d,r,r['checks'])
        row['interval']=d['interval'];rows.append(row)
    out=dict(schema=1,sampled=now,devices=rows,error=cfg.get('error'))
    p.atomic(ROOT/'network-devices.json',json.dumps(out,allow_nan=False),0o644)
    # HX NETWORK MAP 1.0: switches and routers that answered are also read for the network map, every 15 minutes.
    try:
        topo=hxnetdev.load_topology();ids={d['id'] for d in cfg['devices']};topo={k:v for k,v in topo.items() if k in ids and isinstance(v,dict)}
        tdue=[d for d in cfg['devices'] if (state.get(d['id']) or {}).get('up') and hxnetdev.topology_due(d,topo.get(d['id']),now)][:16]
        if tdue:
            with cf.ThreadPoolExecutor(max_workers=8) as pool:got=list(pool.map(lambda d:hxnetdev.poll_topology(d,(state.get(d['id']) or {}).get('interfaces')),tdue))
            topo.update({t['id']:t for t in got})
        if tdue or len(topo)!=len(hxnetdev.load_topology()):p.atomic(hxnetdev.TOPOLOGY,json.dumps(topo,allow_nan=False))
    except Exception as e:print('Network map read failed:',type(e).__name__,flush=True)
    return dict(items=[dict(device=d,result=state.get(d['id']),fresh=d['id'] in fresh) for d in cfg['devices']],error=cfg.get('error'))

def record_netdev(con,netdev,add):
    for item in (netdev or {}).get('items',[]):
        d,r=item['device'],item['result']
        if not (d['enabled'] and r and item['fresh']):continue
        for c in r['checks']:add(c['key'],c['subject'],c['level'],c['message'])
        if r.get('up') is not None:con.execute('INSERT OR REPLACE INTO metrics VALUES(?,?,?,?)',(int(r['checked'])//60*60,'netdev:'+d['id'],'up',100 if r['up'] else 0))

def close_removed_netdev(con,netdev,now):
    # A deleted or paused device, or a check that no longer exists (a port taken off the watch list), cannot resolve
    # its own incident: close it with a note, without a notification.
    if netdev is None or netdev.get('error'):return
    keep=set()
    for i in netdev.get('items',[]):
        if i['device']['enabled'] and i['result']:keep|={c['key'] for c in i['result'].get('checks',[])}
        elif i['device']['enabled']:keep|={k for k in ('netdev:'+i['device']['id'],)}
    for r in con.execute("SELECT key,subject FROM incidents WHERE key LIKE 'netdev:%' AND state='open'").fetchall():
        if r['key'] in keep:continue
        con.execute("UPDATE incidents SET state='clear',bad=0,good=0,last=? WHERE key=?",(now,r['key']))
        con.execute('INSERT INTO events(ts,key,subject,level,message) VALUES(?,?,?,?,?)',(now,r['key'],r['subject'],'healthy','Closed: device or check removed or paused'))

def route(changes,routing=None):
    # HX POLICIES 1.0: [(channels or None for every channel, changes)]. A change about a device follows the alert routing
    # of the device's policies: only their channels, and nothing below their lowest severity (a recovery follows the
    # channels of its incident). Everything else goes to every channel, as before.
    import hxnotify
    out={}
    for ch in changes:
        rt=None
        if routing:
            try: rt=routing(ch[0])
            except Exception: rt=None
        if rt:
            if ch[2]!='healthy' and hxnotify.rank(ch[2])<hxnotify.rank(rt.get('min_severity','info')): continue
            key=tuple(rt['channels'])
        else: key=None
        out.setdefault(key,[]).append(ch)
    return [(None if k is None else list(k),v) for k,v in out.items()]
def notify(changes,routing=None,smart=None):
    # Optional notification channels (root-only /etc/hyperx-rmm/notify.json), shared with Patch Center.
    # HX SMART ALERTING 1.0: smart=(changes to tell, notes, held, devices, alerts) from hxcorrelate.triage gives one
    # grouped notice per routing batch (flapping and acknowledged changes held, storms and related changes folded).
    # Without it (grouping failed) the plain list: as severe as its worst change, a recovery alone is info.
    import hxnotify
    if smart is not None:
        import hxcorrelate
        left,notes,held,names,alerts=smart
        batches={}
        for channels,batch in route(left,routing):batches.setdefault(None if channels is None else tuple(channels),[[],[]])[0].extend(batch)
        for channels,batch in route(notes,routing):batches.setdefault(None if channels is None else tuple(channels),[[],[]])[1].extend(batch)
        outcomes=[];first=True
        for channels,(batch,nb) in batches.items():
            if channels==():outcomes.append(f'{len(batch)+len(nb)} change(s) not notified (policy routing: no channels)');continue
            n=hxcorrelate.compose(batch,nb,held if first else [],names,alerts);first=False
            if n is None:continue
            subject,lines,severity=n
            outcomes.append(hxnotify.send(subject,'\n'.join(lines)+'\n'+HXS.OPS_URL+'/#sentinel',severity=severity,only=None if channels is None else list(channels)))
        return '; '.join(outcomes) or 'Nothing to send (flapping, acknowledged or policy routing)'
    outcomes=[]
    for channels,batch in route(changes,routing):
        if channels==[]: outcomes.append(f'{len(batch)} change(s) not notified (policy routing: no channels)'); continue
        subject='HyperX Sentinel incident changes'; body='\n'.join(f'{lev.upper()} | {subject} | {message}' for _,subject,lev,message in batch[:30])+'\n'+HXS.OPS_URL+'/#sentinel'
        levels={lev for _,_,lev,_ in batch}
        severity='critical' if 'critical' in levels else 'warning' if levels-{'healthy'} else 'info'
        outcomes.append(hxnotify.send(subject,body,severity=severity,only=channels))
    return '; '.join(outcomes) or 'Nothing to send (policy routing)'
def policy_routing(pol,known):
    # HX POLICIES 1.0: incident key -> the alert routing of its device's policies (None: every channel).
    if not pol: return None
    def routing(key):
        h=incident_host(key,known)
        return pol.routing(h) if h else None
    return routing

def webhooks(changes,now,registered=None,incidents=None):
    # HX API ACCESS 1.0.0: incident.opened / incident.changed / incident.resolved for outbound webhooks (hxwebhooks).
    # HX API ACCESS 1.1.0: device.offline / device.online (an agent's own incident), device.enrolled / device.removed and
    # alert.acknowledged (read from the Alerts page's acknowledgements, once each).
    try:
        import hxwebhooks
        for key,subject,lev,message in changes[:200]:
            host=hxwebhooks.incident_host(key)
            hxwebhooks.emit(hxwebhooks.incident_event(message),dict(key=key,device=host,subject=subject,level=lev,message=message,at=now,url=HXS.OPS_URL+'/#sentinel'),[host] if host else [],now)
            ev=hxwebhooks.device_event(key,message)
            if ev and host in (registered or {}):hxwebhooks.emit(ev,dict(device=host,status=message.split(': ',1)[-1],level=lev,at=now,url=HXS.OPS_URL+'/#device/'+host+'/agents'),[host],now)
    except Exception as e:print('Incident webhooks not queued:',type(e).__name__)
    try:
        import hxwebhooks
        added,removed=hxwebhooks.device_changes(list(registered or {}),now)
        for ev,names in (('device.enrolled',added),('device.removed',removed)):
            for h in names[:200]:
                hxwebhooks.emit(ev,dict(device=h,platform=(registered or {}).get(h),at=now,url=HXS.OPS_URL+'/#agents'),[h],now)
    except Exception as e:print('Device webhooks not queued:',type(e).__name__)
    try:
        import hxwebhooks
        for i in (incidents or [])[:500]:
            a=i.get('ack') if isinstance(i,dict) else None
            if not isinstance(a,dict):continue
            host=hxwebhooks.incident_host(i.get('key',''))
            hxwebhooks.emit_once('ack:%s:%s:%s'%(i.get('key'),i.get('first'),a.get('at')),'alert.acknowledged',
                dict(key=i.get('key'),device=host,subject=i.get('subject'),level=i.get('level'),message=i.get('message'),opened=i.get('first'),
                     by=a.get('by'),at=a.get('at'),note=a.get('note'),url=HXS.OPS_URL+'/#alerts'),[host] if host else [],now)
    except Exception as e:print('Acknowledgement webhooks not queued:',type(e).__name__)

def main():
    import ops4
    cfg=settings(); legacy=load(pathlib.Path('/etc/hyperx-rmm/ops/compliance.json'))
    for kind in ('linux','windows'):
        for h in legacy.get(kind,[]):
            if isinstance(h,str) and p.HOST.fullmatch(h): cfg['expected'][h]=kind
    registered=p.enrolled();reports={h:p.report(h,'heartbeat') for h in registered}
    try:ops=ops4.snapshot()
    except Exception:ops={}
    comp=load(ROOT/'compliance.json');lc={}
    with cf.ThreadPoolExecutor(max_workers=8) as pool:endpoints=list(pool.map(probe,cfg['endpoints'].items()))
    with open_db(STATE/'history.sqlite3') as con:
        try:probes=run_probes(con,time.time())
        except Exception as e:probes={'items':[],'error':'Uptime probes failed ('+type(e).__name__+')'}
        try:netdev=run_netdev(con,time.time())
        except Exception as e:netdev=None;print('Network devices not polled:',type(e).__name__)
        now=time.time()
        try:
            import hxbackup; backup=hxbackup.health(hxbackup.read_status(),now)
        except Exception: backup=('unknown','Self-backup status unavailable')
        pol=policy_resolver()
        result,changes=build(con,cfg,registered,reports,ops,comp,lc,endpoints,now,probes,backup,netdev,pol)
        # HX SMART ALERTING 1.0: flapping, storms and related incidents (hxcorrelate), and the Incident center's groups.
        smart=None
        try:
            import hxcorrelate
            names={r['name'] for r in result['hosts']}
            left,notes,held=hxcorrelate.triage(con,changes,names,now,cfg.get('alerts'))
            smart=(left,notes,held,names,cfg.get('alerts'))
            hxcorrelate.annotate(con,result['incidents'],names,now,cfg.get('alerts'))
            con.commit()
        except Exception as e:print('Incident grouping failed:',type(e).__name__)
    webhooks(changes,now,registered,result.get('incidents'))
    prior=load(ROOT/'sentinel.json'); result['notification']=prior.get('notification','Disabled') if cfg.get('notify') is True else 'Disabled'
    if (changes or (smart and smart[1])) and cfg.get('notify') is True:
        try:result['notification']=notify(changes,policy_routing(pol,{**cfg['expected'],**registered}),smart)
        except Exception:result['notification']='Notification failed'
    p.atomic(ROOT/'sentinel.json',json.dumps(result,allow_nan=False),0o644)
    try:  # HX POSTURE 1.0: the Posture page (read-only)
        import posture; posture.write(registered,now,ROOT/'posture.json')
    except Exception as e:print('Posture not written:',type(e).__name__)
    try:  # HX CONFIG CHECKS 1.0: baseline checks, drift alerts and the compliance view (read-only)
        import hxchecks; hxchecks.write(registered,now,ROOT/'checks.json',ROOT/'checks-state.json')
    except Exception as e:print('Configuration checks not written:',type(e).__name__)
    print(f'Sentinel: {len(registered)} enrolled, {len(result["incidents"])} open incidents')
if __name__=='__main__':main()
