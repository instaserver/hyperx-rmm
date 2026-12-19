"""Independent Ops sources; no legacy collector, Homepage, or Glances runtime reads."""
import json, os, pathlib, time, re, urllib.error, urllib.parse, urllib.request, concurrent.futures, math, datetime
CONFIG=pathlib.Path('/etc/hxrmm/ops/native-integrations.json')
# HX RMM: the cluster's node names are read from the cluster itself on every collection (HyperX Ops listed its two
# lab nodes here). Empty until a Proxmox VE endpoint is configured.
NODES=()
NPM_ADMIN=pathlib.Path('/etc/hxrmm/npm/admin.json')
def config():
    # A fresh install has no integrations yet, so the file is optional: no Proxmox, no links, no expected hosts, and
    # the Nginx Proxy Manager that the installer runs on this server (its root-only admin account).
    d=json.loads(CONFIG.read_text()) if CONFIG.exists() else {'schema':1}
    assert d['schema']==1
    for k,v in (('credentials',{}),('widgets',{}),('links',[]),('expected',[]),('pve_endpoints',[])): d.setdefault(k,v)
    if 'npm' not in d:
        a=json.loads(NPM_ADMIN.read_text())
        d['npm']=dict(url='http://127.0.0.1:81',allow_private_http=True,identity=a['email'],secret=a['password'])
    return d

def api(o,e,path):
    # HX RMM: through the Proxmox connector's read-only relay; the token stays in the connector.
    return o.proxmox_read('pve',path)

def replication(rows,guests,configured,ha,now,policy=None):
    # Settings -> Warnings & thresholds (hxalerts): the default interval, the template interval, each VM's own interval
    # and what a failed, stale or missing job raises.
    import hxalerts as A
    policy=policy or A.load()
    by={str(x['vmid']):x for x in guests if x.get('type') in ('qemu','lxc')}; ids={str(x['id']):x for x in configured}; observed={}
    for source,rs in rows:
        for r in rs:
            ident=str(r.get('id',''))
            if not re.fullmatch(r'\d+-\d+',ident):raise ValueError('Invalid replication ID')
            if ident in observed:raise ValueError('Duplicate replication status')
            observed[ident]=(source,r)
    out=[]
    for ident in sorted(set(ids)|set(observed)):
        vm=ident.split('-')[0]; g=by.get(vm,{}); c=ids.get(ident,{}); source,r=observed.get(ident,(g.get('node','Unknown'),{})); target=r.get('target',c.get('target','Unknown')); last=None
        try:
            v=float(r['last_sync']); last=v if math.isfinite(v) and 0<v<=now else None
        except (ValueError,TypeError,KeyError):pass
        age=now-last if last is not None else None; template=str(g.get('template',0))=='1'; limit,why=A.replication_policy(vm,template,policy)
        if str(c.get('disable',r.get('disable',0)))=='1': lev,status='disabled','Disabled'
        elif not r or not g or source!=g.get('node') or target not in NODES or source==target: lev,status='unknown','Missing or inconsistent replication status'
        elif r.get('error') or str(r.get('fail_count','')) not in ('0','0.0'): lev,status=A.level('replication.failed',policy),'Failed or invalid job status'
        elif limit is not None and (age is None or age>limit): lev,status=A.level('replication.stale',policy),'Stale or missing recovery point'
        elif age is None and not r.get('pid'): lev,status='healthy','No recovery point yet (age not monitored)'
        elif r.get('pid'): lev,status='warning','Syncing'
        else: lev,status='healthy','Current'
        name=g.get('name','VM '+vm);out.append(dict(id=ident,vmid=vm,name=name,vm_name=name,source=source,target=target,schedule=r.get('schedule',c.get('schedule','Unknown')),level=lev,status=status,last_sync=last,age_seconds=age,
                                                    expected_seconds=limit,expected_source=why,template=template,note=(policy['replication_vms'].get(vm) or {}).get('note','')))
    for sid in ha:
        vm=sid.split(':')[-1]
        if not any(x['vmid']==vm for x in out):out.append(dict(id='missing-'+vm,vmid=vm,name=by.get(vm,{}).get('name','VM '+vm),source=by.get(vm,{}).get('node','Unknown'),target='Unknown',level=A.level('replication.missing_ha',policy),status='No HA replication job'))
    return out

def hxalerts_on(key):
    import hxalerts
    return hxalerts.on(key)

def ha_display(current,configured,services):
    """Keep direct API status labels and validate identities across all HA views."""
    if not isinstance(current,list) or not isinstance(configured,list) or not isinstance(services,dict):
        raise ValueError('Invalid HA inventory')
    expected_controls={'quorum','master','fencing',*('lrm:'+n for n in NODES)}
    configured_ids=[r['sid'] for r in configured]
    if len(set(configured_ids))!=len(configured_ids) or set(configured_ids)!=set(services) or not configured_ids:
        raise ValueError('Configured HA resources differ from manager inventory')
    seen=set(); resource_ids=set(); rows=[]
    for r in current:
        ident=r['id']; label=r['status']; kind=r['type']
        if not isinstance(ident,str) or not isinstance(label,str) or not label.strip() or ident in seen:
            raise ValueError('Invalid or duplicate HA display row')
        seen.add(ident)
        if kind=='service':
            sid=r['sid']
            if ident!='service:'+sid or sid not in services or sid in resource_ids:
                raise ValueError('Unexpected HA service identity')
            if r.get('node')!=services[sid].get('node') or r.get('crm_state')!=services[sid].get('state'):
                raise ValueError('HA status changed during collection')
            resource_ids.add(sid)
        elif ident not in expected_controls or kind!=ident.split(':')[0]:
            raise ValueError('Unexpected HA control row')
        rows.append(dict(name=ident,label=label))
    if resource_ids!=set(configured_ids) or not expected_controls.issubset(seen):
        raise ValueError('HA display coverage incomplete')
    return rows

def ha_coverage(old,new):
    """Compare resource IDs and control IDs independently, never just counts."""
    def split(rows):
        names=[r['name'] for r in rows]
        if len(names)!=len(set(names)):raise ValueError('Duplicate HA display identity')
        services={n.removeprefix('service:') for n in names if n.startswith('service:')}
        controls={n for n in names if not n.startswith('service:')}
        return services,controls
    old_services,old_controls=split(old); new_services,new_controls=split(new)
    return old_services-new_services,old_controls-new_controls

def cluster(o,e):
    result=dict(state='Unknown',quorum='Unknown',nodes='Unknown',ha='Unknown',zfs='Unknown',replication='Unknown',ha_rows=[],replication_jobs=[]); errors=[]
    global NODES
    if not o.pve_endpoints():return dict(result,state='Not configured'),[]
    try:
        status=api(o,e,'/cluster/status'); NODES=tuple(sorted(x['name'] for x in status if x.get('type')=='node' and isinstance(x.get('name'),str))); c=next((x for x in status if x.get('type')=='cluster'),None); ns={x['name']:x for x in status if x.get('type')=='node'}; online=[n for n in NODES if str(ns.get(n,{}).get('online',0))=='1']; q=c is None or str(c['quorate'])=='1';result.update(quorum='Quorate' if c is not None and q else 'Single node (no cluster)' if c is None else 'No quorum',nodes=f'{len(online)} / {len(NODES)}',state='Healthy' if q and len(online)==len(NODES) else 'Critical: node or quorum unavailable')
    except Exception:return result,['Cluster status unavailable']
    ha={}
    try:
        configured_ha=api(o,e,'/cluster/ha/resources')
        if not configured_ha: raise LookupError('no HA resources')
        snap=api(o,e,'/cluster/ha/status/manager_status'); m=snap['manager_status']; ha=m['service_status']; lrms=snap['lrm_status']; now=time.time()
        if not isinstance(ha,dict) or set(lrms)!=set(NODES) or not all(-5<=now-float(x['timestamp'])<=30 for x in [m,*lrms.values()]):raise ValueError()
        current=api(o,e,'/cluster/ha/status/current'); configured_ha=api(o,e,'/cluster/ha/resources')
        result['ha_rows']=ha_display(current,configured_ha,ha); modes=[str(x.get('mode')) for x in lrms.values()]; states=[str(x.get('state')) for x in ha.values()]
        result['ha']='Critical: HA error' if any(x in ('error','fence','fencing') for x in states) or str(snap['quorum']['quorate'])!='1' else 'Healthy' if all(x=='started' for x in states) and all(x=='active' for x in modes) else 'Warning: HA transitional or maintenance' if hxalerts_on('cluster.ha_transitional') else 'Healthy (HA in maintenance or a transitional state; not alerted)'
        fencing=next(r for r in current if r['id']=='fencing')
        if fencing.get('armed-state')!='armed':
            result['ha']='Warning: HA fencing '+str(fencing.get('armed-state','Unknown')) if result['ha']!='Critical: HA error' else result['ha']
    except LookupError:result['ha']='Healthy (no HA resources)'
    except Exception:errors.append('HA status unavailable or resource/control inventory inconsistent')
    try:
        guests=api(o,e,'/cluster/resources?type=vm'); configured=api(o,e,'/cluster/replication'); rows=[]
        for n in online:
            try:rows.append((n,api(o,e,'/nodes/'+n+'/replication')))
            except Exception:errors.append('Replication unavailable on '+n)
        jobs=replication(rows,guests,configured,ha,time.time()); result['replication_jobs']=jobs; result['replication']='Critical: replication failure' if any(x['level']=='critical' for x in jobs) else 'Warning: replication incomplete' if errors or any(x['level'] in ('warning','unknown') for x in jobs) else 'Healthy' if jobs else 'Healthy (no replication jobs)'
    except Exception:errors.append('Replication inventory unavailable')
    try:
        pools=[]
        for n in online:
            rs=api(o,e,'/nodes/'+n+'/disks/zfs'); assert isinstance(rs,list); pools+=rs
        result['zfs']='Critical: ZFS pool unhealthy' if any(str(x.get('health',x.get('status',''))).upper()!='ONLINE' for x in pools) else 'Healthy' if len(online)==len(NODES) and pools else 'Healthy (no ZFS pools)' if len(online)==len(NODES) else 'Unknown'
    except Exception:errors.append('ZFS pool inventory unavailable')
    if errors and result['state']=='Healthy':result['state']='Partial'
    return result,errors

def npm_hosts(o):
    c=config()['npm']; u=urllib.parse.urlsplit(c['url'])
    # The Nginx Proxy Manager that the HX RMM installer runs on this server answers its API on http://127.0.0.1:81.
    if c.get('allow_private_http') is True and u.scheme=='http' and u.hostname in ('127.0.0.1','localhost') and not any((u.username,u.password,u.query,u.fragment)):
        base=c['url'].rstrip('/')+'/api'
    else:base=o.httpsbase(c['url']).rstrip('/')+'/api'
    for attempt in (0,1):
        h={'Authorization':'Bearer '+npm_token(o,base,c,renew=attempt==1)}
        try:hosts=o.get(base+'/nginx/proxy-hosts',h); certs=o.get(base+'/nginx/certificates',h); break
        except urllib.error.HTTPError as x:
            if attempt or x.code not in (401,403):raise
    if not isinstance(hosts,list) or not isinstance(certs,list):raise ValueError('Unexpected NPM response')
    return hosts,certs

# HX RMM PERFORMANCE: an NPM sign-in checks the password with bcrypt (cost 13, about half a second of CPU), and the
# collector read NPM twice a run, every 15 seconds. The token NPM hands out lasts a day, so it is kept and reused: in
# memory for the run, and in /run/hxrmm-collect (tmpfs, root only, gone at reboot, never in a backup) between runs.
NPM_TOKEN=pathlib.Path('/run/hxrmm-collect/npm-token.json')
NPM_TOKEN_REUSE=6*3600  # at most this long, and never closer than an hour to NPM's own expiry
_NPM_TOKEN={}
def _token_until(expires,now):
    try:end=datetime.datetime.fromisoformat(str(expires).replace('Z','+00:00')).timestamp()
    except ValueError:end=now+NPM_TOKEN_REUSE
    return min(now+NPM_TOKEN_REUSE,end-3600)
def npm_token(o,base,c,renew=False):
    key=base+'\n'+c['identity']; now=time.time()
    if not renew:
        t=_NPM_TOKEN.get(key)
        if not t:
            try:
                t=json.loads(NPM_TOKEN.read_text())
                if not isinstance(t,dict) or t.get('key')!=key or not isinstance(t.get('token'),str):t=None
            except (OSError,ValueError):t=None
        if t and now<t.get('until',0) and t.get('at',now+1)<=now:
            _NPM_TOKEN[key]=t; return t['token']
    # Reuse existing account; no privilege changes. Require trusted TLS, never follow redirects.
    req=urllib.request.Request(base+'/tokens',data=json.dumps(dict(identity=c['identity'],secret=c['secret'])).encode(),headers={'Content-Type':'application/json'},method='POST')
    with o.OPENER.open(req,timeout=8) as r:d=json.loads(r.read(65536))
    t=dict(key=key,token=d['token'],at=now,until=_token_until(d.get('expires'),now)); _NPM_TOKEN[key]=t
    if NPM_TOKEN.parent.is_dir():
        tmp=NPM_TOKEN.with_name('.%s.%d'%(NPM_TOKEN.name,os.getpid()))
        try:
            fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'w') as f:json.dump(t,f)
            os.replace(tmp,NPM_TOKEN)
        except OSError:
            try:tmp.unlink()
            except OSError:pass
    return t['token']

def npm(o):
    hosts,certs=npm_hosts(o); enabled=sum(str(x.get('enabled')).lower() in ('1','true') for x in hosts)
    return dict(state='Healthy',enabled=enabled,disabled=len(hosts)-enabled,total=len(hosts),certificates=len(certs))

def source(o):
    errors=[]; e=o.env()
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
        pc=ex.submit(cluster,o,e); np=ex.submit(npm,o)
        p,err=pc.result();errors+=err
        m={}  # HyperX Ops showed a lab package mirror (POM) here; HX RMM has none
        try:n=np.result()
        except Exception:n={};errors.append('NPM direct API unavailable')
    stamp=time.time()
    return dict(summary=dict(state='Partial' if errors else 'OK',online='Agent inventory',updated='HX RMM'),servers=[],pve=p,pom=m,npm=n),stamp,errors
