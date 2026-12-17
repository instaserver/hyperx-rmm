/* HyperX RMM Proxmox health & ZFS 1.0: host health checks (IP addressing, forward and reverse DNS, /etc/hosts, cluster,
   quorum and corosync links, time, certificates, repositories), cluster analysis with recommendations, and ZFS pool
   monitoring. Read-only: the connector only reads Proxmox VE. Every value is rendered as text (CSP: no inline script).
   Self-contained: it fills #pve-health and #zfs wherever those sections live. */
(()=>{'use strict';const $=id=>document.getElementById(id);if(!$('pve-health')&&!$('zfs'))return;
const n=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=String(text);return e;};
const add=(p,...c)=>{p.append(...c.filter(x=>x!==null&&x!==undefined&&x!==false));return p;};
const when=t=>Number.isFinite(t)?new Date(t*1000).toLocaleString([], {dateStyle:'medium',timeStyle:'short'}):'—';
const bytes=v=>{if(typeof v!=='number')return '—';const u=['B','KB','MB','GB','TB','PB'];let i=0;while(v>=1024&&i<u.length-1){v/=1024;i++;}return (v>=10||i===0?Math.round(v):v.toFixed(1))+' '+u[i];};
const LEVEL={critical:'critical',warning:'warning',info:'info',ok:'ok'};const LABEL={critical:'Critical',warning:'Warning',info:'Recommendation',ok:'Passed'};
let D=null,busy=false,area='',err=null,at=0;
async function load(force){if(busy)return;busy=true;const st=$('ph-state');if(st&&force)st.textContent='Checking…';
 try{const r=await fetch('/api/proxmox/health'+(force?'?force=1':''),{credentials:'same-origin',cache:'no-store'});let d={};try{d=await r.json();}catch{}
  if(r.status===401){location.replace('/auth/');return;}
  if(!r.ok){err=d.error||('Request failed ('+r.status+')');D=null;}else if(d.configured===false){err='Proxmox VE is not connected.';D=null;}else{D=d;err=null;}}
 catch(e){err='HyperX RMM cannot reach the Proxmox connector.';}finally{busy=false;at=Date.now();render();}}
function kpi(label,value,detail,level){const c=n('article','card kpi');if(level)c.dataset.level=level;add(c,n('div','label',label),n('div','value',value),n('div','detail',detail));return c;}
function empty(box,msg,link){box.replaceChildren(add(n('div','panel empty'),n('p','',msg),link?(()=>{const a=n('a','button','Connect Proxmox…');a.href='#int-proxmox';return a;})():null));}
function item(f){const d=n('details','ph-item');d.dataset.level=f.severity==='info'?'info':f.severity==='ok'?'ok':f.severity;
 const s=n('summary','ph-row');add(s,n('span','ph-sev',LABEL[f.severity]),n('span','ph-subject',f.subject),n('span','ph-title',f.title),n('span','ph-areaname',(D.areas||{})[f.area]||f.area));d.append(s);
 const b=n('div','ph-detail');if(f.detail)b.append(n('p','',f.detail));if(f.fix)b.append(add(n('div','ph-fix'),n('h4','',f.severity==='info'?'Recommendation':'How to fix it'),n('p','',f.fix)));
 if(!f.detail&&!f.fix)b.append(n('p','muted','Nothing to do.'));d.append(b);return d;}
function renderHealth(){const root=$('ph-body');if(!root)return;const st=$('ph-state');
 if(err){if(st)st.textContent='Not available';empty(root,err,/not connected/.test(err));return;}
 if(!D){if(st)st.textContent='Loading…';return;}
 if(st)st.textContent='Checked '+when(D.generated)+(D.cached?' · cached':'');
 const s=D.summary,c=s.counts,cl=D.cluster;
 const kp=n('div','kpis ph-kpis');add(kp,kpi('Health score',s.score+'/100',cl?('Cluster '+cl.name+(cl.quorate?' · quorate':' · NO QUORUM')):'Single node',s.score>=85?'healthy':s.score>=60?'warning':'critical'),
  kpi('Critical',c.critical,'Act now',c.critical?'critical':'healthy'),kpi('Warnings',c.warning,'Fix soon',c.warning?'warning':'healthy'),
  kpi('Recommendations',c.info,'Worth doing',null),kpi('Passed',c.ok,'Checks that are fine','healthy'),
  kpi('Nodes',D.nodes.filter(x=>x.online).length+' / '+D.nodes.length,'online',D.nodes.every(x=>x.online)?'healthy':'critical'));
 const nodes=n('div','ph-nodes');for(const x of D.nodes){const k=n('article','card');k.dataset.level=x.online?'healthy':'critical';
  const worst=['critical','warning'].find(v=>D.findings.some(f=>f.severity===v&&(f.subject===x.name||f.subject.startsWith(x.name+' /'))));
  add(k,n('div','name',x.name),n('div','detail',(x.ip||'no address')+' · '+(x.online?'online':'offline')),n('div','detail',worst?((k2=>k2+' '+(worst==='critical'?'critical':k2===1?'warning':'warnings'))(D.findings.filter(f=>f.severity===worst&&(f.subject===x.name||f.subject.startsWith(x.name+' /'))).length)):'No problems'));nodes.append(k);}
 const areas=n('div','ph-areas');for(const a of s.areas){const b=n('button','card ph-area');b.type='button';b.dataset.level=a.worst==='ok'?'healthy':a.worst==='info'?'unknown':a.worst;b.setAttribute('aria-pressed',String(area===a.key));
  add(b,n('b','',a.label),n('small','',[a.critical&&a.critical+' critical',a.warning&&a.warning+' warning',a.info&&a.info+' recommended',a.ok+' passed'].filter(Boolean).join(' · ')));
  b.addEventListener('click',()=>{area=area===a.key?'':a.key;renderHealth();});areas.append(b);}
 const ctl=n('div','ph-controls');const q=n('input');q.type='search';q.id='ph-search';q.placeholder='Node, pool, check…';q.setAttribute('aria-label','Filter findings');q.value=(root.querySelector('#ph-search')||{}).value||'';
 const show=n('select');show.id='ph-show';show.setAttribute('aria-label','Show');for(const [v,t] of [['problems','Problems and recommendations'],['problems-only','Problems only'],['all','Everything, passed checks too']]){const o=n('option','',t);o.value=v;show.append(o);}
 show.value=(root.querySelector('#ph-show')||{}).value||'problems';const again=n('button','button secondary','Check again');again.type='button';again.addEventListener('click',()=>load(true));
 add(ctl,q,show,again,area?(()=>{const b=n('button','button secondary','All areas');b.type='button';b.addEventListener('click',()=>{area='';renderHealth();});return b;})():null);
 const list=n('div','ph-list');const draw=()=>{const t=q.value.trim().toLowerCase(),m=show.value;
  const rows=D.findings.filter(f=>(!area||f.area===area)&&(m==='all'||f.severity!=='ok')&&(m!=='problems-only'||f.severity==='critical'||f.severity==='warning')&&(!t||(f.subject+' '+f.title+' '+f.check+' '+f.detail).toLowerCase().includes(t)));
  list.replaceChildren(...rows.map(item));if(!rows.length)list.append(n('p','empty','Nothing to show. Every check here passed.'));};
 q.addEventListener('input',draw);show.addEventListener('change',draw);draw();
 const foot=n('p','muted','DNS is looked up from the HyperX RMM server. Nothing on Proxmox is changed from this page.'+(D.unreadable&&D.unreadable.length?' Not readable with the current token: '+D.unreadable.slice(0,6).join(', ')+(D.unreadable.length>6?' …':'')+'.':''));
 root.replaceChildren(kp,nodes,add(n('div','sectionhead'),n('h2','','Areas'),n('span','','Choose an area to filter')),areas,add(n('div','sectionhead'),n('h2','','Findings')),ctl,list,foot);}
function tree(p){const t=n('table');const h=n('tr');for(const x of ['Device','State','Read','Write','Checksum',''])h.append(n('th','',x));t.append(add(n('thead'),h));const b=n('tbody');
 for(const v of p.tree){const r=n('tr');const bad=(v.read||0)+(v.write||0)+(v.cksum||0)>0||(v.state&&v.state!=='ONLINE');
  add(r,n('td','','  '.repeat(v.depth)+v.name),n('td',v.state&&v.state!=='ONLINE'?'zf-bad':'',v.state||'—'),n('td',v.read?'zf-bad':'',v.read??'—'),n('td',v.write?'zf-bad':'',v.write??'—'),n('td',v.cksum?'zf-bad':'',v.cksum??'—'),n('td','muted',v.msg||''));if(bad)r.dataset.level='critical';b.append(r);}
 t.append(b);return add(n('div','tablewrap zf-tree'),t);}
function renderZfs(){const root=$('zf-body');if(!root)return;const st=$('zf-state');
 if(err){if(st)st.textContent='Not available';empty(root,err,/not connected/.test(err));return;}
 if(!D){if(st)st.textContent='Loading…';return;}
 if(st)st.textContent='Checked '+when(D.generated);const pools=D.pools||[];
 if(!pools.length){root.replaceChildren(n('p','empty','No node reports a ZFS pool.'));return;}
 const size=pools.reduce((a,p)=>a+(p.size||0),0),alloc=pools.reduce((a,p)=>a+(p.alloc||0),0),zf=D.findings.filter(f=>f.area==='zfs'||f.area==='disks');
 const kp=add(n('div','kpis ph-kpis'),kpi('Pools',pools.length,new Set(pools.map(p=>p.node)).size+' nodes',null),
  kpi('Not ONLINE',pools.filter(p=>p.health!=='ONLINE').length,'pools',pools.some(p=>p.health!=='ONLINE')?'critical':'healthy'),
  kpi('Allocated',size?Math.round(100*alloc/size)+'%':'—',bytes(alloc)+' of '+bytes(size),size&&alloc/size>=.8?'warning':'healthy'),
  kpi('Problems',zf.filter(f=>f.severity==='critical'||f.severity==='warning').length,'ZFS and disk findings',zf.some(f=>f.severity==='critical')?'critical':zf.some(f=>f.severity==='warning')?'warning':'healthy'));
 const list=n('div');for(const p of pools){const c=n('article','panel zf-pool');c.dataset.level=p.health==='ONLINE'?'healthy':'critical';
  const pct=p.size?Math.round(100*p.alloc/p.size):null;const fs=D.findings.filter(f=>f.subject===p.node+' / '+p.name&&f.severity!=='ok');
  add(c,add(n('div','zf-head'),n('h3','',p.node+' / '+p.name),n('span','tag',p.health||'UNKNOWN')),
   add(n('div','zf-meta'),add(n('span',''),'Size ',n('b','',bytes(p.size))),add(n('span',''),'Allocated ',n('b','',pct==null?'—':pct+'%')),add(n('span',''),'Free ',n('b','',bytes(p.free))),
    add(n('span',''),'Fragmentation ',n('b','',p.frag==null?'—':p.frag+'%')),add(n('span',''),'Dedup ',n('b','',p.dedup==null?'—':p.dedup+'×'))),
   pct==null?null:add(n('div','track'),(()=>{const f=n('div','fill');f.style.width=Math.min(100,pct)+'%';c.style.setProperty('--tone',pct>=90?'var(--critical)':pct>=80?'var(--warning)':'var(--healthy)');return f;})()),
   p.scan?n('p','muted','Scan: '+p.scan):null,p.errors?n('p','muted','Errors: '+p.errors):null,p.status?n('p','muted',p.status):null,p.tree.length?tree(p):null,
   fs.length?add(n('div','ph-list'),...fs.map(item)):null);list.append(c);}
 const again=n('button','button secondary','Check again');again.type='button';again.addEventListener('click',()=>load(true));
 root.replaceChildren(kp,add(n('div','ph-controls'),again),list,n('p','muted','Read from Proxmox VE (Disks > ZFS on each node). Scrubs, pool creation and disk replacement are done on the node.'));}
function render(){renderHealth();renderZfs();}
function visible(){return ['#pve-health','#zfs'].includes(location.hash);}
function tick(){if(visible()&&!document.hidden&&(!D&&!err||Date.now()-at>300000))load(false);}
window.addEventListener('hashchange',tick);document.addEventListener('visibilitychange',tick);setInterval(tick,30000);tick();
})();
