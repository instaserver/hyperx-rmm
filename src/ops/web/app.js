'use strict';
const $=id=>document.getElementById(id), el=(tag,cls,txt)=>{const x=document.createElement(tag);if(cls)x.className=cls;if(txt!==undefined&&txt!==null)x.textContent=String(txt);return x;};
const validLevels=new Set(['healthy','warning','critical','unknown','disabled','unconfigured','replicating']);const norm=v=>validLevels.has(v)?v:'unknown';
const statusNames={replicating:'REPLICATION IN PROGRESS',healthy:'HEALTHY',warning:'WARNING',critical:'ATTENTION',unknown:'UNKNOWN',disabled:'DISABLED',unconfigured:'NOT CONFIGURED'};
const val=v=>v===null||v===undefined||v===''?'—':String(v), pct=v=>typeof v==='number'&&Number.isFinite(v)?`${v.toFixed(v%1?1:0)}%`:'—';
const fmtTime=t=>typeof t==='number'&&t>0?new Intl.DateTimeFormat(undefined,{dateStyle:'short',timeStyle:'medium'}).format(new Date(t*1000)):'—';
const bytes=v=>{if(typeof v!=='number'||v<0)return '—';let i=0;while(v>=1024&&i<4){v/=1024;i++;}return `${v.toFixed(i?1:0)} ${['B','KiB','MiB','GiB','TiB'][i]}`;};
const severity=(v,w=80)=>typeof v!=='number'?'unknown':v>=90?'critical':v>=w?'warning':'healthy';
function signal(s){s=String(s||'').toLowerCase();if(/🔴|attention|critical|failed|no quorum|offline|unavailable|degraded|faulted|expired|low space|inactive|unavail/.test(s))return 'critical';if(/🟠|🟡|warning|late|stale|pending|syncing/.test(s))return 'warning';if(/⚪|unknown|partial|disabled|not configured|check manager|n\/a/.test(s))return 'unknown';if(/🟢|healthy|quorate|online|success|active|current|idle/.test(s)||s==='ok')return 'healthy';return 'unknown';}
function flag(level,label){const n=el('span','status');n.dataset.level=norm(level);n.append(el('span','dot'),el('span','',label||statusNames[norm(level)]));return n;}
function fill(id,items){const n=$(id);items=items.filter(Boolean);n.replaceChildren(...(items.length?items:[el('div','empty','No verified data available.')]));}
function kpi(label,value,detail,level){const n=el('article','card kpi');if(level)n.dataset.level=norm(level);n.append(el('div','label',label),el('div','value',val(value)),el('div','detail',detail));if(level){n.querySelector('.value').style.color='var(--tone)';}return n;}
function bar(label,v,w=80){const n=el('div','barline'),row=el('div','row'),b=el('span','barvalue',pct(v));b.dataset.level=severity(v,w);row.append(el('span','barlabel',label),b);const t=el('div','track'),f=el('div','fill');f.dataset.level=severity(v,w);f.style.width=`${typeof v==='number'?Math.max(0,Math.min(100,v)):0}%`;t.append(f);n.append(row,t);return n;}
function server(r){const n=el('article','card'),top=el('div','row');n.dataset.level=norm(r.level);top.append(el('div','name',r.name),flag(r.level));n.append(top,bar('CPU',r.cpu,75),bar('Memory',r.memory),bar('Disk',r.disk),el('div','detail muted',`Busiest filesystem: ${val(r.disk_mount)} · ${r.telemetry_source||'HX RMM Agent'}`));return n;}
function service(name,rows,level){const n=el('article','card');n.dataset.level=norm(level);const top=el('div','row');top.append(el('div','name',name),flag(level));n.append(top);for(const [k,v] of rows){const x=el('div','row barline');x.append(el('span','label',k),el('b','',val(v)));n.append(x);}return n;}
const NS='http://www.w3.org/2000/svg';function svg(tag,attrs,txt){const n=document.createElementNS(NS,tag);for(const[k,v]of Object.entries(attrs))n.setAttribute(k,v);if(txt!==undefined)n.textContent=txt;return n;}
function gauge(r){const n=el('article','card gauge');n.dataset.level=r.capacity_alert_excluded?'disabled':norm(r.level);n.append(el('div','kind',r.kind));const s=svg('svg',{viewBox:'0 0 120 120','aria-label':`${r.name} ${pct(r.percent)} used`,role:'img'});s.append(svg('circle',{cx:60,cy:60,r:47,fill:'none',stroke:'#294354','stroke-width':9}));if(typeof r.percent==='number')s.append(svg('circle',{cx:60,cy:60,r:47,fill:'none',stroke:'var(--tone)','stroke-width':9,'stroke-linecap':'round','stroke-dasharray':`${Math.PI*94*r.percent/100} ${Math.PI*94}`,transform:'rotate(-90 60 60)'}));s.append(svg('text',{x:60,y:60,'text-anchor':'middle','dominant-baseline':'middle',fill:'var(--text)','font-size':24,'font-weight':750},pct(r.percent)),svg('text',{x:60,y:78,'text-anchor':'middle',fill:'var(--muted)','font-size':9},'UTILIZED'));n.append(s,el('div','name',r.name),el('div','detail',`${bytes(r.used)} / ${bytes(r.total)}`),flag(r.capacity_alert_excluded?'disabled':r.level,r.capacity_alert_excluded?'CAPACITY EXCLUDED':undefined),el('div','detail',r.detail||r.status));return n;}
function event(r){const n=el('div','event'),mid=el('div');n.dataset.level=norm(r.severity);mid.append(el('div','subject',r.subject),el('div','message',r.message));n.append(el('span','dot'),mid,el('time','',fmtTime(r.ts)));return n;}
function table(headers,rows){if(!rows.length)return el('div','empty','No verified data available.');const t=el('table'),head=el('thead'),tr=el('tr');for(const h of headers)tr.append(el('th','',h));head.append(tr);t.append(head);const body=el('tbody');for(const r of rows){const tr=el('tr');for(const v of r){const td=el('td');if(v instanceof Node)td.append(v);else td.textContent=val(v);tr.append(td);}body.append(tr);}t.append(body);return t;}
let data=null,lastFetch=0,busy=false,historySeq=0,installPrompt=null,lastChart=0,lastTab='';
/* HX RMM DASHBOARD 2.0.0: generic overview built from the enrolled agents. */
const LEVEL_RANK={critical:0,warning:1,unknown:2,healthy:3};
function ago(t){if(typeof t!=='number'||!Number.isFinite(t))return '—';const s=Math.max(0,Date.now()/1000-t);return s<90?'Just now':s<3600?`${Math.round(s/60)} min ago`:s<86400?`${Math.round(s/3600)} h ago`:`${Math.round(s/86400)} d ago`;}
function fleetRows(d,ss){const f=d.fleet;if(!f||!Array.isArray(f.agents))return [];const by=new Map(ss.map(x=>[x.name,x]));return f.agents.filter(a=>a&&typeof a.name==='string').map(a=>{const m=by.get(a.name)||{},hot=[['CPU',m.cpu],['Memory',m.memory],['Disk',m.disk]].filter(([,v])=>typeof v==='number'&&v>=80);let level,note;if(a.online!==true){level='critical';note='Offline';}else if(m.level==='critical'||m.level==='warning'){level=m.level;note=hot.length?hot.map(([k,v])=>`${k} ${Math.round(v)}%`).join(' · '):(m.status||'Check device');}else if(a.status==='update_available'){level='warning';note='Agent update pending';}else{level=m.level==='healthy'?'healthy':'unknown';note=m.level==='healthy'?'Healthy':'No telemetry yet';}return {...a,cpu:m.cpu,memory:m.memory,disk:m.disk,level,note};}).sort((a,b)=>LEVEL_RANK[a.level]-LEVEL_RANK[b.level]||a.name.localeCompare(b.name));}
function renderDevices(rows){const box=$('devices-preview');if(!box)return;const shown=rows.slice(0,10),linkFor=x=>{const a=el('a','hx-dev-link',x.name);a.href=`#device/${encodeURIComponent(x.name)}/${x.kind==='windows'?'agents-windows':x.kind==='linux'?'agents-linux':'agents'}`;return a;};const t=table(['Device','Platform','Status','CPU','Memory','Disk','Agent','Last seen'],shown.map(x=>[linkFor(x),x.kind==='windows'?'Windows':x.kind==='linux'?'Linux':'Unknown',flag(x.level,x.note),pct(x.cpu),pct(x.memory),pct(x.disk),(x.reported_label||x.reported_version)||'—',ago(x.last_seen)]));const extra=rows.length>shown.length?el('p','muted hx-devices-more',`Showing the ${shown.length} devices that need attention first, out of ${rows.length}.`):null;box.replaceChildren(...[t,extra].filter(Boolean));}
/* HX RMM INTEGRATIONS (Phase 5): one overview card per Synology NAS, from its Storage rows ('NAS01 / Volume 1', 'NAS01 / drives'). */
function synologyCards(st){const by=new Map();for(const r of st){if(r.kind!=='Synology')continue;const nas=String(r.name).split(' / ')[0];if(!by.has(nas))by.set(nas,[]);by.get(nas).push(r);}
 return [...by].map(([nas,rows])=>{const vols=rows.filter(r=>/ \/ /.test(r.name)&&!/ \/ drives$/.test(r.name)),drives=rows.find(r=>/ \/ drives$/.test(r.name)),lv=['critical','warning','unknown','healthy'].find(l=>rows.some(r=>r.level===l))||'unknown';
  return service('Synology '+nas,vols.length||drives?[['Volumes',`${vols.filter(r=>r.level==='healthy').length} / ${vols.length} healthy`],['Drives',drives?drives.status:'—']]:[['Status',rows[0].status],['Detail',rows[0].detail]],lv);});}
/* UPS (Network UPS Tools): one overview card per UPS, from the UPS monitor's live state (d.ups.rows). */
function upsCards(u){if(!u||!Array.isArray(u.rows))return [];const dur=s=>s==null?'—':s<3600?Math.round(s/60)+' min':Math.floor(s/3600)+' h '+Math.round(s%3600/60)+' min';
 return u.rows.map(r=>service('UPS '+r.name,[['Power',r.label],['Battery',r.charge!=null?r.charge+' %':'—'],['Runtime',dur(r.runtime)]].concat(u.plan&&u.plan.ups===r.name?[['Shutdown plan',u.run&&u.run.state==='running'?'Running':u.plan.armed?'Armed':'Not armed']]:[]),r.level));}
function render(d){renderCompliance(d.compliance);const ss=d.servers||[],p=d.cluster||{},m=d.pom||{},npm=d.npm||{},counts=d.replication_counts||{},g=d.guests||{},c=d.containers||{},st=d.storage||[];const any=d.fresh,repKnown=Array.isArray(d.replication)&&d.replication.length>0;const repLev=!repKnown?'unknown':counts.critical?'critical':counts.warning?'warning':counts.unknown?'unknown':counts.replicating?'replicating':counts.healthy?'healthy':'unknown';
 const pve=d.integrations?.proxmox===true,hasStorage=st.length>0;document.body.classList.toggle('hx-no-proxmox',!pve);document.body.classList.toggle('hx-no-storage',!hasStorage);document.body.classList.toggle('hx-no-compliance',!d.compliance);document.body.classList.toggle('hx-no-mirror',d.integrations?.mirror!==true);const fr=fleetRows(d,ss),nWin=fr.filter(x=>x.kind==='windows').length,nLin=fr.filter(x=>x.kind==='linux').length,behind=fr.filter(x=>x.status==='update_available').length;renderDevices(fr);if(window.hxDashboard)window.hxDashboard(fr);/*HX RMM DASHBOARD 1.0*/
 const allRunning=g.qemu?`${g.qemu.running} / ${g.qemu.total}`:'—';const crit=ss.filter(x=>x.level==='critical').length,warn=ss.filter(x=>x.level==='warning').length;
 fill('kpis',[d.fleet&&kpi('Devices online',`${fr.filter(x=>x.online===true).length} / ${fr.length}`,`${nWin} Windows · ${nLin} Linux`,!fr.length?'unknown':fr.some(x=>x.online!==true)?'warning':'healthy'),kpi('Infrastructure health',statusNames[norm(d.overall)],any?'Monitored checks only':'Live readings unavailable',d.overall),pve&&kpi('Running VMs',allRunning,g.lxc?`${g.lxc.running} / ${g.lxc.total} LXC running`:'Proxmox inventory',g.qemu?'healthy':'unknown'),c.running!==undefined&&kpi('Containers',c.running??'—',c.total!==undefined?`${c.total} total`:'Not collected',c.running!==undefined?'healthy':'unknown'),pve&&kpi('Replication',repKnown?(counts.replicating?`${counts.replicating} syncing`:`${counts.healthy||0} current`):'—',repKnown?`${counts.healthy||0} current · ${counts.warning||0} warning · ${counts.critical||0} critical`:'Job data unavailable',repLev),kpi('Resource alerts',any?`${crit} / ${warn}`:'—','Critical / warning hosts',!any?'unknown':crit?'critical':warn?'warning':ss.some(x=>x.level==='unknown')?'unknown':'healthy'),d.fleet&&kpi('Agent versions',behind?`${behind} behind`:'Current',d.fleet.release?.versions?.windows||d.fleet.release?.versions?.linux?`Release ${d.fleet.release.label||d.fleet.release.versions.windows||d.fleet.release.versions.linux}`:'No release published',behind?(window.hxAlerts?.level('agent.outdated','warning')||'warning'):fr.length?'healthy':'unknown')]);
 hxHostsRender(d,ss);/*HX OPS HOSTS 1.0.0*/
 fill('services-preview',[d.fleet&&service('HX RMM server',[['Agent enrollment',d.fleet.release?.deployment_enabled?'On':'Off'],['Agent release',d.fleet.release?.versions?.windows||d.fleet.release?.versions?.linux||'Not published']],d.fleet.release?.versions?.windows||d.fleet.release?.versions?.linux?'healthy':'warning'),pve&&service('Proxmox cluster',[['Quorum',p.quorum],['Nodes',p.nodes]],signal(p.state)),service('Nginx Proxy Manager',[['Enabled hosts',npm.enabled],['Certificates',npm.certificates]],signal(npm.state)),pve&&service('Backup server',[['Datastores',st.filter(x=>x.kind==='PBS'&&x.percent!==null).length||'—'],['Capacity','Storage tab']],st.some(x=>x.kind==='PBS'&&x.level==='critical')?'critical':st.some(x=>x.kind==='PBS'&&x.level==='warning')?'warning':st.some(x=>x.kind==='PBS'&&x.level==='healthy')?'healthy':'unknown'),...synologyCards(st),...upsCards(d.ups),d.integrations?.mirror===true&&service(m.name||'Package mirror',[['Repositories',m.current],['Sync',m.sync]],signal(m.state))]);
 fill('cluster-cards',[kpi('Cluster quorum',p.quorum,'Voting state',signal(p.quorum)),kpi('Cluster nodes',p.nodes,'Online nodes',signal(p.state)),kpi('High availability',p.ha,'Manager and resources',signal(p.ha)),kpi('ZFS pools',p.zfs,'Physical pool health',signal(p.zfs))]);
 $('rep-counts').textContent=repKnown?`${counts.healthy||0} current · ${counts.replicating||0} syncing · ${counts.warning||0} warning · ${counts.critical||0} critical · ${counts.unconfigured||0} not configured`:'';
 $('replication').replaceChildren(table(['VM / CT','Health','Source → target','Schedule','Expected','Last successful sync','Age'],(d.replication||[]).map(j=>{const old=j.last_sync?Math.max(0,Math.floor((Date.now()/1000-j.last_sync)/60)):null,A=window.hxAlerts;return [A?A.vmCell(j):j.name,flag(j.level,j.status==='—'?statusNames[norm(j.level)]:j.status),`${j.source} → ${j.target}`,j.schedule,A?A.expectedCell(j):'—',j.last_sync?fmtTime(j.last_sync):j.last_sync_label,old===null?'—':old<1?'<1 min':old<60?`${old} min`:`${Math.floor(old/60)}h ${old%60}m`];})));
 $('ha-resources').replaceChildren(table(['Resource','Reported state'],(d.ha||[]).map(r=>[r.name,r.label])));
 fill('server-grid',ss.map(server));fill('storage-grid',st.map(gauge));fill('storage-preview',st.slice(0,6).map(gauge));$('storage-time').textContent=st.length?'Sampled '+fmtTime(d.storage_epoch):'No verified storage sample';
 $('pom-time').textContent=m.name?m.name:'';fill('pom-grid',[service('Repository health',[['Current',m.current],['State',m.state]],signal(m.state)),service('Synchronization',[['Status',m.sync],['Repository / log mention',m.repository],['Elapsed',m.elapsed]],signal(m.sync)),service('Schedule & progress',[['Last success',m.last],['Next job',m.next],['Published',m.published],['Host receive rate',m.rx],['Activity',m.activity]],signal(m.state))]);
 fill('events-preview',(d.events||[]).slice(0,5).map(event));fill('event-list',(d.events||[]).map(event));renderLinks();updateSelectors(d);if(location.hash==='#history'&&Date.now()-lastChart>60000)loadChart();
 $('footer-time').textContent='Last collection '+fmtTime(d.sampled_at); updateHeartbeat();
}
function renderLinks(){if(window.hxAppDir){window.hxAppDir.render(data?.links||[]);return;}const links=data?.links||[],q=$('link-search').value.toLowerCase(),groups=new Map();for(const x of links){if(!`${x.name} ${x.group} ${x.description}`.toLowerCase().includes(q))continue;try{const u=new URL(x.href);if(!['http:','https:'].includes(u.protocol)||u.username||u.password||u.search)continue;}catch{continue;}if(!groups.has(x.group))groups.set(x.group,[]);groups.get(x.group).push(x);}const sections=[];for(const [group,items]of groups){const n=el('section'),heading=el('div','sectionhead');heading.append(el('h2','',group));const g=el('div','grid three');for(const x of items){const a=el('a','card linkcard');a.href=x.href;a.target='_blank';a.rel='noopener noreferrer';a.append(el('div','linktitle',x.name+' ↗'),el('div','detail',x.description||new URL(x.href).hostname));g.append(a);}n.append(heading,g);sections.push(n);}fill('links',sections);}
function updateHeartbeat(){const n=$('heartbeat'),title=$('heartbeat-title'),detail=$('heartbeat-detail'),notice=$('notice');const now=Date.now()/1000;const fresh=data?.fresh&&now-data.source_epoch<=180&&now-data.sampled_at<=180&&Date.now()-lastFetch<45000&&navigator.onLine;if(fresh){n.dataset.level='healthy';title.textContent='COLLECTOR LIVE';detail.textContent=`Source updated ${Math.max(0,Math.floor(now-data.source_epoch))}s ago`;notice.hidden=true;}else{n.dataset.level='critical';title.textContent='TELEMETRY UNAVAILABLE';detail.textContent='Fresh data not verified';notice.hidden=false;notice.className='notice critical';notice.textContent='Live data is unavailable or stale. No cached readings are presented as current.';if(data?.fresh){data={...data,fresh:false,overall:'critical',servers:[],replication:[],replication_counts:{},cluster:{},ha:[],pom:{},npm:{},summary:{},storage:[],guests:null,containers:null};render(data);}}}
async function poll(){if(busy)return;busy=true;try{const r=await fetch('/api/status',{cache:'no-store',signal:AbortSignal.timeout(12000)});if(!r.ok)throw Error();data=await r.json();lastFetch=Date.now();render(data);}catch{lastFetch=0;updateHeartbeat();}finally{busy=false;}}
function options(select,values,labels={}){const old=select.value;const sig=JSON.stringify(values);if(select.dataset.sig===sig)return;select.dataset.sig=sig;select.replaceChildren(...values.map(v=>{const o=el('option','',labels[v]||v);o.value=v;return o;}));if(values.includes(old))select.value=old;}
function updateSelectors(d){const series=d.series||[];options($('history-name'),[...new Set(series.map(x=>x.name))]);metrics();}
function metrics(){const n=$('history-name').value;options($('history-metric'),[...new Set((data?.series||[]).filter(x=>x.name===n).map(x=>x.metric))],{cpu:'CPU utilization',memory:'Memory utilization',disk:'Busiest filesystem',capacity:'Storage capacity'});}
async function loadChart(){const token=++historySeq;const name=$('history-name').value,metric=$('history-metric').value,days=$('history-range').value;lastChart=Date.now();if(!name||!metric){$('chart').replaceChildren(el('div','empty','History begins after the first successful collection.'));$('chart-meta').textContent='No samples yet';return;}$('chart-meta').textContent='Loading recorded samples…';try{const r=await fetch('/api/history?'+new URLSearchParams({name,metric,days}),{cache:'no-store',signal:AbortSignal.timeout(10000)});if(!r.ok)throw Error();const j=await r.json();if(token!==historySeq)return;drawChart(j.points,j.step,days);}catch{if(token===historySeq){$('chart').replaceChildren(el('div','empty','History unavailable.'));$('chart-meta').textContent='Request failed';}}}
function drawChart(points,step,days){const valid=points.filter(p=>p.n>0&&typeof p.avg==='number');const total=valid.reduce((a,p)=>a+p.n,0);$('chart-meta').textContent=`${total.toLocaleString()} recorded samples · ${valid.length} / ${points.length} populated buckets · ${step>=86400?Math.round(step/86400)+' day':step>=3600?Math.round(step/3600)+' h':Math.round(step/60)+' min'} per bucket`;if(!valid.length){$('chart').replaceChildren(el('div','empty','No samples for this range.'));return;}const W=900,H=270,L=48,R=18,T=16,B=38,span=Math.max(1,points.length-1),x=i=>L+(W-L-R)*i/span,y=v=>T+(100-Math.max(0,Math.min(100,v)))/100*(H-T-B);const s=svg('svg',{viewBox:`0 0 ${W} ${H}`,role:'img','aria-label':'Historical percentage, average and peak'});for(const v of [0,25,50,75,100]){s.append(svg('line',{x1:L,x2:W-R,y1:y(v),y2:y(v),stroke:'#284453','stroke-dasharray':'4 5'}),svg('text',{x:L-8,y:y(v)+4,fill:'#91a8bb','font-size':11,'text-anchor':'end'},v+'%'));}for(let k=0;k<5;k++){let i=Math.round(span*k/4);const d=new Date(points[Math.min(i,points.length-1)].ts*1000);s.append(svg('text',{x:x(i),y:H-13,fill:'#91a8bb','font-size':11,'text-anchor':k===0?'start':k===4?'end':'middle'},days==='1'?d.toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'}):Number(days)>=365?d.toLocaleDateString([],{month:'short',year:'numeric'}):d.toLocaleDateString([],{month:'short',day:'numeric'})));}
 for(const [key,color]of [['peak','#facc15'],['avg','#56d9ef']]){let path='',active=false;points.forEach((p,i)=>{if(typeof p[key]!=='number'){active=false;return;}path+=`${active?'L':'M'}${x(i).toFixed(2)} ${y(p[key]).toFixed(2)} `;active=true;if(i===0||typeof points[i-1][key]!=='number'){s.append(svg('circle',{cx:x(i),cy:y(p[key]),r:2.6,fill:color}));}});s.append(svg('path',{d:path,fill:'none',stroke:color,'stroke-width':key==='avg'?2.5:1.3,'stroke-linecap':'round','stroke-linejoin':'round'}));}$('chart').replaceChildren(s);}
function route(){let requested=location.hash.slice(1);let tab=({"agents-windows":"agents","agents-linux":"agents","notifications":"events"})[requested]||requested;if(/^device\/[A-Za-z0-9][A-Za-z0-9-]{0,63}\/(agents|agents-windows|agents-linux)$/.test(requested))tab='device';else if(!document.querySelector(`.tabs a[data-tab="${CSS.escape(tab)}"]`))tab='overview';for(const section of document.querySelectorAll('.page'))section.hidden=section.id!==tab;for(const a of document.querySelectorAll('.tabs a')){if(a.dataset.tab===(document.querySelector(`.tabs a[data-tab="${CSS.escape(requested)}"]`)?requested:tab))a.setAttribute('aria-current','page');else a.removeAttribute('aria-current');}if(tab!==lastTab){lastTab=tab;if(tab==='history')loadChart();window.scrollTo({top:0,behavior:'instant'});}}
window.addEventListener('hashchange',route);$('link-search').addEventListener('input',renderLinks);$('history-name').addEventListener('change',()=>{metrics();loadChart();});$('history-metric').addEventListener('change',loadChart);$('history-range').addEventListener('change',loadChart);$('chart-refresh').addEventListener('click',loadChart);window.addEventListener('online',poll);window.addEventListener('offline',updateHeartbeat);document.addEventListener('visibilitychange',()=>{if(!document.hidden)poll();});window.addEventListener('beforeinstallprompt',e=>{e.preventDefault();installPrompt=e;$('install').hidden=false;});$('install').addEventListener('click',async()=>{if(!installPrompt)return;await installPrompt.prompt();installPrompt=null;$('install').hidden=true;});if('serviceWorker'in navigator&&window.isSecureContext)navigator.serviceWorker.register('/sw.js').catch(()=>{});route();poll();setInterval(poll,5000);setInterval(updateHeartbeat,1000);

/*HX OPS HOSTS 1.0.0 BEGIN*/
// HX OPS HOSTS 1.0.0 — Virtualization hosts overview (Virtualization > Hosts and the Overview page).
// Per Proxmox host: current CPU, memory and network, uptime, pending updates, and graphs of the last 15 minutes.
// Read-only: it draws what /api/status already holds (hosts from the collector, updates from the compliance scan).
const hxhSig={};
const hxhRate=v=>{if(typeof v!=='number'||!Number.isFinite(v))return '—';let b=v*8,i=0;while(b>=1000&&i<3){b/=1000;i++;}return `${b.toFixed(b<10&&i?1:0)} ${['b/s','kb/s','Mb/s','Gb/s'][i]}`;};
const hxhUptime=s=>{if(typeof s!=='number'||s<0)return '—';const d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);return d?`${d}d ${h}h`:h?`${h}h ${m}m`:`${m}m`;};
const hxhGiB=v=>typeof v==='number'?(v/2**30).toFixed(v>=100*2**30?0:1):'—';
const hxhLink=(href,cls,title)=>{const a=el('a',cls);a.href=href;a.dataset.hxLink='';if(title)a.title=title;return a;};
const hxhQ=(page,p)=>location.pathname+'?'+new URLSearchParams(p)+'#'+page;
const hxhAgo=t=>{const s=Math.max(0,Math.round(Date.now()/1000-t));return s<90?`${s}s ago`:s<5400?`${Math.round(s/60)} min ago`:`${Math.round(s/3600)} h ago`;};
function hxhNice(v){if(!(v>0))return 1;const e=10**Math.floor(Math.log10(v)),f=v/e;return (f<=1?1:f<=2?2:f<=5?5:10)*e;}
// A 15-minute line chart: one y-axis, recessive grid, crosshair and tooltip on hover.
function hxhChart(points,keys,{max,fmt,label,small}){
 const W=small?220:360,H=small?46:132,L=small?0:44,R=small?0:8,T=small?3:8,B=small?3:20,fig=el('div','hxh-plot');
 const t1=points.length?points[points.length-1].t:Math.floor(Date.now()/1000),t0=t1-900;
 const top=max??hxhNice(Math.max(125000/1.1,...points.flatMap(p=>keys.map(k=>p[k[0]]).filter(v=>typeof v==='number')))*1.1);
 const x=t=>L+(W-L-R)*Math.max(0,Math.min(1,(t-t0)/900)),y=v=>T+(1-Math.max(0,Math.min(top,v))/top)*(H-T-B);
 const s=svg('svg',{viewBox:`0 0 ${W} ${H}`,role:'img',class:'hxh-svg'});
 const vals=k=>points.map(p=>p[k]).filter(v=>typeof v==='number');
 s.setAttribute('aria-label',label+': '+keys.map(([k,n])=>{const v=vals(k);return v.length?`${n} ${fmt(v[v.length-1])} now, peak ${fmt(Math.max(...v))}`:`${n} no samples`;}).join('; '));
 if(!small){for(const f of [0,.5,1]){s.append(svg('line',{x1:L,x2:W-R,y1:y(top*f),y2:y(top*f),class:'hxh-gl'}),svg('text',{x:L-6,y:y(top*f)+3.5,'text-anchor':'end',class:'hxh-axis'},fmt(top*f)));}
  for(const m of [15,10,5,0])s.append(svg('text',{x:x(t1-m*60),y:H-5,'text-anchor':m===15?'start':m===0?'end':'middle',class:'hxh-axis'},m?`−${m} min`:'now'));}
 else s.append(svg('line',{x1:0,x2:W,y1:H-B,y2:H-B,class:'hxh-gl'}));
 for(const [k,,cls] of keys){let d='',on=false,area='',seg=[];const flush=()=>{if(seg.length>1&&keys.length===1)area+=`M${seg[0][0]} ${y(0)} `+seg.map(([a,b])=>`L${a} ${b}`).join(' ')+` L${seg[seg.length-1][0]} ${y(0)}Z `;seg=[];};
  for(const p of points){if(typeof p[k]!=='number'){on=false;flush();continue;}const a=x(p.t).toFixed(1),b=y(p[k]).toFixed(1);d+=`${on?'L':'M'}${a} ${b} `;seg.push([a,b]);on=true;}flush();
  if(area)s.append(svg('path',{d:area,class:'hxh-area '+cls}));if(d)s.append(svg('path',{d,class:'hxh-line '+cls}));}
 if(!points.some(p=>keys.some(([k])=>typeof p[k]==='number')))fig.append(el('div','hxh-nodata','No samples in the last 15 minutes'));
 fig.append(s);if(small||!points.length)return fig;
 // Hover layer: nearest sample, crosshair, dots and a tooltip with the time and every series.
 const cross=svg('line',{y1:T,y2:H-B,class:'hxh-cross'}),dots=keys.map(([,,cls])=>svg('circle',{r:3.5,class:'hxh-dot '+cls})),tip=el('div','hxh-tip'),hit=svg('rect',{x:L,y:0,width:W-L-R,height:H,class:'hxh-hit'});
 const g=svg('g',{class:'hxh-hover'});g.append(cross,...dots);s.append(g,hit);fig.append(tip);
 const show=ev=>{const r=s.getBoundingClientRect(),px=(ev.clientX-r.left)/r.width*W;let best=points[0];for(const p of points)if(Math.abs(x(p.t)-px)<Math.abs(x(best.t)-px))best=p;
  const cx=x(best.t);cross.setAttribute('x1',cx);cross.setAttribute('x2',cx);keys.forEach(([k],i)=>{const v=best[k];dots[i].style.display=typeof v==='number'?'':'none';if(typeof v==='number'){dots[i].setAttribute('cx',cx);dots[i].setAttribute('cy',y(v));}});
  tip.replaceChildren(el('div','hxh-tip-time',new Date(best.t*1000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'})),...keys.map(([k,n,cls])=>{const row=el('div','hxh-tip-row');row.append(el('span','hxh-key '+cls),el('span','',n),el('b','',typeof best[k]==='number'?fmt(best[k]):'—'));return row;}));
  g.classList.add('on');tip.classList.add('on');const left=cx/W*r.width;tip.style.left=`${Math.min(Math.max(left,60),r.width-60)}px`;};
 const hide=()=>{g.classList.remove('on');tip.classList.remove('on');};
 hit.addEventListener('pointermove',show);hit.addEventListener('pointerleave',hide);return fig;
}
function hxhTile(href,title,label,value,detail,level,spark){
 const a=hxhLink(href,'hxh-stat',title);if(level)a.dataset.level=norm(level);a.append(el('span','hxh-label',label));const v=el('span','hxh-value');
 if(value instanceof Node)v.append(value);else v.textContent=value;a.append(v,el('span','hxh-detail',detail));if(spark)a.append(spark);return a;
}
function hxhHost(h,u,agent,compact,stateNote){
 const name=h.name,dev=hxhQ('device/'+name+'/agents',{}).replace('?#','#'),n=el('article','hxh-host');n.dataset.level=norm(h.level);
 const pts=h.series||[],head=el('header','hxh-head'),title=hxhLink(dev,'hxh-name','Open '+name);title.append(el('span','',name));
 const meta=[h.pve?`Proxmox VE ${String(h.pve).replace(/^pve-manager\//,'').split('/')[0]}`:null,h.kernel?`kernel ${h.kernel}`:null,h.cpus?`${h.cpus} CPUs${h.cpu_model&&!compact?' · '+h.cpu_model:''}`:null].filter(Boolean).join(' · ');
 head.append(title,flag(h.level,h.online===false?'OFFLINE':h.status==='Online'?'ONLINE':String(h.status||'UNKNOWN').toUpperCase()),el('span','hxh-meta',meta||stateNote||''));
 n.append(head);
 // Current readings. Proxmox first; the host's own agent stands in for CPU and memory when Proxmox has no answer
 // (never for a node Proxmox reports offline). Network charts start at a 1 Mb/s scale.
 const ag=h.online===false?null:agent,cpu=h.cpu??ag?.cpu??null,mem=h.memory??ag?.memory??null,src=h.cpu==null&&ag?.cpu!=null?' · agent':'';
 const spark=(k,cls,max,fmt,lab)=>compact?hxhChart(pts,[[k,lab,cls]],{max,fmt,label:lab+' last 15 minutes',small:true}):null;
 const net=el('span','hxh-net');net.append(el('span','hxh-in','↓ '+hxhRate(h.net_in)),el('span','hxh-out','↑ '+hxhRate(h.net_out)));
 const load=Array.isArray(h.load)&&h.load.length?'load '+h.load.map(v=>v.toFixed(2)).join(' / '):'load —';
 const pending=u?u.pending:null,upLevel=!u?'unknown':u.level,upValue=!u?'—':pending===null||pending===undefined?'—':pending?`${pending} pending`:'Up to date';
 const upDetail=!u?'No update scan for this host':[u.reboot?'Reboot required':u.reboot===false?'No reboot needed':null,u.sampled?'scanned '+hxhAgo(u.sampled):null].filter(Boolean).join(' · ');
 const stats=el('div','hxh-stats');
 stats.append(
  hxhTile(hxhQ('history',{name,metric:'cpu'}),'CPU history for '+name,'CPU',pct(cpu),(h.cpus?`${h.cpus} CPUs · `:'')+load+src,severity(cpu,75),spark('cpu','hxh-s1',100,v=>v.toFixed(0)+'%','CPU')),
  hxhTile(hxhQ('history',{name,metric:'memory'}),'Memory history for '+name,'Memory',pct(mem),h.mem_total?`${hxhGiB(h.mem_used)} / ${hxhGiB(h.mem_total)} GiB`:'—',severity(mem),spark('memory','hxh-s1',100,v=>v.toFixed(0)+'%','Memory')),
  hxhTile(dev,'Open '+name,'Network',net,'In / out · 1-minute average',null,compact?hxhChart(pts,[['net_in','In','hxh-s1'],['net_out','Out','hxh-s2']],{fmt:hxhRate,label:'Network last 15 minutes',small:true}):null),
  hxhTile(hxhQ('device/'+name+'/agents',{tab:'health'}),'Health & updates for '+name,'Uptime',hxhUptime(h.uptime),typeof h.uptime==='number'?'since '+new Intl.DateTimeFormat(undefined,{dateStyle:'medium',timeStyle:'short'}).format(new Date(Date.now()-h.uptime*1000)):h.online===false?'Node offline':'—',h.online===false?'critical':null),
  hxhTile(hxhQ('compliance',pending?{show:'linux',status:'attention'}:{show:'linux'}),'Linux updates','Updates',upValue,upDetail,upLevel));
 n.append(stats);
 if(!compact){
  const charts=el('div','hxh-charts');
  const chart=(title,now,keys,opts)=>{const f=el('figure','hxh-chart'),cap=el('figcaption');cap.append(el('span','hxh-ctitle',title),el('span','hxh-cnow',now));if(keys.length>1){const lg=el('span','hxh-legend');for(const [,lab,cls] of keys){const i=el('span');i.append(el('span','hxh-key '+cls),document.createTextNode(lab));lg.append(i);}cap.append(lg);}f.append(cap,hxhChart(pts,keys,opts));return f;};
  charts.append(chart('CPU',pct(cpu),[['cpu','CPU','hxh-s1']],{max:100,fmt:v=>v.toFixed(0)+'%',label:'CPU last 15 minutes'}),
   chart('Memory',pct(mem),[['memory','Memory','hxh-s1']],{max:100,fmt:v=>v.toFixed(0)+'%',label:'Memory last 15 minutes'}),
   chart('Network',`↓ ${hxhRate(h.net_in)}  ↑ ${hxhRate(h.net_out)}`,[['net_in','In','hxh-s1'],['net_out','Out','hxh-s2']],{fmt:hxhRate,label:'Network last 15 minutes'}));
  n.append(charts);
  if(u?.items?.length){const d=el('details','hxh-updates');d.append(el('summary','',`Pending packages (${u.items.length} shown)`));const ul=el('ul');for(const t of u.items.slice(0,40))ul.append(el('li','',t));d.append(ul);n.append(d);}
 }
 return n;
}
function hxHostsRender(d,ss){
 const hostsAge=(d.server_now||Date.now()/1000)-(d.hosts_epoch||0),hosts=d.fresh&&Array.isArray(d.hosts)&&hostsAge>=-60&&hostsAge<=180?d.hosts:[],comp=d.compliance&&!d.compliance.stale?d.compliance.updates||[]:[];
 const upd=new Map(comp.filter(x=>x.kind==='linux').map(x=>[String(x.name).toUpperCase(),x])),agents=new Map(ss.map(x=>[String(x.name).toUpperCase(),x]));
 // Without Proxmox data, still list the hosts the agents know, with agent CPU and memory.
 const list=hosts.length?hosts:ss.filter(x=>false/*HyperX Ops: lab Proxmox nodes by name*/).map(x=>({name:x.name,level:'unknown',status:'Proxmox data unavailable',series:[]}));
 const note=hosts.length?'':(d.hosts_state&&d.hosts_state!=='OK'?d.hosts_state:'Waiting for Proxmox host data');
 for(const [id,compact] of [['compute-preview',true],['hx-host-grid',false]]){
  const box=$(id);if(!box)continue;box.className='hxh-grid'+(compact?' hxh-compact':'');
  const sig=JSON.stringify([list,[...upd.entries()].filter(([k])=>list.some(h=>h.name.toUpperCase()===k)),list.map(h=>agents.get(h.name.toUpperCase())??null),note,Math.floor(Date.now()/60000)]);
  if(hxhSig[id]===sig)continue;hxhSig[id]=sig;
  const items=list.map(h=>hxhHost(h,upd.get(h.name.toUpperCase()),agents.get(h.name.toUpperCase()),compact,note));
  if(note&&!items.length)items.push(el('div','empty',note));
  box.replaceChildren(...items);
  let foot=box.nextElementSibling?.classList?.contains('hxh-foot')?box.nextElementSibling:null;
  if(!foot){foot=el('div','hxh-foot muted');foot.dataset.needs='proxmox';box.after(foot);}
  foot.textContent=hosts.length?`Proxmox node data sampled ${fmtTime(d.hosts_epoch)} · graphs are 1-minute averages over the last 15 minutes`+(d.hosts_state&&d.hosts_state!=='OK'?` · ${d.hosts_state}`:''):note;
 }
 // HX RMM LAYOUT 2.1: Virtualization › Hosts lists these nodes next to the other platforms' hosts (navhubs.js).
 window.hxPveHosts={hosts:list,note,pve:d.integrations?.proxmox===true,epoch:d.hosts_epoch};window.hxHostsRefresh?.();
}
/*HX OPS HOSTS 1.0.0 END*/
// HX compliance extension
let lastComplianceRender;
function renderCompliance(comp){
 const signature=JSON.stringify(comp||{});if(signature===lastComplianceRender)return;lastComplianceRender=signature;
 const valid=comp&&!comp.stale, cert=valid?(comp.certificates||{}):{}, backup=valid?(comp.backups||{}):{}, updates=valid?(comp.updates||[]):[];
 const cr=cert.rows||[],br=backup.rows||[], failures=backup.failed||[], noBackups=valid&&backup.available===false;document.body.classList.toggle('hx-no-backups',noBackups);
 const worstCompliance=(rows,incomplete=false)=>rows.some(x=>x.level==='critical')?'critical':rows.some(x=>x.level==='warning')?'warning':incomplete||!rows.length||rows.some(x=>x.level==='unknown')?'unknown':'healthy';
 function cards(){return [kpi('TLS certificates',cr.length?`${cr.filter(x=>x.level==='healthy').length}/${cr.length}`:'—','Valid beyond 30 days',worstCompliance(cr,!!cert.notes?.length)),!noBackups&&kpi('Backup compliance',br.length?`${br.filter(x=>x.level==='healthy').length}/${br.filter(x=>x.level!=='disabled').length}`:'—',backup.task_complete?`${backup.failed_count||0} non-OK tasks / 7d`:valid?'Task coverage incomplete':'No backup data yet',/*HX OPS BACKUP CARD 1.0.0*/(w=>failures.length&&w!=='critical'?'warning':w)(worstCompliance(br.filter(x=>x.level!=='disabled'),!backup.complete||!backup.task_complete))),...['windows','linux'].map(kind=>{const r=updates.filter(x=>x.kind===kind);return kpi(kind==='windows'?'Windows Update':'Linux patches',r.length?`${r.filter(x=>x.level==='healthy').length}/${r.length}`:'—','Hosts with no pending updates or reboot flag',worstCompliance(r));})];}
 fill('compliance-preview',cards());const isBk=c=>c&&c.querySelector('.label')?.textContent==='Backup compliance';const isTls=c=>c&&c.querySelector('.label')?.textContent==='TLS certificates';fill('compliance-kpis',cards().filter(c=>c&&!isBk(c)&&!isTls(c)));fill('cert-kpis',[cards().find(isTls)]);/* HX SSL AUTOMATION 1.0.0: TLS expiry lives under Certificate Management *//*HX RMM LAYOUT 2.1: VM backups have their own page (Backups › VM & container backups)*/fill('vmb-kpis',[cards().find(isBk),!noBackups&&kpi('Non-OK backup jobs',backup.task_complete?String(failures.length):'—','Previous 7 days',backup.task_complete?(failures.length?'warning':'healthy'):'unknown'),!noBackups&&kpi('Without a good backup',br.length?String(br.filter(x=>x.level!=='healthy'&&x.level!=='disabled').length):'—','VMs and containers',worstCompliance(br.filter(x=>x.level!=='disabled'),!backup.complete))]);$('compliance-time').textContent=valid?'Checked '+fmtTime(comp.sampled):comp?'Awaiting fresh compliance data':'Compliance data appears once agents report';if($('vmb-time'))$('vmb-time').textContent=$('compliance-time').textContent;
 $('cert-notes').textContent=(cert.notes||[]).join(' · ');$('backup-notes').textContent=[...(backup.notes||[]),backup.stores?.length?'Visible PBS storage: '+backup.stores.join(', '):'', 'Snapshots are not restore tests; batch failures remain unattributed.'].filter(Boolean).join(' · ');
 fill('cert-table',[table(['Certificate','Status','Days remaining','Expires','Source'],cr.map(r=>{const badge=flag(r.level,r.status);if(r.level==='warning'&&r.days<=14)badge.style.setProperty('--tone','#fb923c');return [r.name,badge,r.days,r.expires?fmtTime(r.expires):'—',r.source||'—'];}))]);
 fill('backup-table',[table(['Guest','VMID','Node','Last visible backup','Age (hours)','Storage','Status'],br.map(r=>[r.name,r.vmid,r.node,fmtTime(r.last),r.age_hours,r.storage,flag(r.level,r.status)]))]);
 fill('backup-failures',[failures.length?table(['Node','VMID / job','Completed','Result'],failures.map(r=>[r.node,r.guest,fmtTime(r.time),r.status])):el('div','empty',backup.task_complete?'No non-OK tasks visible in the selected window.':valid?'Task coverage unavailable or incomplete.':'No backup data yet.')]);
 for(const kind of ['windows','linux']){const rows=updates.filter(x=>x.kind===kind);fill(kind+'-patches',rows.map(r=>{const n=service(r.name,[['Pending updates',r.pending],['Reboot',r.reboot===null?'Unknown':r.reboot?'Required':'Not flagged'],['Last scan',fmtTime(r.sampled)],['Status',r.status]],r.level);if(r.items?.length){const d=el('details','patch-details');d.append(el('summary','',`Update details (${r.items.length} shown)`));const ul=el('ul');for(const t of r.items)ul.append(el('li','',t));d.append(ul);n.append(d);}return n;}));}
}

// HX ENTERPRISE 1.1.0
(()=>{'use strict';
const get=id=>document.getElementById(id),root=document.querySelector('.hx-enterprise'),sidebar=get('hx-sidebar');if(!root||!sidebar)return;
const prefKey='hyperx-enterprise-workspace-v1';let prefs={};try{const v=JSON.parse(localStorage.getItem(prefKey)||'{}');if(v&&typeof v==='object'&&!Array.isArray(v))prefs=v}catch{}
function save(){try{localStorage.setItem(prefKey,JSON.stringify(prefs))}catch{}}
function applyPrefs(){root.classList.toggle('hx-compact',prefs.compact===true);root.classList.toggle('hx-reduced',prefs.motion===true);get('hx-compact').checked=prefs.compact===true;get('hx-motion').checked=prefs.motion===true;}
function groupState(g,open){const b=g.querySelector('.hx-group-button'),p=g.querySelector('.hx-group-content');b.setAttribute('aria-expanded',String(open));g.classList.toggle('hx-open',open);p.inert=!open;}
for(const g of sidebar.querySelectorAll('.hx-nav-group')){const name=g.dataset.group;groupState(g,Array.isArray(prefs.groups)&&prefs.layout===2?prefs.groups.includes(name):name==='devices');g.querySelector('button').addEventListener('click',()=>{groupState(g,!g.classList.contains('hx-open'));prefs.groups=[...sidebar.querySelectorAll('.hx-open')].map(x=>x.dataset.group);prefs.layout=2;save();});}
const mq=matchMedia('(max-width: 880px)');function drawer(open){root.classList.toggle('hx-drawer-open',open);get('hx-menu').setAttribute('aria-expanded',String(open));sidebar.inert=mq.matches&&!open;}
get('hx-menu').addEventListener('click',()=>drawer(!root.classList.contains('hx-drawer-open')));mq.addEventListener('change',()=>drawer(false));document.addEventListener('keydown',e=>{if(e.key==='Escape'&&root.classList.contains('hx-drawer-open')){drawer(false);get('hx-menu').focus();}});document.addEventListener('click',e=>{if(mq.matches&&root.classList.contains('hx-drawer-open')&&!sidebar.contains(e.target)&&!get('hx-menu').contains(e.target))drawer(false);});drawer(false);
get('hx-compact').addEventListener('change',e=>{prefs.compact=e.target.checked;save();applyPrefs();get('hx-settings-status').textContent='Preference saved in this browser.';});get('hx-motion').addEventListener('change',e=>{prefs.motion=e.target.checked;save();applyPrefs();get('hx-settings-status').textContent='Preference saved in this browser.';});get('hx-reset').addEventListener('click',()=>{prefs={};save();applyPrefs();for(const g of sidebar.querySelectorAll('.hx-nav-group'))groupState(g,g.dataset.group==='devices');get('hx-settings-status').textContent='Interface defaults restored.';});applyPrefs();
function eventFilter(){const active=location.hash==='#notifications',v=get('hx-event-level').value;for(const row of get('event-list').querySelectorAll('.event'))row.hidden=active&&v!=='all'&&row.dataset.level!==v;}
get('hx-event-level').addEventListener('change',eventFilter);new MutationObserver(eventFilter).observe(get('event-list'),{childList:true});
// Fixed enrollment commands copied from the existing release-channel administration manual.
let CERT=null;
// While the URL has a certificate that is not publicly trusted (the installer's self-signed one, or one from an internal
// CA), the commands accept exactly that certificate: curl pins its public key, Windows PowerShell its SHA-256.
// The PowerShell check is compiled C#: Windows PowerShell 5.1 cannot reliably run a script-block callback during the
// TLS handshake (it drops the connection with "An unexpected error occurred on a send").
const linux=(os)=>`(set -o pipefail; curl -fsS --noproxy '*' --proto '=https'${CERT?.pinned?` -k --pinnedpubkey 'sha256//${CERT.spki_sha256}'`:''} ${location.origin}/deploy/${os} | ${os==='macos'?'sudo bash':'bash'})`;
const windowsCmd=()=>(CERT?.pinned?`Add-Type -TypeDefinition 'using System.Net.Security;using System.Security.Cryptography;using System.Security.Cryptography.X509Certificates;public static class HxPin{public static string H;public static RemoteCertificateValidationCallback Cb=Check;static bool Check(object s,X509Certificate c,X509Chain ch,SslPolicyErrors e){if(e==SslPolicyErrors.None)return true;using(var a=SHA256.Create()){return System.BitConverter.ToString(a.ComputeHash(c.GetRawCertData())).Replace("-","")==H;}}}';[HxPin]::H='${CERT.sha256}';[Net.ServicePointManager]::SecurityProtocol='Tls12';[Net.ServicePointManager]::ServerCertificateValidationCallback=[HxPin]::Cb;`:'')+"irm '"+location.origin+"/deploy/windows' -MaximumRedirection 0 -ErrorAction Stop | iex";
const trustNote=()=>CERT?.pinned?' The command trusts exactly this server\'s current certificate (pinned), so it works before a trusted certificate is installed. Tip: with a trusted certificate (Let\'s Encrypt in Nginx Proxy Manager, see the step-by-step guide on the Overview) the Windows command shrinks to one short line, irm \''+location.origin+'/deploy/windows\' | iex, and the Linux one loses its pin. HX RMM switches to the short commands by itself within a minute of the change.':' Uses normal TLS certificate validation.';
// HX ADD AGENT 2.0: Windows, Linux and macOS. Linux opens a distribution picker: every distribution runs the same
// installer (/deploy/linux; Debian and Ubuntu keep their own routes), and the picker gives the matching prerequisites
// command and what the agent manages there.
const PKG={apt:{tool:'APT',pre:'apt-get update && apt-get install -y python3 openssh-client curl openssl',inv:true,os:true},
 dnf:{tool:'DNF',pre:'dnf install -y python3 openssh-clients openssl',inv:true,os:true},
 zypper:{tool:'Zypper',pre:'zypper --non-interactive install python3 openssh-clients curl openssl',inv:true,os:true},
 pacman:{tool:'pacman',pre:'pacman -S --needed --noconfirm python openssh curl openssl',inv:true,os:true,osNote:' On Arch, pending updates are one system upgrade (Arch does not support partial upgrades).'},
 portage:{tool:'Portage',pre:'emerge --noreplace dev-lang/python net-misc/openssh net-misc/curl dev-libs/openssl app-portage/gentoolkit',inv:true,os:true,osNote:' Gentoo builds from source, so an install can take a while; security updates come from glsa-check (app-portage/gentoolkit).'},
 any:{tool:'',pre:'',inv:false,os:false}};
const D=(id,name,versions,pkg,route,extra)=>({id,name,versions,pkg,route,...extra});
const DISTROS=[['Debian and Ubuntu',[D('debian','Debian','11, 12 and 13','apt','debian'),D('ubuntu','Ubuntu','20.04 LTS or later','apt','ubuntu'),D('linuxmint','Linux Mint','21 or later','apt','linux'),D('popos','Pop!_OS','22.04 or later','apt','linux'),D('proxmox','Proxmox','VE, Backup Server, Datacenter Manager','apt','debian',{pre:'',note:'These Debian-based platforms already have everything the agent needs.'})]],
 ['Red Hat family',[D('rhel','Red Hat Enterprise Linux','9 or later','dnf','linux'),D('centos','CentOS Stream','9 or later','dnf','linux'),D('almalinux','AlmaLinux','9 or later','dnf','linux'),D('rocky','Rocky Linux','9 or later','dnf','linux'),D('fedora','Fedora','40 or later','dnf','linux')]],
 ['Other distributions',[D('opensuse','openSUSE and SUSE','Tumbleweed, Leap 16, SLES 16','zypper','linux'),D('archlinux','Arch Linux','Rolling release','pacman','linux'),D('manjaro','Manjaro','Rolling release','pacman','linux'),D('gentoo','Gentoo','systemd profile','portage','linux',{note:'Gentoo needs a systemd profile; OpenRC is not supported.'}),D('linux','Other Linux','Any systemd distribution','any','linux',{note:'Any distribution with systemd, Python 3.8 or later, OpenSSH, curl and OpenSSL.'})]]];
const DISTRO=Object.fromEntries(DISTROS.flatMap(([,l])=>l).map(d=>[d.id,d]));
const FAMILY={windows:{name:'Windows',kind:'windows',shell:'Elevated Windows PowerShell',req:'Run as Administrator in Windows PowerShell. Windows OpenSSH Client must be installed.'},
 macos:{name:'macOS',kind:'macos',shell:'Terminal · administrator account',req:'Run in Terminal as an administrator (you are asked for your password). Needs macOS 12 or later and Python 3.9 or later: the Command Line Tools (xcode-select --install) or Python from python.org. The agent reports health, security posture, apps and pending macOS updates; it does not install updates or open remote sessions yet.'}};
let selected=null,distro=null,step=1,fetchSeq=0,deployOff=false;
try{const d=localStorage.getItem('hx-enroll-distro');if(DISTRO[d])distro=d;}catch{}
// The chosen platform; commands and notes follow the certificate state (CERT), so they are computed when shown.
function platform(){
 if(selected==='windows')return {...FAMILY.windows,logo:'windows',req:FAMILY.windows.req+trustNote(),cmd:windowsCmd(),pre:''};
 if(selected==='macos')return {...FAMILY.macos,logo:'macos',req:FAMILY.macos.req+trustNote(),cmd:linux('macos'),pre:''};
 const d=selected==='linux'&&DISTRO[distro];if(!d)return null;const k=PKG[d.pkg];
 const v=/[0-9,]/.test(d.versions)?` (${d.versions})`:'',os=k.os?' Patch Center installs its operating system updates.'+(k.osNote||''):' The agent reports health, inventory and services, and runs scripts and the terminal; Patch Center installs operating system updates on APT, DNF, Zypper, pacman and Portage distributions.';
 return {name:d.name,kind:'linux',logo:d.id,shell:'Root shell · Bash',pre:d.pre??k.pre,req:`Run as root on ${d.name}${v} with systemd and Python 3.8 or later.${d.note?' '+d.note:''}${os}`+trustNote(),cmd:linux(d.route)};
}
function ready(){return !!platform();}
const svgEl=(d)=>{const s=document.createElementNS('http://www.w3.org/2000/svg','svg');s.setAttribute('viewBox','0 0 24 24');s.setAttribute('aria-hidden','true');s.setAttribute('class','hx-icon');const p=document.createElementNS('http://www.w3.org/2000/svg','path');p.setAttribute('d',d);p.setAttribute('fill','none');p.setAttribute('stroke','currentColor');p.setAttribute('stroke-width','2');p.setAttribute('stroke-linecap','round');p.setAttribute('stroke-linejoin','round');s.append(p);return s;};
function tile(key,cls='hx-os-tile'){const t=document.createElement('span');t.className=cls;const s=window.hxOsLogo?.(key);if(s){t.append(s);t.style.setProperty('--os',window.hxOsColor(key));}return t;}
function txt(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e;}
const combo=get('hx-distro-combo'),dbtn=get('hx-distro-button'),dpop=get('hx-distro-pop'),dsearch=get('hx-distro-search'),dlist=get('hx-distro-list');let dactive=null;
function distroValue(){const v=get('hx-distro-value'),d=DISTRO[distro];if(!d){v.replaceChildren(txt('span','hx-combo-placeholder','Choose a distribution'));return;}
 const t=txt('span','hx-combo-text');t.append(txt('strong','',d.name),txt('small','',d.versions));v.replaceChildren(tile(d.id,'hx-os-tile hx-os-tile-sm'),t);}
function distroCaps(){const ul=get('hx-distro-caps'),d=DISTRO[distro];ul.hidden=!d;if(!d){ul.replaceChildren();return;}const k=PKG[d.pkg];
 const caps=[['Health, services and alerts',true],['Scripts and terminal',true],[k.inv?'Software inventory':'Software inventory (APT, DNF, Zypper, pacman and Portage only)',k.inv],[k.os?`OS updates with ${k.tool}`:'OS updates (APT, DNF, Zypper, pacman and Portage only)',k.os]];
 ul.replaceChildren(...caps.map(([t,on])=>{const li=txt('li',on?'hx-cap-on':'hx-cap-off');li.append(svgEl(on?'m5 12.5 4.5 4.5L19 7':'M6 12h12'),txt('span','',t));return li;}));}
function option(d){const o=txt('div','hx-combo-option');o.id='hx-distro-opt-'+d.id;o.dataset.id=d.id;o.setAttribute('role','option');o.setAttribute('aria-selected',String(d.id===distro));
 const t=txt('span','hx-combo-text');t.append(txt('strong','',d.name),txt('small','',d.versions));o.append(tile(d.id,'hx-os-tile hx-os-tile-sm'),t);if(PKG[d.pkg].tool)o.append(txt('span','hx-combo-badge',PKG[d.pkg].tool));o.append(svgEl('m5 12.5 4.5 4.5L19 7'));
 o.addEventListener('mousedown',e=>e.preventDefault());o.addEventListener('mousemove',()=>{if(dactive!==o)setActive(o,false);});o.addEventListener('click',()=>chooseDistro(d.id));return o;}
function setActive(o,scroll=true){if(dactive)dactive.classList.remove('hx-active');dactive=o;if(o){o.classList.add('hx-active');dsearch.setAttribute('aria-activedescendant',o.id);if(scroll)o.scrollIntoView({block:'nearest'});}else dsearch.removeAttribute('aria-activedescendant');}
function distroList(){const q=dsearch.value.trim().toLowerCase();dlist.replaceChildren();let n=0;
 for(const [g,items] of DISTROS){const hits=items.filter(d=>!q||`${d.name} ${d.versions} ${d.id} ${PKG[d.pkg].tool}`.toLowerCase().includes(q));if(!hits.length)continue;
  const grp=txt('div','hx-combo-group'),lab=txt('div','hx-combo-glabel',g);lab.id='hx-distro-group-'+n++;grp.setAttribute('role','group');grp.setAttribute('aria-labelledby',lab.id);grp.append(lab,...hits.map(option));dlist.append(grp);}
 if(!n)dlist.append(txt('div','hx-combo-empty','No distribution matches. Other Linux covers any systemd distribution.'));
 const opts=[...dlist.querySelectorAll('[role=option]')];setActive(opts.find(o=>o.dataset.id===distro)||opts[0]||null);}
function distroOpen(open,focusButton=false){if(open===!dpop.hidden)return;dpop.hidden=!open;dbtn.setAttribute('aria-expanded',String(open));combo.classList.toggle('hx-open',open);
 if(open){dsearch.value='';distroList();dsearch.focus();}else{setActive(null);if(focusButton)dbtn.focus();}}
function chooseDistro(id){distro=id;try{localStorage.setItem('hx-enroll-distro',id);}catch{}distroValue();distroCaps();distroOpen(false,true);resetVerify();showStep(1);}
dbtn.addEventListener('click',()=>distroOpen(dpop.hidden));
dbtn.addEventListener('keydown',e=>{if(['ArrowDown','ArrowUp'].includes(e.key)){e.preventDefault();distroOpen(true);}});
dsearch.addEventListener('input',distroList);
dsearch.addEventListener('keydown',e=>{const opts=[...dlist.querySelectorAll('[role=option]')],i=opts.indexOf(dactive);
 if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();if(opts.length)setActive(opts[(i+(e.key==='ArrowDown'?1:-1)+opts.length)%opts.length]);}
 else if(e.key==='PageDown'||e.key==='PageUp'){e.preventDefault();if(opts.length)setActive(opts[Math.max(0,Math.min(opts.length-1,i+(e.key==='PageDown'?5:-5)))]);}
 else if(e.key==='Enter'){e.preventDefault();if(dactive)chooseDistro(dactive.dataset.id);}
 else if(e.key==='Escape'){e.preventDefault();e.stopPropagation();distroOpen(false,true);}
 else if(e.key==='Tab')distroOpen(false);});
document.addEventListener('pointerdown',e=>{if(!dpop.hidden&&!combo.contains(e.target))distroOpen(false);});
function resetVerify(){get('hx-verify-result').textContent='No endpoint checked yet.';get('hx-verify-result').dataset.state='unknown';get('hx-copy-status').textContent='';}
function showStep(n){step=n;for(const p of root.querySelectorAll('[data-wizard-step]'))p.hidden=Number(p.dataset.wizardStep)!==n;for(const p of root.querySelectorAll('[data-step-ind]')){const k=Number(p.dataset.stepInd);p.classList.toggle('hx-done',k<n);if(k===n)p.setAttribute('aria-current','step');else p.removeAttribute('aria-current');}
 get('hx-wizard-back').disabled=n===1;get('hx-wizard-next').disabled=n===1&&(!ready()||deployOff);get('hx-wizard-next').textContent=n===3?'Finish':'Continue';
 const p=platform();if(p){get('hx-install-title').textContent=`Install the ${p.name} agent`;get('hx-install-requirements').textContent=p.req;get('hx-install-command').textContent=p.cmd;get('hx-command-shell').textContent=p.shell;
  get('hx-install-logo').replaceWith(Object.assign(tile(p.logo),{id:'hx-install-logo'}));get('hx-prereq-box').hidden=!p.pre;get('hx-cmd-num').hidden=!p.pre;get('hx-prereq-command').textContent=p.pre||'';}}
for(const b of root.querySelectorAll('.hx-os'))b.addEventListener('click',()=>{selected=b.dataset.os;for(const c of root.querySelectorAll('.hx-os'))c.setAttribute('aria-pressed',String(c===b));
 const lin=selected==='linux',box=get('hx-distro'),was=box.hidden;box.hidden=!lin;resetVerify();showStep(1);if(lin&&was&&!distro)distroOpen(true);});
distroValue();distroCaps();
get('hx-wizard-back').addEventListener('click',()=>showStep(Math.max(1,step-1)));get('hx-wizard-next').addEventListener('click',()=>{if(!ready()||(step===1&&deployOff))return;if(step===3){location.hash='#agents';return;}showStep(step+1);});
async function copyCmd(text,pre,done){try{await navigator.clipboard.writeText(text);get('hx-copy-status').textContent=done;}catch{const r=document.createRange();r.selectNodeContents(pre);const s=window.getSelection();s.removeAllRanges();s.addRange(r);get('hx-copy-status').textContent='Command selected. Press Ctrl+C or Command+C to copy.';}}
get('hx-copy').addEventListener('click',()=>{const p=platform();if(p)copyCmd(p.cmd,get('hx-install-command'),'Installation command copied.');});
get('hx-copy-prereq').addEventListener('click',()=>{const p=platform();if(p?.pre)copyCmd(p.pre,get('hx-prereq-command'),'Prerequisites command copied.');});
function fleetValid(d){const age=Date.now()/1000-d?.sampled;return d?.schema===1&&d.collection_ok===true&&Array.isArray(d.agents)&&typeof d.sampled==='number'&&age>=-5&&age<=60;}
function enrollStatus(status,enabled){status.replaceChildren(document.createTextNode(enabled===true?'Agent enrollment is on. Computers in the agent networks can download the installer.':enabled===false?'Agent enrollment is off. Turn it on to show the install commands; agents that are already enrolled keep updating.':'Enrollment availability unknown.'));status.dataset.state=enabled===true?'good':'unknown';if(typeof enabled!=='boolean')return;const b=document.createElement('button');b.type='button';b.className='button'+(enabled?' secondary':'');b.style.marginLeft='12px';b.textContent=enabled?'Turn off':'Turn on agent enrollment';b.dataset.hxChange='';b.addEventListener('click',async()=>{b.disabled=true;b.textContent=enabled?'Turning off…':'Checking the proxy and turning on…';try{const r=await fetch('/updates/command/api/enrollment/'+(enabled?'disable':'enable'),{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json','X-HX-Command':'1'},body:'{}'});const j=await r.json().catch(()=>({}));if(!r.ok)throw Error(j.error||'Request failed');enrollStatus(status,j.enabled===true);deployOff=j.enabled!==true;showStep(step);}catch(e){status.dataset.state='warn';status.firstChild.textContent=e.message+' ';b.disabled=false;b.textContent=enabled?'Turn off':'Try again';}});status.append(b);}
async function enrollment(verify=false){if(location.hash!=='#enroll')return;const id=++fetchSeq,status=get('hx-enroll-status'),result=get('hx-verify-result'),host=get('hx-enroll-host').value.trim().toUpperCase();if(verify&&!/^[A-Z0-9][A-Z0-9-]{0,63}$/.test(host)){result.textContent='Enter a valid short hostname (for example WEB01).';result.dataset.state='warn';return;}if(verify){result.textContent='Checking live fleet registry…';result.dataset.state='unknown';get('hx-verify').disabled=true;}const ctl=new AbortController(),timer=setTimeout(()=>ctl.abort(),8000);try{const r=await fetch('/api/agent-fleet',{credentials:'same-origin',cache:'no-store',signal:ctl.signal});if(!r.ok)throw Error('Fleet request failed');const d=await r.json();if(id!==fetchSeq||location.hash!=='#enroll')return;if(!fleetValid(d))throw Error('Fleet snapshot stale');let enabled=d.release?.available===true?d.release.deployment_enabled:null;try{const [e,c]=await Promise.all([fetch('/updates/command/api/enrollment',{credentials:'same-origin',cache:'no-store',headers:{'X-HX-Command':'1'},signal:ctl.signal}).then(r=>r.ok?r.json():null),fetch('/api/certificate',{credentials:'same-origin',cache:'no-store',signal:ctl.signal}).then(r=>r.ok?r.json():null)]);if(d.release?.available===true&&typeof e?.enabled==='boolean')enabled=e.enabled;if(c)CERT=c;}catch{}if(id!==fetchSeq||location.hash!=='#enroll')return;enrollStatus(status,enabled);deployOff=enabled!==true;showStep(step);if(verify){const row=d.agents.find(x=>String(x.name).toUpperCase()===host);const online=row?.enrolled===true&&row.online===true&&Number.isFinite(row.last_seen)&&Date.now()/1000-row.last_seen<=d.heartbeat_seconds&&Date.now()/1000-row.last_seen>=-5;const compatible=row?.kind===platform()?.kind;if(!row||!row.enrolled){result.textContent=`${host}: not enrolled in the latest snapshot. Check installer output and try again.`;result.dataset.state='warn';}else{result.textContent=`${host}: enrolled · ${online?'recent heartbeat':'heartbeat missing or stale'} · ${row.kind||'unknown platform'} · version ${row.reported_label||row.reported_version||'unknown'}${compatible?'':' · platform differs from selection'}.`;result.dataset.state=online&&compatible?'good':'warn';}}}catch{if(id===fetchSeq&&location.hash==='#enroll'){status.textContent='Enrollment status unavailable or stale. Verify the release channel before installing.';status.dataset.state='warn';if(verify){result.textContent='Unable to verify from a fresh fleet snapshot.';result.dataset.state='warn';}}}finally{clearTimeout(timer);if(verify)get('hx-verify').disabled=false;}}
get('hx-verify').addEventListener('click',()=>enrollment(true));showStep(1);
function sync(){const raw=location.hash.slice(1)||'overview';const match=/^device\/([A-Za-z0-9][A-Za-z0-9-]{0,63})\/(agents|agents-windows|agents-linux)$/.exec(raw);const hash=match?match[2]:raw;const navHash=({'agents-windows':'agents','agents-linux':'agents'})[hash]||hash;const a=[...sidebar.querySelectorAll('a[data-tab]')].find(x=>x.dataset.tab===navHash)||sidebar.querySelector('[data-tab="overview"]');const group=a.closest('.hx-nav-group');if(group)groupState(group,true);get('hx-breadcrumb').textContent=`${group?group.querySelector('.hx-group-button span').textContent:a.dataset.group||'Workspace'} / ${a.querySelector('span').textContent}`;if(match){get('hx-breadcrumb').textContent+=' / '+match[1];a.setAttribute('aria-current','page');}const scope=hash==='agents-windows'?'Windows':hash==='agents-linux'?'Linux':'';get('hx-fleet-title').textContent=scope?`${scope} devices`:'All devices';get('hx-fleet-inventory').textContent=scope?`${scope} devices`:'Devices';for(const c of document.querySelectorAll('.hx-os-chips a'))if(c.dataset.os===hash)c.setAttribute('aria-current','page');else c.removeAttribute('aria-current');get('hx-notification-filter').hidden=hash!=='notifications';const heading=get('events').querySelector('h1');heading.textContent=hash==='notifications'?'Notifications & activity':'Operations activity';eventFilter();drawer(false);if(hash==='enroll')enrollment();}
sidebar.addEventListener('click',e=>{if(e.target.closest('a[data-tab]'))drawer(false);});window.addEventListener('hashchange',sync);sync();setInterval(()=>{if(location.hash==='#enroll'&&!get('hx-verify').disabled)enrollment();},15000);
})();

// HX DEVICE WORKSPACE 1.2.0
(()=>{'use strict';
const $=id=>document.getElementById(id),root=$('device');if(!root)return;
const node=(tag,text,cls)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=String(text);if(cls)e.className=cls;return e;};
const fmt=(v,d=1,s='')=>Number.isFinite(v)?v.toFixed(d)+s:'—',when=t=>Number.isFinite(t)?new Date(t*1000).toLocaleString():'—';
const uptime=v=>Number.isFinite(v)&&v>=0?`${Math.floor(v/86400)}d ${Math.floor(v%86400/3600)}h ${Math.floor(v%3600/60)}m`:'—';
const empty=t=>node('p',t,'hd-empty');
const match=()=>/^#device\/([A-Za-z0-9][A-Za-z0-9-]{0,63})\/(agents|agents-windows|agents-linux)$/.exec(location.hash);
let seq=0,current=null,activeTab='summary',fleet=null,sentinel=null,ctl=null;
function fresh(d,max){const age=Date.now()/1000-d?.sampled;return Number.isFinite(d?.sampled)&&age>=-5&&age<=max;}
function fleetOK(){return fresh(fleet,60)&&fleet.schema===1&&fleet.collection_ok===true&&Array.isArray(fleet.agents)&&Number.isFinite(fleet.heartbeat_seconds)&&fleet.heartbeat_seconds>0;}
function sentinelOK(){return fresh(sentinel,180)&&Array.isArray(sentinel.hosts);}
function getRows(){const name=current?.[1];const f=fleetOK()?fleet.agents.filter(x=>x.name===name):[],s=sentinelOK()?sentinel.hosts.filter(x=>x.name===name):[];const r=f.length===1?f[0]:null,h=s.length===1?s[0]:null;const age=Date.now()/1000-(r?.last_seen??0);const online=r?.enrolled===true&&r.online===true&&age>=-5&&age<=fleet.heartbeat_seconds;const observed=online&&h?.registered===true&&h.status==='online'&&h.kind===r.kind&&Number.isFinite(h.age)&&h.age>=0&&h.age+Math.max(0,Date.now()/1000-sentinel.sampled)<=fleet.heartbeat_seconds;return {r,h,online,live:observed?h:null};}
function dl(id,rows){$(id).replaceChildren(...rows.flatMap(([a,b])=>[node('dt',a),node('dd',b??'—')]));}
function meter(label,v){const box=node('div',undefined,'hd-meter'),top=node('div',undefined,'hd-meter-head'),track=node('div',undefined,'hd-track');top.append(node('span',label),node('strong',fmt(v,1,'%')));if(Number.isFinite(v)&&v>=0&&v<=100){const bar=node('i');bar.style.width=v+'%';bar.dataset.level=v>=90?'critical':v>=80?'warning':'healthy';track.append(bar);}box.append(top,track);return box;}
function table(headers,rows,message='No supported readings reported.'){if(!rows.length)return empty(message);const wrap=node('div',undefined,'hd-table-wrap'),t=node('table',undefined,'hd-table'),head=node('thead'),tr=node('tr');for(const h of headers){const th=node('th',h);th.scope='col';tr.append(th);}head.append(tr);const body=node('tbody');for(const row of rows){const tr=node('tr');for(const v of row)tr.append(node('td',v??'—'));body.append(tr);}t.append(head,body);wrap.append(t);return wrap;}
function checks(id,obj){$(id).replaceChildren(table(['Check','Observed state'],Object.entries(obj||{}),'No current observed checks.'));}
// HX DEVICE PERFORMANCE 1.0.0: CPU & memory and disk performance from the metric history (/api/device-history), for
// the same ranges as Performance history. Disk counters: total of the physical disks, or one disk.
let perf=null,perfSeq=0,perfAt=0,perfKey='';
const NS='http://www.w3.org/2000/svg',sv=(tag,attrs,text)=>{const e=document.createElementNS(NS,tag);for(const [k,v] of Object.entries(attrs||{}))e.setAttribute(k,v);if(text!==undefined)e.textContent=text;return e;};
const nice=v=>{if(!(v>0))return 1;const e=10**Math.floor(Math.log10(v)),f=v/e;return (f<=1?1:f<=2?2:f<=5?5:10)*e;};
const num=(v,unit)=>!Number.isFinite(v)?'—':(v>=100?v.toFixed(0):v>=10?v.toFixed(1):v>=1?v.toFixed(2):v.toFixed(v?3:0))+unit;
function stamp(t,days,tick){const d=new Date(t*1000);if(days<=1)return d.toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'});if(days>=365)return d.toLocaleDateString([],tick?{month:'short',year:'numeric'}:{day:'numeric',month:'short',year:'numeric'});return tick?d.toLocaleDateString([],{month:'short',day:'numeric'}):d.toLocaleString([],{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});}
// One measure per chart (one y-axis): series [{name,cls,s:{avg:[],peak:[]}}], unit text, max (100 for percentages).
function plot(title,series,unit,{max,h,w}={}){
 const fig=node('figure',undefined,'hxh-chart'),cap=node('figcaption'),legend=node('span',undefined,'hxh-legend');cap.append(node('span',title,'hxh-ctitle'));
 const n=perf.cpu.avg.length,W=w||380,H=h||170,L=46,R=8,T=8,B=22,ts=i=>perf.start+i*perf.step;
 const vals=series.flatMap(x=>x.s?x.s.avg.filter(Number.isFinite):[]),top=max??nice(Math.max(...vals,0)*1.1||1);
 const x=i=>L+(W-L-R)*(n>1?i/(n-1):0),y=v=>T+(1-Math.max(0,Math.min(top,v))/top)*(H-T-B);
 const svg=sv('svg',{viewBox:`0 0 ${W} ${H}`,role:'img',class:'hxh-svg'});
 for(const f of (max===100?[0,.25,.5,.75,1]:[0,.5,1]))svg.append(sv('line',{x1:L,x2:W-R,y1:y(top*f),y2:y(top*f),class:'hxh-gl'}),sv('text',{x:L-6,y:y(top*f)+3.5,'text-anchor':'end',class:'hxh-axis'},num(top*f,max===100?'%':'').replace(/\.0+(?=%|$)/,'')));
 for(let k=0;k<=3;k++){const i=Math.round((n-1)*k/3);svg.append(sv('text',{x:x(i),y:H-5,'text-anchor':k===0?'start':k===3?'end':'middle',class:'hxh-axis'},stamp(ts(i),perf.days,true)));}
 let any=false;
 for(const {name,cls,s} of series){if(series.length>1){const k=node('span');k.append(node('i',undefined,'hxh-key '+cls),document.createTextNode(name));legend.append(k);}if(!s)continue;let d='';s.avg.forEach((v,i)=>{if(!Number.isFinite(v))return;const prev=Number.isFinite(s.avg[i-1]),next=Number.isFinite(s.avg[i+1]);d+=`${prev?'L':'M'}${x(i).toFixed(1)} ${y(v).toFixed(1)} `;if(!prev&&!next)svg.append(sv('circle',{cx:x(i),cy:y(v),r:2.5,class:'hxh-dot '+cls}));any=true;});if(d)svg.append(sv('path',{d,class:'hxh-line '+cls}));}
 cap.append(legend);fig.append(cap);const box=node('div',undefined,'hxh-plot');box.append(svg);fig.append(box);
 svg.setAttribute('aria-label',title+' · '+series.map(({name,s})=>{const v=s?s.avg.filter(Number.isFinite):[];return v.length?`${name} average ${num(v.reduce((a,b)=>a+b,0)/v.length,unit)}, highest ${num(Math.max(...(s.peak.filter(Number.isFinite))),unit)}`:`${name} no samples`;}).join('; '));
 if(!any){box.append(node('div','No samples in this range','hxh-nodata'));return fig;}
 // Hover: crosshair, a dot per series and a tooltip with the bucket's average and highest sample.
 const cross=sv('line',{y1:T,y2:H-B,class:'hxh-cross'}),dots=series.map(({cls})=>sv('circle',{r:3.5,class:'hxh-dot '+cls})),g=sv('g',{class:'hxh-hover'}),hit=sv('rect',{x:L,y:0,width:W-L-R,height:H,class:'hxh-hit'}),tip=node('div',undefined,'hxh-tip');
 g.append(cross,...dots);svg.append(g,hit);box.append(tip);
 hit.addEventListener('pointermove',ev=>{const r=svg.getBoundingClientRect(),i=Math.max(0,Math.min(n-1,Math.round(((ev.clientX-r.left)/r.width*W-L)/(W-L-R)*(n-1)))),cx=x(i);
  cross.setAttribute('x1',cx);cross.setAttribute('x2',cx);series.forEach(({s},k)=>{const v=s?.avg[i];dots[k].style.display=Number.isFinite(v)?'':'none';if(Number.isFinite(v)){dots[k].setAttribute('cx',cx);dots[k].setAttribute('cy',y(v));}});
  tip.replaceChildren(node('div',stamp(ts(i),perf.days,false),'hxh-tip-time'),...series.map(({name,cls,s})=>{const row=node('div',undefined,'hxh-tip-row'),a=s?.avg[i],p=s?.peak[i];row.append(node('span',undefined,'hxh-key '+cls),node('span',name),node('b',Number.isFinite(a)?num(a,unit)+(Number.isFinite(p)&&perf.step>60&&p>a?' · peak '+num(p,unit):''):'—'));return row;}));
  g.classList.add('on');tip.classList.add('on');tip.style.left=Math.min(Math.max(cx/W*r.width,100),r.width-100)+'px';});
 hit.addEventListener('pointerleave',()=>{g.classList.remove('on');tip.classList.remove('on');});
 return fig;}
function drawPerf(){const box=$('hd-chart'),io=$('hd-io'),pick=$('hd-io-disk');
 if(!perf){box.replaceChildren(empty('History unavailable.'));io.replaceChildren();return;}
 const step=perf.step>=86400?Math.round(perf.step/86400)+' day':perf.step>=3600?Math.round(perf.step/3600)+' h':Math.round(perf.step/60)+' min';$('hd-perf-meta').textContent=`${step} per point · from ${perf.source==='samples'?'recorded samples':perf.source+' averages'}`;
 box.replaceChildren(plot('Utilization',[{name:'CPU',cls:'hxh-s1',s:perf.cpu},{name:'Memory',cls:'hxh-s2',s:perf.memory}],'%',{max:100,w:1000,h:220}));
 const keep=pick.value,names=perf.disks.map(d=>d.name);pick.replaceChildren(new Option('All disks (total)',''),...names.map(n=>new Option(n,n)));pick.value=names.includes(keep)?keep:'';pick.disabled=!names.length;
 const d=pick.value?perf.disks.find(x=>x.name===pick.value):perf.total;
 if(!d){io.replaceChildren(empty('No disk performance recorded in this range. The agents send it with each heartbeat; the history starts after this update.'));return;}
 io.replaceChildren(plot('Throughput · MB/s',[{name:'Read',cls:'hxh-s1',s:d.read_mbps},{name:'Write',cls:'hxh-s2',s:d.write_mbps}],' MB/s'),plot('Operations · IOPS',[{name:'Read',cls:'hxh-s1',s:d.read_iops},{name:'Write',cls:'hxh-s2',s:d.write_iops}],''),plot('Latency · ms per operation',[{name:'Latency',cls:'hxh-s1',s:d.latency_ms}],' ms'));}
async function loadPerf(force){if(!current||activeTab!=='performance'||document.hidden)return;const key=current[1]+'|'+$('hd-range').value;if(!force&&key===perfKey&&Date.now()-perfAt<60000)return;
 const token=++perfSeq;if(key!==perfKey){perf=null;$('hd-chart').replaceChildren(empty('Loading recorded samples…'));$('hd-io').replaceChildren();$('hd-perf-meta').textContent='';}perfKey=key;perfAt=Date.now();
 const j=await fetchOne('/api/device-history?'+new URLSearchParams({name:current[1],days:$('hd-range').value}),AbortSignal.timeout(15000));if(token!==perfSeq)return;
 perf=j&&Array.isArray(j.cpu?.avg)&&Number.isFinite(j.start)&&Number.isFinite(j.step)&&Array.isArray(j.disks)?j:null;if(!perf)perfAt=0;drawPerf();}
function render(){if(!current)return;const {r,h,online,live}=getRows(),a=live?.advanced||{},kind=r?.kind;const platform=/*HX OS REPORT*/(typeof r?.os==='string'&&r.os)||(kind==='windows'?'Windows':kind==='linux'?'Linux':'Unknown platform');$('hd-name').textContent=current[1];$('hd-subtitle').textContent=r?`${platform} · ${r.enrolled?'Enrolled agent':'Expected endpoint'} · Agent ${r.reported_label||r.reported_version||'unknown'}`:'Device inventory unavailable';$('hd-os-icon').replaceChildren();const osIcon=document.createElementNS('http://www.w3.org/2000/svg','svg');osIcon.setAttribute('viewBox','0 0 24 24');osIcon.setAttribute('aria-hidden','true');const path=document.createElementNS(osIcon.namespaceURI,'path');path.setAttribute('d',kind==='windows'?'M2 5l9-1v8H2zm11-1 9-2v10h-9zM2 14h9v8l-9-1zm11 0h9v10l-9-2z':'M3 4h18v16H3z M7 9l3 3-3 3m6 0h4');path.setAttribute('fill',kind==='windows'?'currentColor':'none');path.setAttribute('stroke',kind==='windows'?'none':'currentColor');path.setAttribute('stroke-width','1.5');osIcon.append(path);$('hd-os-icon').append(osIcon);
const status=!fleetOK()?'Fleet unavailable':!r?'Device not found':!r.enrolled?'Not enrolled':online?(live?'Online · telemetry current':'Online · telemetry unavailable'):'Offline / stale';$('hd-fresh').textContent=status;$('hd-fresh').dataset.state=live?'good':online?'warn':'unknown';$('hd-notice').hidden=!!live;$('hd-notice').textContent=!r?'No verified record for this endpoint. Return to the inventory or refresh.':!online?'Current telemetry is hidden because the agent is offline, not enrolled or its heartbeat is stale.':'Current telemetry is unavailable. Fleet and historical data are shown only when verified.';
$('hd-kpis').replaceChildren(...[['CPU utilization',fmt(live?.cpu,1,'%')],['Memory utilization',fmt(live?.memory,1,'%')],['Uptime',uptime(live?.uptime)],['Agent release',r?.reported_label||r?.reported_version||'—']].map(([k,v])=>{const e=node('article',undefined,'panel hd-kpi');e.append(node('span',k),node('strong',v));return e;}));
dl('hd-info',[['Hostname',r?.name],['Operating system',r?(typeof r.os_detail==='string'&&r.os_detail)||platform:'—'],['Enrollment',r?r.enrolled?'Enrolled':'Not enrolled':'—'],['Last heartbeat',when(r?.last_seen)],['Agent status',r?.status],['Stable target',r?.target_label||r?.target_version],['Health',live?.level],['Telemetry received',live?when(sentinel.sampled-live.age):'—']]);$('hd-meters').replaceChildren(meter('CPU usage',live?.cpu),meter('Memory usage',live?.memory),node('p',live?'Latest observed heartbeat · not streaming':'No current resource sample','muted'));
$('hd-disks').replaceChildren(...(Object.entries(live?.disks||{}).length?Object.entries(live.disks).map(([k,v])=>meter(k,v)):[empty('No current filesystem sample.')]));checks('hd-health-summary',live?.checks);checks('hd-checks',live?.checks);loadPerf(false);
const groups=[['Network interfaces','Mb/s · interfaces may overlap',['Interface','RX Mb/s','TX Mb/s'],'interfaces',x=>[x.name,fmt(x.rx_mbps,2),fmt(x.tx_mbps,2)]],['Disk I/O','Throughput, IOPS and mean latency',['Disk','Read MB/s','Write MB/s','Read IOPS','Write IOPS','Read ms','Write ms'],'disk_io',x=>[x.name,fmt(x.read_mbps,2),fmt(x.write_mbps,2),fmt(x.read_iops,2),fmt(x.write_iops,2),fmt(x.read_ms,2),fmt(x.write_ms,2)]],['Hardware sensors','Provider-reported temperatures',['Sensor','°C'],'sensors',x=>[x.name,fmt(x.temp_c)]],['GPU monitoring','Available driver data',['Adapter','Busy %','VRAM MiB','°C'],'gpus',x=>[x.name,fmt(x.util_pct),fmt(x.vram_mb),fmt(x.temp_c)]]];$('hd-perf').replaceChildren(...groups.map(([title,desc,heads,k,map])=>{const el=node('article',undefined,'panel hd-panel');el.append(node('h2',title),node('p',desc,'muted'),table(heads,(Array.isArray(a[k])?a[k]:[]).map(map),live?'No supported reading reported (not zero).':'Current sample unavailable.'));return el;}));
const q=$('hd-service-search').value.trim().toLowerCase();$('hd-services').replaceChildren(table(['Service','State'],Object.entries(live?.services||{}).filter(([k])=>k.toLowerCase().includes(q)),'No matching current service observations.'));const pq=$('hd-process-search').value.trim().toLowerCase();$('hd-processes').replaceChildren(table(['Process','PID','CPU %','RSS MiB'],(Array.isArray(a.processes)?a.processes:[]).filter(x=>`${x.name} ${x.pid}`.toLowerCase().includes(pq)).map(x=>[x.name,x.pid,fmt(x.cpu_pct,2),fmt(x.rss_mb,1)]),'No matching current process observations.'));
dl('hd-release',[['Reported version',r?.reported_label||r?.reported_version],['Stable version',r?.target_label||r?.target_version],['Rollout state',r?.status],['Patch scan',r?.patch_status],['Last patch report',when(r?.patch_received)]]);$('hd-incidents').replaceChildren(table(['Severity','Condition','Opened'],(r&&sentinelOK()&&Array.isArray(sentinel.incidents)?sentinel.incidents:[]).filter(x=>x.subject===current[1]).map(x=>[x.level,x.message,when(x.first)]),'No host-matched incidents in the current snapshot. This is not proof of health.'));$('hd-ssh-card').hidden=!['linux','windows'].includes(kind);$('hd-rdp-card').hidden=kind!=='windows';hrRender(r,online);hxWinSync(r,online);wakeRender(r,online);}
// HX REMOTE EXTRAS 1.0.0: Wake-on-LAN for an offline device, sent by another agent on the same network.
let wakeHost=null;
function wakeNote(text,state){const n=$('hd-wake-note');n.hidden=!text;n.textContent=text||'';n.dataset.state=state||'';}
function wakeRender(r,online){const name=current?.[1],show=!!(r?.enrolled&&!online&&fleetOK());$('hd-wake').hidden=!show;if(wakeHost!==name){wakeHost=name;wakeNote('');}if(online&&$('hd-wake-note').dataset.state==='sent')wakeNote(name+' is online again.','done');}
async function wakeApi(body){const r=await fetch('/updates/command/api/wake'+(body?'':'?host='+encodeURIComponent(current[1])),{method:body?'POST':'GET',credentials:'same-origin',cache:'no-store',headers:{'X-HX-Command':'1',...(body?{'Content-Type':'application/json'}:{})},...(body?{body:JSON.stringify(body)}:{})});const j=await r.json().catch(()=>({}));if(!r.ok)throw Error(j.error||'Wake-on-LAN unavailable');return j;}
$('hd-wake').addEventListener('click',async()=>{if(!current)return;const b=$('hd-wake'),name=current[1];b.disabled=true;wakeNote('Looking for an online agent on the same network as '+name+'…');try{const p=await wakeApi();if(!p.possible){wakeNote(p.reason||('Cannot wake '+name),'warn');return;}if(!confirm('Wake '+name+'?\n\n'+p.peer+' will send a Wake-on-LAN packet to '+p.mac+' on '+p.network+'. The device needs Wake-on-LAN turned on in its firmware and network adapter.'))return wakeNote('');const j=await wakeApi({host:name,confirm:true});wakeNote('Wake-on-LAN packet queued on '+j.peer+' for '+name+' ('+j.network+'). It usually comes online within a few minutes.','sent');}catch(e){wakeNote(e.message,'warn');}finally{b.disabled=false;}});
// HX REMOTE 1.5.0: root-managed connection identifiers, never credentials.
// HX REMOTE NATIVE 2.0.0
let hrTarget=null,hrURL=null;
function hrClose(){const slot=$('hr-frame-slot');if(slot)slot.replaceChildren();$('hr-session').hidden=true;$('hr-session').classList.remove('hr-expanded');$('hr-expand').setAttribute('aria-pressed','false');$('hr-expand').textContent='Focus';hrTarget=null;}
// HX REMOTE WINDOWS 2.2.2
let hrKind=null,hrCheck=0;
function hrRender(r,online){
 const name=current?.[1],kind=r?.kind;const request=++hrCheck;
 if(hrTarget&&hrTarget!==name)hrClose();hrKind=kind;
 const valid=['linux','windows'].includes(kind)&&r?.enrolled===true&&online&&/^[A-Z0-9][A-Z0-9-]{0,62}$/.test(name||'');
 $('hd-ssh-card').querySelector('h3').textContent=kind==='windows'?'Interactive PowerShell':'Web SSH terminal';
 $('hr-inline').querySelector('.hx-ra-label').textContent=kind==='windows'?'PowerShell':'SSH terminal';
 function paint(ready,text){hrURL=ready?'/updates/remote/terminal.html?host='+encodeURIComponent(name):null;$('hr-inline').disabled=!hrURL;const pop=$('hr-pop');pop.hidden=!hrURL;pop.setAttribute('aria-disabled',String(!hrURL));if(hrURL)pop.href=hrURL;else pop.removeAttribute('href');$('hr-state').textContent=text;}
 if(!valid){paint(false,'A fresh, enrolled agent is required.');rdPaint(null,false,'A fresh, enrolled Windows agent is required.');return;}
 // Keep working Linux launch behavior identical.
 if(kind==='linux'){paint(true,'Enrolled Linux endpoint · managed SSH, or the agent channel where root SSH logins are off.');return;}
 paint(false,'Checking approved Windows SSH configuration…');rdPaint(null,false,'Checking agent remote desktop…');
 fetch('/updates/remote/status?host='+encodeURIComponent(name),{cache:'no-store',credentials:'same-origin'}).then(async res=>{if(!res.ok)throw Error('Status unavailable');return res.json();}).then(v=>{if(request!==hrCheck||current?.[1]!==name)return;const ready=v.authenticated===true&&v.managed_ready===true&&v.protocol==='powershell';rdPaint(name,v.authenticated===true&&v.desktop===true,v.desktop===true?'HX agent desktop enabled · view and control the screen in your browser.':'Remote desktop needs agent 1.5.0 online and the desktop policy enabled on the RMM server.');paint(ready,ready?(v.authentication==='password'?'Native Windows login · enter credentials in terminal.':v.authentication==='agent'?'HX agent shell enabled · PowerShell runs as SYSTEM.':'Windows SSH account approved · PowerShell console available.'):'Windows shell not enabled for this host, or agent/SSH identity not ready.');}).catch(()=>{if(request===hrCheck&&current?.[1]===name)(rdPaint(null,false,'Remote readiness unavailable.'),paint(false,'Remote readiness unavailable.'));});
}
function hrLaunch(){if(!hrURL||!current)return;hrClose();hrTarget=current[1];$('hr-title').textContent=hrTarget+(hrKind==='windows'?' · PowerShell':' · SSH');const frame=node('iframe');frame.title=(hrKind==='windows'?'PowerShell console for ':'SSH terminal for ')+hrTarget;frame.setAttribute('allow','clipboard-read; clipboard-write; fullscreen');frame.setAttribute('referrerpolicy','no-referrer');frame.src=hrURL;$('hr-frame-slot').append(frame);hrText(false);$('hr-session').hidden=false;frame.focus();}
$('hr-inline').addEventListener('click',hrLaunch);
$('hr-pop').addEventListener('click',e=>{if(!hrURL){e.preventDefault();return;}if(e.button!==0||e.ctrlKey||e.metaKey||e.shiftKey||e.altKey)return;window.open(hrURL,'_blank','popup,width=1250,height=820,noopener,noreferrer');e.preventDefault();});
$('hr-close').addEventListener('click',hrClose);
// HX WINDOWS AGENT DESKTOP 2.5.0
let rdURL=null;
function hrText(desktop){const box=$('hr-session'),sub=box.querySelector('.hr-subtitle'),help=box.querySelector('.hr-help');if(sub)sub.textContent=desktop?'HX agent · signed one-time session':'HX RMM · authenticated SSH';if(help)help.textContent=desktop?'Click the screen to control it. Toolbar: Ctrl+Alt+Del, Windows key, clipboard text, monitor and quality. Pop out for full-screen keyboard capture. Close the view to end the session.':'Use terminal selection and clipboard shortcuts. Ctrl+Shift+C / Ctrl+Shift+V. Exit the shell to end your SSH session.';}
function rdPaint(name,ready,text){rdURL=ready&&name?'/updates/remote/desktop.html?host='+encodeURIComponent(name):null;$('rd-inline').disabled=!rdURL;const pop=$('rd-pop');pop.hidden=!rdURL;pop.setAttribute('aria-disabled',String(!rdURL));if(rdURL)pop.href=rdURL;else pop.removeAttribute('href');$('rd-state').textContent=text;}
function rdLaunch(){if(!rdURL||!current)return;hrClose();hrTarget=current[1];$('hr-title').textContent=hrTarget+' · Remote desktop';const frame=node('iframe');frame.title='Remote desktop for '+hrTarget;frame.setAttribute('allow','clipboard-read; clipboard-write; fullscreen');frame.setAttribute('referrerpolicy','no-referrer');frame.src=rdURL;$('hr-frame-slot').append(frame);hrText(true);$('hr-session').hidden=false;frame.focus();}
$('rd-inline').addEventListener('click',rdLaunch);
$('rd-pop').addEventListener('click',e=>{if(!rdURL){e.preventDefault();return;}if(e.button!==0||e.ctrlKey||e.metaKey||e.shiftKey||e.altKey)return;window.open(rdURL,'_blank','popup,width=1480,height=940,noopener,noreferrer');e.preventDefault();});
$('hr-expand').addEventListener('click',()=>{const expanded=$('hr-session').classList.toggle('hr-expanded');$('hr-expand').setAttribute('aria-pressed',String(expanded));$('hr-expand').textContent=expanded?'Exit focus':'Focus';});
// HX OPS UX 3.0.0 — Remote access: two small session toggles, viewer sized to the browser window, focus mode.
const raBox=root.querySelector('.hx-ra'),raSession=$('hr-session'),raPanel=root.querySelector('[data-hd-panel="remote"]');
function raSize(){if(!raBox||raPanel.hidden||raBox.classList.contains('hx-ra-focus')||matchMedia('(max-width: 880px)').matches)return;const top=raBox.getBoundingClientRect().top+window.scrollY;raBox.style.setProperty('--hx-ra-h',Math.max(420,Math.floor(window.innerHeight-top-12))+'px');}
function raSync(){
 if(!raBox)return;const live=!raSession.hidden&&!!$('hr-frame-slot').firstElementChild,desk=live&&/ · Remote desktop$/.test($('hr-title').textContent||'');
 const was=raBox.classList.contains('hx-ra-live');raBox.classList.toggle('hx-ra-live',live);
 $('hr-inline').setAttribute('aria-pressed',String(live&&!desk));$('rd-inline').setAttribute('aria-pressed',String(desk));
 raBox.classList.toggle('hx-ra-focus',live&&raSession.classList.contains('hr-expanded'));
 $('hx-ra-sh-dt').textContent=$('hr-inline').querySelector('.hx-ra-label').textContent;
 $('hx-ra-sh-dt').hidden=$('hr-state').hidden=$('hd-ssh-card').hidden;$('hx-ra-rd-dt').hidden=$('rd-state').hidden=$('hd-rdp-card').hidden;
 if(live&&!was)window.scrollTo({top:0,behavior:'instant'});
 requestAnimationFrame(raSize);
}
if(raBox){
 const watch=(el,opts)=>new MutationObserver(raSync).observe(el,opts);
 watch(raSession,{attributes:true,attributeFilter:['hidden','class']});watch($('hr-frame-slot'),{childList:true});watch($('hr-title'),{childList:true,characterData:true,subtree:true});
 for(const id of ['hd-ssh-card','hd-rdp-card','hd-notice'])watch($(id),{attributes:true,attributeFilter:['hidden']});watch(raPanel,{attributes:true,attributeFilter:['hidden']});
 // Clicking the session that is already open does nothing (no accidental reconnect).
 raBox.querySelector('.hx-ra-switch').addEventListener('click',e=>{const b=e.target.closest('.hx-ra-btn');if(b&&b.getAttribute('aria-pressed')==='true'){e.preventDefault();e.stopImmediatePropagation();}},true);
 document.addEventListener('keydown',e=>{if(e.key==='Escape'&&raBox.classList.contains('hx-ra-focus'))$('hr-expand').click();});
 window.addEventListener('resize',raSize);raSync();
}
// HX WINDOWS ADMIN CONSOLE 2.2.1 — fixed existing actions only
const hxWinActions=new Set(['diagnostics','services','service_inventory','process_inventory','time_health','agent_status','agent_logs','heartbeat_now','patch_scan']);
let hxWinHost=null,hxWinEpoch=0,hxWinReady=false,hxWinBusy=false,hxWinJob=null,hxWinTimer=null;
function hxWinControls(){const valid=!!hxWinHost&&!hxWinBusy;$('hxwin-refresh').disabled=!valid;$('hxwin-action').disabled=!valid||!hxWinReady||!!hxWinJob;$('hxwin-run').disabled=!valid||!hxWinReady||!!hxWinJob;}
function hxWinSync(r,online){
 const host=r?.kind==='windows'&&r.enrolled===true&&online&&r.name===current?.[1]&&/^[A-Z0-9][A-Z0-9-]{0,62}$/.test(r.name)?r.name:null;
 $('hxwin-console').hidden=r?.kind!=='windows';
 if(host!==hxWinHost){hxWinEpoch++;hxWinHost=host;hxWinReady=false;hxWinBusy=false;hxWinJob=null;clearTimeout(hxWinTimer);$('hxwin-output').textContent='No operation selected.';$('hxwin-status').textContent=host?'Check agent readiness.':'A fresh enrolled Windows agent is required.';}
 hxWinControls();
}
function hxWinSame(epoch,host){return epoch===hxWinEpoch&&host===hxWinHost&&current?.[1]===host;}
async function hxWinApi(path,data){
 const ctrl=new AbortController(),timer=setTimeout(()=>ctrl.abort(),12000);
 try{const options={cache:'no-store',credentials:'same-origin',signal:ctrl.signal,headers:{'X-HX-Command':'1'}};
 if(data!==undefined){options.method='POST';options.headers['Content-Type']='application/json';options.body=JSON.stringify(data);}
 const res=await fetch('/updates/command/api/'+path,options);if(res.status===401||res.status===403)throw Error('HX RMM sign-in or network authorization required.');if(!res.ok)throw Error('Command rejected or unavailable (HTTP '+res.status+').');return await res.json();}finally{clearTimeout(timer);}
}
function hxWinAgentReady(d,host){return d.available===true&&Array.isArray(d.agents)&&d.agents.some(a=>a.name===host&&a.kind==='windows'&&a.ready===true);}
function hxWinPollLater(epoch,host){clearTimeout(hxWinTimer);hxWinTimer=setTimeout(()=>{if(hxWinSame(epoch,host)&&hxWinJob)hxWinRefresh();},2500);}
async function hxWinRefresh(){
 if(!hxWinHost||hxWinBusy||current?.[1]!==hxWinHost)return;
 const host=hxWinHost,epoch=hxWinEpoch;hxWinBusy=true;hxWinControls();
 try{const d=await hxWinApi('status');if(!hxWinSame(epoch,host))return;hxWinReady=hxWinAgentReady(d,host);
 $('hxwin-status').textContent=hxWinReady?'Agent ready · approved operations only.':'Agent unavailable or command dispatch paused.';
 if(hxWinJob){const j=Array.isArray(d.jobs)?d.jobs.find(x=>x.id===hxWinJob.id&&x.host===host&&x.kind==='windows'&&x.action===hxWinJob.action):null;
 if(j){$('hxwin-output').textContent=JSON.stringify(j,null,2);if(!['queued','dispatched','running'].includes(j.state)){hxWinJob=null;} }
 if(hxWinJob&&Date.now()-hxWinJob.started>420000){hxWinJob=null;$('hxwin-status').textContent='Result not confirmed. Inspect Command history; do not blindly retry.';}
 if(hxWinJob)hxWinPollLater(epoch,host);
 }
 }catch(e){if(hxWinSame(epoch,host)){hxWinReady=false;$('hxwin-status').textContent=e.message+(hxWinJob?' Inspect Command history; operation may still be running.':'');hxWinJob=null;}}
 finally{if(hxWinSame(epoch,host)){hxWinBusy=false;hxWinControls();}}
}
async function hxWinRun(){
 const host=hxWinHost,epoch=hxWinEpoch,action=$('hxwin-action').value;
 if(!host||!hxWinReady||hxWinBusy||hxWinJob||!hxWinActions.has(action)||!hxWinSame(epoch,host))return;
 if(['patch_scan','heartbeat_now'].includes(action)&&!confirm('Request '+action+' on '+host+'?'))return;
 hxWinBusy=true;hxWinControls();$('hxwin-output').textContent='Submitting '+action+' on '+host+'…';
 try{const d=await hxWinApi('status');if(!hxWinSame(epoch,host))return;if(!hxWinAgentReady(d,host)){hxWinReady=false;throw Error('Agent no longer ready. Nothing submitted.');}
 const result=await hxWinApi('run',{host,action,confirm:true});if(!hxWinSame(epoch,host))return;if(!/^[0-9a-f]{32}$/.test(result.id||''))throw Error('Unconfirmed submission. Inspect Command history before retrying.');hxWinJob={id:result.id,action,started:Date.now()};$('hxwin-output').textContent='Accepted operation '+result.id+'; waiting for result.';hxWinPollLater(epoch,host);
 }catch(e){if(hxWinSame(epoch,host)){hxWinReady=false;$('hxwin-status').textContent=e.message;$('hxwin-output').textContent='Check Command history before retrying any uncertain submission.';}}
 finally{if(hxWinSame(epoch,host)){hxWinBusy=false;hxWinControls();}}
}
$('hxwin-refresh').addEventListener('click',hxWinRefresh);$('hxwin-run').addEventListener('click',hxWinRun);

function setTab(t){if(t==='remote'&&window.hxReadOnly?.())t='summary';activeTab=t;for(const b of root.querySelectorAll('[data-hd-tab]'))b.setAttribute('aria-pressed',String(b.dataset.hdTab===t));for(const p of root.querySelectorAll('[data-hd-panel]'))p.hidden=p.dataset.hdPanel!==t;if(t==='performance')loadPerf(false);}
async function fetchOne(path,signal){try{const res=await fetch(path,{cache:'no-store',credentials:'same-origin',signal});return res.ok?await res.json():null;}catch{return null;}}
async function poll(){if(!current||document.hidden||ctl)return;const token=seq,local=new AbortController();ctl=local;const timer=setTimeout(()=>local.abort(),10000);try{const [f,s]=await Promise.all([fetchOne('/api/agent-fleet',local.signal),fetchOne('/api/sentinel',local.signal)]);if(token!==seq)return;fleet=f;sentinel=s;render();}finally{clearTimeout(timer);if(ctl===local)ctl=null;}}
function route(){seq++;if(ctl){ctl.abort();ctl=null;}const m=match();if(!m){hrClose();hrURL=null;current=null;fleet=sentinel=null;hxWinSync(null,false);return;}const changed=!current||current[0]!==m[0];current=m;if(changed){hrClose();hrURL=null;fleet=sentinel=null;perf=null;perfKey='';perfSeq++;$('hd-service-search').value=$('hd-process-search').value='';setTab('summary');$('hd-back').href='#'+m[2];render();window.scrollTo({top:0,behavior:'instant'});}poll();}
for(const b of root.querySelectorAll('[data-hd-tab]'))b.addEventListener('click',()=>setTab(b.dataset.hdTab));$('hd-remote-shortcut').addEventListener('click',()=>setTab('remote'));$('hd-refresh').addEventListener('click',()=>{poll();loadPerf(true);});$('hd-range').addEventListener('change',()=>loadPerf(true));$('hd-io-disk').addEventListener('change',drawPerf);$('hd-service-search').addEventListener('input',render);$('hd-process-search').addEventListener('input',render);window.addEventListener('hashchange',route);document.addEventListener('visibilitychange',()=>{if(!document.hidden&&current){render();poll();}});setInterval(()=>{if(current&&!document.hidden){render();poll();}},15000);route();
})();

// HX OPS IDENTITY 1.0.0
// HX ACCOUNT SECURITY 1.0: your name in the header opens a menu: Security (your own passkeys, security keys,
// authenticator apps, recovery codes, password and sessions) and Sign out.
(()=>{const f=document.getElementById('hx-users-frame'),sf=document.getElementById('hx-security-frame'),user=document.getElementById('hx-auth-user'),name=document.getElementById('hx-auth-name'),menu=document.getElementById('hx-account-menu');let busy=false;
function routeUsers(){if(location.hash==='#users'&&f.getAttribute('src')==='about:blank')f.src='/auth/users.html';if(location.hash==='#security'){if(sf.getAttribute('src')==='about:blank')sf.src='/auth/security.html';else try{sf.contentWindow.location.reload();}catch{}}}
const say=t=>{name.textContent=t;};
async function check(){if(busy)return;busy=true;try{const r=await fetch('/auth/api/me',{cache:'no-store',credentials:'same-origin'});if(r.status===401){location.replace('/auth/');return;}if(r.ok){const d=await r.json();say(d.user);document.getElementById('hx-account-name').textContent=d.user;document.getElementById('hx-account-role').textContent=d.read_only?'Read-only':d.admin?'Administrator':'Custom role';}else say('Identity unavailable');}catch{say('Identity unavailable');}finally{busy=false;}}
function open(on){menu.hidden=!on;user.setAttribute('aria-expanded',String(on));if(on)(menu.querySelector('[role=menuitem]')||menu).focus();}
user.addEventListener('click',e=>{e.stopPropagation();open(menu.hidden);});
menu.addEventListener('click',e=>{if(e.target.closest('a[role=menuitem]'))open(false);});
menu.addEventListener('keydown',e=>{const items=[...menu.querySelectorAll('[role=menuitem]')],i=items.indexOf(document.activeElement);if(e.key==='Escape'){e.preventDefault();open(false);user.focus();}else if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();items[(i+(e.key==='ArrowDown'?1:items.length-1))%items.length].focus();}});
user.addEventListener('keydown',e=>{if(e.key==='ArrowDown'&&menu.hidden){e.preventDefault();open(true);}});
document.addEventListener('click',e=>{if(!menu.hidden&&!e.target.closest('#hx-account'))open(false);});
document.getElementById('hx-auth-logout').onclick=async()=>{open(false);try{const r=await fetch('/auth/api/logout',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}',credentials:'same-origin'});if(r.ok)location.replace('/auth/');else say('Sign-out failed');}catch{say('Sign-out failed');}};
sf.addEventListener('load',()=>{try{const d=sf.contentDocument,fit=()=>{sf.style.height=Math.max(480,d.documentElement.scrollHeight+8)+'px';};fit();new ResizeObserver(fit).observe(d.body);}catch{}});// the Security page grows with its content: no second scroll bar
window.addEventListener('hashchange',routeUsers);routeUsers();check();setInterval(check,10000);})();
/*HX OPS LINKS 1.0.0 BEGIN*/
// HX OPS LINKS 1.0.0 — every summary card opens a filtered view of exactly what it counts.
// The filter lives in the URL (/?show=linux&status=attention#compliance), so every view can be bookmarked and shared.
// Only presentation: it reads what the page already rendered and shows or hides rows. No request, data or action changes.
(()=>{'use strict';
const get=id=>document.getElementById(id);
const HOST=/^[A-Za-z0-9][A-Za-z0-9-]{0,62}$/;
const DEVICE=/^device\/([A-Za-z0-9][A-Za-z0-9-]{0,63})\/(agents|agents-windows|agents-linux)$/;
const FLEET=['agents','agents-windows','agents-linux'];
const hash=()=>location.hash.slice(1)||'overview';
const params=()=>new URLSearchParams(location.search);
const text=n=>(n?.textContent||'').trim();
const ratio=s=>{const m=/(\d+)\s*\/\s*(\d+)/.exec(s||'');return m?[+m[1],+m[2]]:null;};
// Builds an in-app link: hash page plus filter parameters (empty values are left out).
function link(page,p={}){const q=new URLSearchParams();for(const [k,v] of Object.entries(p))if(v!==undefined&&v!==null&&v!=='')q.set(k,v);const s=q.toString();return location.pathname+(s?'?'+s:'')+'#'+page;}
// Events this script sends to the page's own controls are not hand-made changes.
let quiet=false;const fire=(n,type)=>{quiet=true;try{n.dispatchEvent(new Event(type));}finally{quiet=false;}};
const kpiLabel=c=>text(c.querySelector('.label,span,small'));
const kpiValue=c=>text(c.querySelector('.value,strong,b'));

// ---- Navigation: same document, no reload, back and forward work ----
// Each history entry records the page its filter belongs to (history.state.hxPage). A plain #link to another page
// (sidebar, buttons) makes an entry without it, and the previous page's filter is dropped from the address.
const own=()=>({hxPage:hash()});
function go(href){const u=new URL(href,location.href);if(u.href===location.href){apply(true);return;}const changed=u.hash!==location.hash;history.pushState({hxPage:u.hash.slice(1)||'overview'},'',u.pathname+u.search+u.hash);if(changed)window.dispatchEvent(new HashChangeEvent('hashchange'));apply(true);if(changed)window.scrollTo({top:0,behavior:'instant'});}
document.addEventListener('click',e=>{const a=e.target.closest('a[data-hx-link]');if(!a||e.button!==0||e.ctrlKey||e.metaKey||e.shiftKey||e.altKey)return;e.preventDefault();go(a.getAttribute('href'));});
function owner(){if(location.search&&history.state?.hxPage!==hash())history.replaceState(own(),'',location.pathname+location.hash);}
// Back and forward between entries made here change the hash without a hashchange event: send one so every page module routes.
let lastHash=location.hash;
window.addEventListener('popstate',()=>{if(location.hash!==lastHash)window.dispatchEvent(new HashChangeEvent('hashchange'));else{owner();apply(true);}});
window.addEventListener('hashchange',()=>{lastHash=location.hash;owner();apply(true);});
if(!history.state?.hxPage)history.replaceState(own(),'');
// Keeps the URL in step when a filter control on the page is changed by hand.
function setParam(k,v){const q=params();if(v&&v!=='all')q.set(k,v);else q.delete(k);const s=q.toString();if(s!==location.search.slice(1))history.replaceState(own(),'',location.pathname+(s?'?'+s:'')+location.hash);}

// ---- Cards: a stretched link over the card, an optional second link inside it ----
function decorate(card,href,title,sub){
 if(!card)return;let a=card.querySelector(':scope>a.hx-cardlink');
 if(!href){if(a){a.remove();card.classList.remove('hx-linked');}return;}
 if(!a){a=document.createElement('a');a.className='hx-cardlink';a.dataset.hxLink='';card.prepend(a);card.classList.add('hx-linked');}
 if(a.getAttribute('href')!==href)a.setAttribute('href',href);a.setAttribute('aria-label',title);a.title=title;
 if(card.matches('.card:not(.kpi)'))a.classList.add('hx-nochev');
 const cur=new URL(href,location.href);card.classList.toggle('hx-active',cur.hash===location.hash&&cur.search===location.search);
 if(sub){const [node,shref,stitle]=sub;if(node&&!node.querySelector('a.hx-sublink')){const s=document.createElement('a');s.className='hx-sublink';s.dataset.hxLink='';s.href=shref;s.title=stitle;s.append(...node.childNodes);node.append(s);}else if(node){const s=node.querySelector('a.hx-sublink');if(s.getAttribute('href')!==shref)s.setAttribute('href',shref);}}
}
const attention=(card,show)=>{const r=ratio(kpiValue(card));return r&&r[0]<r[1]?{show,status:'attention'}:{show};};
function overviewKpi(c){
 const l=kpiLabel(c),v=kpiValue(c),r=ratio(v);
 switch(l){
  case 'Infrastructure health':return [link('sentinel',{incidents:'open'}),'Open incidents in Sentinel'];
  case 'Devices online':return [link('agents'),'All devices'];
  case 'Agent versions':return [link('agents'),'Agent versions on every device'];
  case 'Resource telemetry':return r&&r[0]<r[1]?[link('telemetry',{telemetry:'missing'}),'Hosts without resource telemetry']:[link('telemetry'),'Server telemetry'];
  case 'Running VMs':return [link('launch',{q:'Proxmox'}),'Open Proxmox VE (VMs and containers)'];
  case 'Replication':return [link('compute',['critical','warning','unknown'].includes(c.dataset.level)?{show:'replication',status:'attention'}:{show:'replication'}),'VM replication jobs'];
  case 'Resource alerts':return r&&r[0]+r[1]>0?[link('telemetry',{level:'attention'}),'Hosts with critical or warning resource levels']:[link('telemetry'),'Server telemetry'];
 }
 return null;
}
function complianceKpi(c){
 const l=kpiLabel(c),key={'TLS certificates':'certs','Backup compliance':'backups','Windows Update':'windows','Linux patches':'linux'}[l];if(!key)return null;
 const p=attention(c,key),what={certs:'TLS certificates',backups:'VMs and containers',windows:'Windows hosts',linux:'Linux hosts'}[key];
 return [link(key==='certs'?'cert-expiry':key==='backups'?'vm-backups':'compliance',p),p.status?`${what} that need attention`:`All ${what}`];
}
function serviceCard(c){
 switch(text(c.querySelector('.name'))){
  case 'Proxmox cluster':return [link('hosts'),'Virtualization hosts'];
  case 'Nginx Proxy Manager':return [link('cert-expiry'),'TLS certificates served through Nginx Proxy Manager'];
  case 'Backup server':return [link('storage',{kind:'PBS'}),'PBS datastores'];
 }
 return null;
}
function clusterKpi(c){
 switch(kpiLabel(c)){
  case 'Cluster quorum':case 'Cluster nodes':return [link('hosts'),'Virtualization hosts'];
  case 'High availability':return [link('compute',{show:'ha'}),'High availability resources'];
  case 'ZFS pools':return [link('storage',{kind:'ZFS'}),'ZFS pools'];
 }
 return null;
}
const deviceOf=name=>HOST.test(name)?link('device/'+name+'/agents'):null;
function gaugeLink(c){const kind=text(c.querySelector('.kind')),name=text(c.querySelector('.name'));return kind&&name?[link('history',{name:kind+' / '+name,metric:'capacity',days:30}),'Capacity history: '+name]:null;}
function sentinelKpi(c){
 const l=kpiLabel(c),r=ratio(kpiValue(c));
 switch(l){
  case 'Online agents':return r&&r[0]<r[1]?[link('sentinel',{status:'offline'}),'Missing or offline agents']:[link('sentinel',{status:'online'}),'Online agents'];
  case 'Enrolled':return [link('agents',{status:'enrolled'}),'Enrolled agents'];
  case 'Critical incidents':return [link('sentinel',{incidents:'critical'}),'Open critical incidents'];
  case 'Warnings':return [link('sentinel',{incidents:'warning'}),'Open warnings'];
  case 'Metric samples':return [link('history'),'Performance history'];
 }
 return null;
}
function fleetKpi(c){
 const f={'Enrolled':'enrolled','Online':'online','Reported current':'current','Update available':'update_available','Offline / stale':'offline','Outstanding':'outstanding'}[kpiLabel(c)];
 const page=FLEET.includes(hash())?hash():'agents';return f?[link(page,{status:f}),kpiLabel(c)+' agents']:null;
}
function deviceKpi(c){
 const m=DEVICE.exec(hash());if(!m)return null;const base='device/'+m[1]+'/'+m[2];
 switch(kpiLabel(c)){
  case 'CPU utilization':return [link('history',{name:m[1],metric:'cpu'}),'CPU history for '+m[1]];
  case 'Memory utilization':return [link('history',{name:m[1],metric:'memory'}),'Memory history for '+m[1]];
  case 'Uptime':case 'Agent release':return [link(base,{tab:'health'}),'Health & updates'];
 }
 return null;
}
const CARDS=[
 ['kpis','.card',overviewKpi],['compliance-preview','.card',complianceKpi],['compliance-kpis','.card',complianceKpi],['cert-kpis','.card',complianceKpi],['vmb-kpis','.card',c=>kpiLabel(c)==='Backup compliance'?complianceKpi(c):kpiLabel(c)==='Non-OK backup jobs'?[link('vm-backups',{show:'backup-tasks'}),'Backup tasks that were not OK in the last 7 days']:kpiLabel(c)==='Without a good backup'?[link('vm-backups',{show:'backups',status:'attention'}),'VMs and containers without a good recent backup']:null],
 ['compute-preview','.card',c=>{const h=deviceOf(text(c.querySelector('.name')));return h?[h,'Open '+text(c.querySelector('.name'))]:null;}],
 ['hx-host-grid','.card',c=>{const h=deviceOf(text(c.querySelector('.name')));return h?[h,'Open '+text(c.querySelector('.name'))]:null;}],
 ['server-grid','.card',c=>{const h=deviceOf(text(c.querySelector('.name')));return h?[h,'Open '+text(c.querySelector('.name'))]:null;}],
 ['services-preview','.card',serviceCard],['cluster-cards','.card',clusterKpi],
 ['storage-preview','.card',gaugeLink],['storage-grid','.card',gaugeLink],
 ['events-preview','.event',e=>{const s=text(e.querySelector('.subject'));const h=deviceOf(s);return h?[h,'Open '+s]:[link('notifications',{level:e.dataset.level}),'Events of this severity'];}],
 ['sn-kpis','.sn-kpi',sentinelKpi],['af-kpis','.af-kpi',fleetKpi],['hd-kpis','.hd-kpi',deviceKpi],
];
function cards(){
 for(const [id,sel,fn] of CARDS){const box=get(id);if(!box)continue;for(const c of box.querySelectorAll(':scope>'+sel)){const r=fn(c);decorate(c,r?.[0],r?.[1]);}}
 // The backup card's "N non-OK tasks / 7d" opens those tasks.
 for(const id of ['compliance-preview','vmb-kpis'])for(const c of get(id)?.children||[]){if(kpiLabel(c)!=='Backup compliance')continue;const d=c.querySelector('.detail'),n=/(\d+) non-OK/.exec(text(d));if(n&&+n[1]>0)decorate(c,c.querySelector('a.hx-cardlink')?.getAttribute('href'),c.querySelector('a.hx-cardlink')?.title,[d,link('vm-backups',{show:'backup-tasks'}),'Backup tasks that were not OK in the last 7 days']);}
}

// ---- Filters per page ----
const LEVEL=n=>n?.querySelector('.status[data-level]')?.dataset.level||n?.dataset?.level||'unknown';
function show(nodes,on){for(const n of nodes)if(n&&n.hidden===on)n.hidden=!on;}
function headOf(n){let p=n?.previousElementSibling;while(p&&!p.classList.contains('sectionhead'))p=p.previousElementSibling;return p;}
function groups(map,active){for(const [k,ids] of Object.entries(map)){const els=ids.map(get).filter(Boolean);show([headOf(els[0]),...els],!active||active===k);}}
// Hides the rows (or cards) that do not match; returns [shown,total]. A short note replaces an empty result.
function rows(box,match,empty){
 if(!box)return [0,0];const items=[...box.querySelectorAll('tbody>tr')].length?[...box.querySelectorAll('tbody>tr')]:[...box.querySelectorAll(':scope>.card,:scope>.event')];
 let n=0;for(const r of items){const on=!match||match(r);if(r.hidden===on)r.hidden=!on;n+=on;}
 let note=box.querySelector(':scope>.hx-filter-empty');const need=match&&items.length&&!n;
 if(need&&!note){note=document.createElement('div');note.className='empty hx-filter-empty';box.append(note);}
 if(need)note.textContent=empty;else note?.remove();
 return [n,items.length];
}
const notHealthy=r=>!['healthy','disabled'].includes(LEVEL(r));
let lastNav='';
const PAGES={
 compliance(p){
  const s=p.get('show'),att=p.get('status')==='attention';
  const sections={windows:['windows-patches'],linux:['linux-patches']};
  const key=sections[s]?s:null;groups(sections,key);
  const boxes={windows:'windows-patches',linux:'linux-patches'};let count=null;
  for(const [k,id] of Object.entries(boxes)){const on=att&&key===k;const c=rows(get(id),on?notHealthy:null,{windows:'Every Windows host is up to date.',linux:'Every Linux host is up to date.'}[k]);if(on)count=c;}
  if(!key)return null;
  const names={windows:['Windows hosts','with pending updates or a restart'],linux:['Linux hosts','with pending updates or a restart']}[key];
  return {label:names[0]+(att&&boxes[key]?' '+names[1]:''),count,all:att&&boxes[key]?link('compliance',{show:key}):null};
 },
 // HX RMM LAYOUT 2.1: Backups › VM & container backups (moved from the compliance page).
 'vm-backups'(p){
  const s=p.get('show'),att=p.get('status')==='attention',key=['backups','backup-tasks'].includes(s)?s:null;
  groups({backups:['backup-notes','backup-table'],'backup-tasks':['backup-failures']},key);
  const c=rows(get('backup-table'),att&&key==='backups'?notHealthy:null,'Every VM and container has a good recent backup.');
  if(!key)return null;
  return key==='backup-tasks'?{label:'Backup tasks not OK in the last 7 days'}:{label:'VM & container backups'+(att?' without a good recent backup':''),count:att?c:null,all:att?link('vm-backups',{show:'backups'}):null};
 },
 'cert-expiry'(p){ // HX SSL AUTOMATION 1.0.0: TLS certificates moved here from Patch compliance
  const att=p.get('status')==='attention';const c=rows(get('cert-table'),att?notHealthy:null,'Every certificate is valid beyond 30 days.');
  return att?{label:'TLS certificates not valid beyond 30 days',count:c,all:link('cert-expiry')}:null;
 },
 telemetry(p){
  const lv=p.get('level')==='attention',miss=p.get('telemetry')==='missing';
  const c=rows(get('server-grid'),lv?r=>['critical','warning'].includes(r.dataset.level):miss?r=>[...r.querySelectorAll('.barvalue')].every(b=>text(b)==='—'):null,lv?'No host is at a critical or warning resource level.':'Every host reports resource telemetry.');
  return lv?{label:'Hosts at critical or warning resource levels',count:c}:miss?{label:'Hosts without resource telemetry',count:c}:null;
 },
 compute(p){
  const s=p.get('show'),att=p.get('status')==='attention',key=['replication','ha'].includes(s)?s:null;
  groups({replication:['replication'],ha:['ha-resources']},key);
  const c=rows(get('replication'),att&&key==='replication'?r=>!['healthy','replicating'].includes(LEVEL(r)):null,'Every replication job is current.');
  return key?{label:key==='ha'?'High availability resources':att?'Replication jobs that need attention':'VM replication jobs',count:att&&key==='replication'?c:null,all:att?link('compute',{show:key}):null}:null;
 },
 storage(p){
  const kind=p.get('kind'),name=p.get('name');if(!kind&&!name){rows(get('storage-grid'),null);return null;}
  const c=rows(get('storage-grid'),g=>(!kind||text(g.querySelector('.kind'))===kind)&&(!name||text(g.querySelector('.name'))===name),'No storage of this kind is reported.');
  return {label:[kind,name].filter(Boolean).join(' · ')+' storage',count:c};
 },
 history(p,nav){
  const set=(id,v)=>{const s=get(id);if(!v||!s||s.value===v||![...s.options].some(o=>o.value===v))return false;s.value=v;fire(s,'change');return true;};
  set('history-range',p.get('days'));set('history-name',p.get('name'));set('history-metric',p.get('metric'));return null;
 },
 launch(p){const q=p.get('q')||'',s=get('link-search');if(s&&s.value!==q){s.value=q;fire(s,'input');}return q?{label:`Applications matching “${q}”`}:null;},
 events(p){const v=p.get('level')||'all',s=get('hx-event-level');if(hash()!=='notifications')return null;if(s&&s.value!==v&&[...s.options].some(o=>o.value===v)){s.value=v;fire(s,'change');}return v&&v!=='all'?{label:`${v[0].toUpperCase()+v.slice(1)} events`}:null;},
 sentinel(p,nav){
  const st=p.get('status')||'all',q=p.get('q')||'',inc=p.get('incidents'),f=get('sn-filter'),s=get('sn-search');
  if(f&&f.value!==st&&[...f.options].some(o=>o.value===st)){f.value=st;fire(f,'change');}
  if(s&&s.value!==q){s.value=q;fire(s,'input');}
  const lv=['critical','warning'].includes(inc)?inc:null;
  const c=rows(get('sn-incidents'),lv?r=>!!r.querySelector('.sn-pill.sn-'+lv):null,`No open ${lv} incidents.`);
  const parts=[lv?`Open ${lv} incidents`:inc?'Open incidents':'',st==='offline'?'Missing or offline agents':st==='online'?'Online agents':'',q?`Agents matching “${q}”`:''].filter(Boolean);
  return parts.length?{label:parts.join(' · '),count:lv?c:null}:null;
 },
 agents(p){
  const f=get('af-filter'),s=get('af-search'),st=p.get('status')||'all',q=p.get('q')||'';
  if(f){for(const [v,t] of [['enrolled','Enrolled'],['online','Online']])if(![...f.options].some(o=>o.value===v)){const o=document.createElement('option');o.value=v;o.textContent=t;f.append(o);}
   if(f.value!==st&&[...f.options].some(o=>o.value===st)){f.value=st;fire(f,'change');}}
  if(s&&s.value!==q){s.value=q;fire(s,'input');}
  const parts=[st!=='all'?text([...(f?.options||[])].find(o=>o.value===st))||st:'',q?`matching “${q}”`:''].filter(Boolean);
  return parts.length?{label:parts.join(' · ')}:null;
 },
 device(p,nav){const t=p.get('tab'),b=t&&document.querySelector(`#device [data-hd-tab="${CSS.escape(t)}"]`);if(b&&b.getAttribute('aria-pressed')!=='true'){quiet=true;try{b.click();}finally{quiet=false;}}return null;},
 patches(p,nav){
  if(!nav)return null;const f=document.querySelector('#patches iframe');if(!f)return null;
  const q=new URLSearchParams();for(const k of ['view','host','ring','approval','run'])if(p.get(k))q.set(k,p.get(k));
  const base=(f.getAttribute('src')||'').split('#')[0],want=base+(q.toString()?'#'+q:'');
  let cur=f.getAttribute('src');try{const w=f.contentWindow?.location;if(w&&w.href!=='about:blank')cur=w.pathname+w.search+w.hash;}catch{}
  if(q.toString()&&cur!==want)f.setAttribute('src',want);return null;
 },
};
function pageKey(){const h=hash();if(FLEET.includes(h))return 'agents';if(h==='notifications')return 'events';if(DEVICE.test(h))return 'device';return h;}
function bar(info){
 const key=pageKey(),section=key==='device'?null:get(key);
 for(const b of document.querySelectorAll('.hx-filterbar'))if(!info||b.closest('.page')!==section)b.remove();
 if(!info||!section)return;
 let b=section.querySelector(':scope>.hx-filterbar');
 if(!b){b=document.createElement('div');b.className='hx-filterbar';b.setAttribute('role','status');const head=section.querySelector(':scope>.pagehead,:scope>.sn-head');if(head)head.after(b);else section.prepend(b);}
 const sig=JSON.stringify(info);if(b.dataset.sig===sig)return;b.dataset.sig=sig;
 const el=(t,c,x)=>{const n=document.createElement(t);if(c)n.className=c;if(x!==undefined)n.textContent=x;return n;};
 const a=(href,x,c)=>{const n=el('a',c,x);n.href=href;n.dataset.hxLink='';return n;};
 const kids=[el('span','hx-filter-kicker','Filtered'),el('strong','',info.label)];
 if(info.count&&info.count[1])kids.push(el('span','hx-filter-count',`${info.count[0]} of ${info.count[1]}`));
 kids.push(el('span','hx-filter-gap'));if(info.all)kids.push(a(info.all,'Show all'));
 kids.push(a(link(hash()),'Clear filter ✕','hx-filter-clear'));b.replaceChildren(...kids);
}
let busy=false;
function apply(nav=false){
 if(busy)return;busy=true;
 try{cards();const fn=PAGES[pageKey()];const info=fn?fn(params(),nav):null;bar(info);
  // Keep every other page's rows visible once their filter is gone.
  if(pageKey()!=='compliance')PAGES.compliance(new URLSearchParams());if(pageKey()!=='vm-backups')PAGES['vm-backups'](new URLSearchParams());if(pageKey()!=='cert-expiry')PAGES['cert-expiry'](new URLSearchParams());if(pageKey()!=='telemetry')PAGES.telemetry(new URLSearchParams());if(pageKey()!=='compute')PAGES.compute(new URLSearchParams());if(pageKey()!=='storage')rows(get('storage-grid'),null);
 }finally{busy=false;lastNav=location.href;}
}
// Re-apply after every re-render of the boxes the page fills (the dashboard refreshes every few seconds).
let queued=false;const later=()=>{if(queued)return;queued=true;queueMicrotask(()=>{queued=false;apply(false);});};
for(const id of ['kpis','compliance-preview','compliance-kpis','cert-kpis','vmb-kpis','compute-preview','hx-host-grid','server-grid','services-preview','cluster-cards','storage-preview','storage-grid','events-preview','cert-table','backup-table','backup-failures','windows-patches','linux-patches','replication','ha-resources','sn-kpis','sn-incidents','af-kpis','hd-kpis','history-name','history-metric'])
 {const n=get(id);if(n)new MutationObserver(later).observe(n,{childList:true,subtree:!/^history-/.test(id)});}
// Filter controls changed by hand update the URL.
const bind=(id,key,ev='change',when=()=>true)=>get(id)?.addEventListener(ev,e=>{if(!quiet&&when())setParam(key,e.target.value.trim());});
bind('af-filter','status','change',()=>FLEET.includes(hash()));bind('af-search','q','input',()=>FLEET.includes(hash()));
bind('sn-filter','status');bind('sn-search','q','input');bind('link-search','q','input');bind('hx-event-level','level','change',()=>hash()==='notifications');
bind('history-name','name');bind('history-metric','metric');bind('history-range','days');
document.addEventListener('click',e=>{const b=e.target.closest('#device [data-hd-tab]');if(b&&!quiet)setParam('tab',b.dataset.hdTab==='summary'?'':b.dataset.hdTab);if(e.target.closest('#hd-remote-shortcut')&&!quiet)setParam('tab','remote');});
apply(true);
})();
/*HX OPS LINKS 1.0.0 END*/
/*HX OPS LINKS 1.1.0 BEGIN*/
// HX OPS LINKS 1.1.0 — each host on Patch compliance opens Patch Center with that host found and selected,
// ready for "Install approved…" (/?device=DC01#patches, bookmarkable). Proxmox VE nodes are not patched by Patch Center. Works with or without Ops Links 1.0.0, and does not change Patch Center's files
// (Patch Center updates replace them): Ops drives the embedded console through its own controls, as a click would.
(()=>{'use strict';
const get=id=>document.getElementById(id);
const HOST=/^[A-Za-z0-9][A-Za-z0-9-]{0,62}$/,LIFECYCLE=/(?!)/;/*HyperX Ops: lab Proxmox nodes by name*/
const text=n=>(n?.textContent||'').trim();
const el=(t,c,x)=>{const n=document.createElement(t);if(c)n.className=c;if(x!==undefined)n.textContent=x;return n;};
const target=name=>LIFECYCLE.test(name)?[location.pathname+'#hosts','Proxmox VE node: not patched by Patch Center','Proxmox VE node']
 :[location.pathname+'?'+new URLSearchParams({device:name})+'#patches','Open '+name+' in Patch Center to deploy updates','Deploy in Patch Center'];
function cards(){
 for(const id of ['windows-patches','linux-patches'])for(const c of get(id)?.querySelectorAll(':scope>.card')||[]){
  const name=text(c.querySelector('.name'));if(!HOST.test(name)||c.querySelector(':scope>a.hx-pclink'))continue;
  const [href,title,action]=target(name),a=el('a','hx-cardlink hx-nochev hx-pclink');a.href=href;a.dataset.hxLink='';a.title=title;a.setAttribute('aria-label',title);
  c.prepend(a);c.classList.add('hx-linked');c.append(el('div','hx-card-action',action+' ›'));
 }
}
for(const id of ['windows-patches','linux-patches']){const n=get(id);if(n)new MutationObserver(cards).observe(n,{childList:true});}
cards();

// ---- Patch Center focus: find the host, select it and open its update list in the embedded console ----
let job=0;
function bar(msg,level){
 const sec=get('patches');if(!sec)return;let b=sec.querySelector(':scope>.hx-pcfocus');
 if(!msg){b?.remove();return;}
 if(!b){b=el('div','hx-pcfocus');b.setAttribute('role','status');(sec.querySelector(':scope>.pagehead')||sec.firstElementChild).after(b);}
 const clear=el('a','hx-filter-clear','Clear ✕');clear.href=location.pathname+'#patches';
 b.dataset.level=level||'';b.replaceChildren(el('span','hx-filter-kicker','Host'),el('strong','',msg),el('span','hx-filter-gap'),clear);
}
function focusHost(){
 const id=++job,name=new URLSearchParams(location.search).get('device');
 if(location.hash!=='#patches'||!name||!HOST.test(name)){bar(null);return;}
 const frame=get('patches')?.querySelector('iframe');if(!frame){bar(null);return;}
 bar(name+' · opening Patch Center…');
 const started=Date.now();
 (function step(){
  if(id!==job)return;
  let doc=null;try{doc=frame.contentDocument;}catch{}
  const rows=doc?.querySelectorAll('#hosts-table tbody tr');
  // Wait until the console has drawn its host list (it loads its state once the frame is shown).
  if(!doc||doc.readyState==='loading'||!rows||!rows.length||!doc.getElementById('host-search')){if(Date.now()-started<20000)return setTimeout(step,300);return bar(name+': Patch Center did not load. Reload the page to try again.','warning');}
  const fire=(n,t)=>n.dispatchEvent(new Event(t,{bubbles:true}));
  const tab=doc.querySelector('[role=tab][data-tab="hosts"]');if(tab&&tab.getAttribute('aria-selected')!=='true')tab.click();
  const ring=doc.getElementById('host-ring-filter');if(ring&&ring.value){ring.value='';fire(ring,'input');}
  const q=doc.getElementById('host-search');if(q.value!==name){q.value=name;fire(q,'input');}
  const btn=[...doc.querySelectorAll('#hosts-table tbody button.link')].find(b=>text(b)===name);
  if(!btn){
   // The list may still be the placeholder from before the first state arrived.
   if(Date.now()-started<6000)return setTimeout(step,300);
   return bar(name+' is not listed in Patch Center (no patch report from its agent yet).','warning');
  }
  const row=btn.closest('tr'),cb=row.querySelector('input[type=checkbox]');
  if(/Proxmox VE node/.test(row.textContent)){bar(name+' is a Proxmox VE node; Patch Center does not patch it.','warning');return;}
  if(cb&&!cb.checked)cb.click();
  if(btn.getAttribute('aria-expanded')!=='true')btn.click();
  const pending=text(row.children[4]);
  bar(name+' selected'+(pending&&pending!=='—'?' · '+pending.replace(/\s+/g,' ')+' pending':'')+'. Approve its updates if needed, then choose Install approved…');
  get('patches').querySelector(':scope>.hx-pcfocus')?.scrollIntoView({block:'start',behavior:'instant'});
 })();
}
window.addEventListener('hashchange',()=>setTimeout(focusHost,0));
window.addEventListener('popstate',()=>setTimeout(focusHost,0));
// Ops Links 1.0.0 navigates in place; catch its address changes too.
document.addEventListener('click',e=>{if(e.target.closest('a[data-hx-link]'))setTimeout(focusHost,0);});
focusHost();
})();
/*HX OPS LINKS 1.1.0 END*/

/* HX RMM COMPLIANCE 1.0.0: extra certificate endpoints, saved by the Command service. */
(()=>{const box=document.getElementById('cert-watch');if(!box)return;const list=document.getElementById('cert-watch-list'),save=document.getElementById('cert-watch-save'),msg=document.getElementById('cert-watch-msg');let loaded=false;
const call=async(method,body)=>{const r=await fetch('/updates/command/api/compliance/endpoints',{method,credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json','X-HX-Command':'1'},body:body?JSON.stringify(body):undefined});const j=await r.json().catch(()=>({}));if(!r.ok)throw Error(j.error||'Request failed');return j;};
box.addEventListener('toggle',async()=>{if(!box.open||loaded)return;msg.textContent='Loading…';try{const j=await call('GET');list.value=(j.endpoints||[]).join('\n');loaded=true;msg.textContent='';}catch(e){msg.textContent=e.message;}});
save.addEventListener('click',async()=>{save.disabled=true;msg.textContent='Saving…';try{const items=list.value.split(/[\s,]+/).map(x=>x.trim()).filter(Boolean);const j=await call('POST',{endpoints:items});list.value=(j.endpoints||[]).join('\n');msg.textContent=`Saved ${j.endpoints.length} endpoint${j.endpoints.length===1?'':'s'}. They are checked within 5 minutes.`;}catch(e){msg.textContent=e.message;}finally{save.disabled=false;}});})();
