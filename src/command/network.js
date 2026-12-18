'use strict';
// HX NETWORK DISCOVERY 1.0 — Devices › Network devices; HX NETWORK MAP 1.0 — Devices › Network discovery (?view=discovery).
// All data is rendered as text; no inline script or style (CSP).
const $=id=>document.getElementById(id);
const el=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=String(text);return e;};
let S=null,busy=false,timer=null,editing=null,open=new Set(),portsTouched=false,siteEditing=null,mapSite=null,mapDrawn='';
const VIEW=new URLSearchParams(location.search).get('view')==='discovery'?'discovery':'devices';
const STATUS={agent:['ok','Agent'],monitored:['info','Monitored'],known:['','Known'],unmanaged:['warn','Unmanaged']};
const top_=hash=>{const a=el('a','',null);a.href='/#'+hash;a.target='_top';return a;};
const LEVEL={healthy:['ok','Healthy'],warning:['warn','Warning'],critical:['bad','Critical'],unknown:['','Unknown'],disabled:['','Paused']};
const VIA={'2c':'SNMP v2c','3':'SNMP v3',none:'Ping'};
function msg(text,bad){const m=$('message');m.textContent=text||'';m.classList.toggle('bad',!!bad);}
async function api(path,body,query){
 const opt={credentials:'same-origin',cache:'no-store',headers:{'X-HX-Network':'1'}};
 if(body!==undefined){opt.method='POST';opt.headers['Content-Type']='application/json';opt.body=JSON.stringify(body);}
 const r=await fetch('api/'+path+(query||''),opt);let d={};try{d=await r.json();}catch(e){}
 if(r.status===401||r.status===403)throw Error(d.error||'HyperX RMM sign-in and the administrator workstation are required.');
 if(!r.ok)throw Error(d.error||('Request failed (HTTP '+r.status+')'));return d;}
async function send(body,done){if(busy)return null;busy=true;document.body.classList.add('busy');
 try{const d=await api('request',body);if(done)msg(done);await load();return d;}catch(e){msg(e.message,true);return null;}finally{busy=false;document.body.classList.remove('busy');}}
const when=t=>t?new Date(t*1000).toLocaleString():'';
function ago(t){if(!t)return '';const s=Math.max(0,Date.now()/1000-t);return s<90?Math.round(s)+' s ago':s<5400?Math.round(s/60)+' min ago':s<172800?Math.round(s/3600)+' h ago':Math.round(s/86400)+' days ago';}
function tag(level){const [c,t]=LEVEL[level]||LEVEL.unknown;return el('span','tag '+c,t);}
function chip(id,text,cls){const c=$(id);c.textContent=text;c.className='chip '+(cls||'');}
function button(text,cls,fn){const b=el('button',cls,text);b.type='button';b.addEventListener('click',fn);return b;}
function uptime(ticks){if(typeof ticks!=='number')return '';const d=Math.floor(ticks/8640000),h=Math.floor(ticks%8640000/360000);return d+' days '+h+' h';}

function kpis(){
 if(VIEW==='discovery')return discoveryKpis();
 const ds=S.devices,r=d=>d.result||{},n=l=>ds.filter(d=>d.enabled&&r(d).level===l).length;
 const box=$('kpis');box.replaceChildren();
 for(const [label,v,cls] of [['Monitored devices',ds.filter(d=>d.enabled).length,''],['Healthy',n('healthy'),'ok'],['Warnings',n('warning'),n('warning')?'warn':''],['Critical',n('critical'),n('critical')?'bad':''],['Discovered hosts',S.hosts.length,'']]){
  const k=el('div','kpi '+cls);k.append(el('div','label',label),el('strong','',v));box.append(k);}
 const bad=n('critical')+n('warning');
 chip('chip-devices',ds.length?(bad?bad+' need attention':'All devices healthy'):'No devices yet',ds.length?(n('critical')?'bad':bad?'warn':'ok'):'');
 chip('chip-poll',S.sampled?'Sentinel checked '+ago(S.sampled):'Waiting for Sentinel',S.sampled&&Date.now()/1000-S.sampled<300?'ok':'');}

function detail(d){
 const r=d.result||{},box=el('div','nd-detail');
 const sys=r.system||{};
 const facts=[['Device name',sys.name],['Description',sys.descr],['Location',sys.location],['Contact',sys.contact],['Up for',uptime(sys.uptime)],['Answer time',r.ms!=null?r.ms+' ms':'']].filter(x=>x[1]);
 if(facts.length){const dl=el('dl','nd-facts');for(const [k,v] of facts)dl.append(el('dt','',k),el('dd','',v));box.append(dl);}
 if(r.interfaces){const i=r.interfaces;box.append(el('h3','','Ports: '+i.up+' up, '+i.down+' down, '+i.off+' turned off, '+i.total+' in all'));
  const watch=new Set(d.watch_ports||[]);const rows=i.rows.filter(x=>watch.has(x.name)||watch.has(x.descr)||(x.admin===1&&x.oper!==1&&x.oper!==5));
  if(rows.length){const t=el('table','grid inner');const tb=el('tbody');for(const x of rows.slice(0,60)){const tr=el('tr');tr.append(el('td','',x.name),el('td','muted',x.alias||x.descr),el('td',x.admin===2?'muted':x.oper===1?'pass':'fail',x.admin===2?'turned off':x.oper===1?'up':'down'),el('td','muted',x.speed?x.speed+' Mb/s':''),el('td','muted',watch.has(x.name)||watch.has(x.descr)?'watched':''));tb.append(tr);}t.append(tb);box.append(t);}}
 if(r.printer){const p=r.printer;box.append(el('h3','','Printer: '+(p.status||'status unknown')+(p.errors.length?' · '+p.errors.join(', '):'')+(p.pages!=null?' · '+p.pages.toLocaleString()+' pages':'')));
  const ul=el('div','nd-supplies');for(const s of p.supplies){const row=el('div','nd-supply'),bar=el('span','nd-bar'),fill=el('i');fill.style.width=Math.max(0,Math.min(100,s.percent||0))+'%';if(s.percent!=null&&s.percent<=15)fill.className='low';bar.append(fill);row.append(el('span','',s.name),bar,el('span','muted',s.percent!=null?s.percent+'%':(s.state||'')));ul.append(row);}box.append(ul);}
 if(r.ups){const u=r.ups;const dl=el('dl','nd-facts');for(const [k,v] of [['Model',u.model],['Power from',u.source],['Battery',u.battery],['Charge',u.charge!=null?u.charge+'%':''],['Runtime left',u.minutes!=null?u.minutes+' min':''],['Load',u.load!=null?u.load+'%':''],['Input',u.input_v!=null?u.input_v+' V':''],['Temperature',u.temperature!=null?u.temperature+' °C':''],['Alarms',u.alarms!=null?u.alarms:'']].filter(x=>x[1]!==''&&x[1]!=null))dl.append(el('dt','',k),el('dd','',v));box.append(el('h3','','UPS'),dl);}
 if((r.checks||[]).length){const t=el('table','grid inner'),tb=el('tbody');for(const c of r.checks){const tr=el('tr'),a=el('td');a.append(tag(c.level));tr.append(a,el('td','',c.subject),el('td','muted',c.message));tb.append(tr);}t.append(tb);box.append(el('h3','','Checks'),t);}
 if(!box.children.length)box.append(el('p','muted','No answer yet.'));
 return box;}

function renderDevices(){
 const tb=$('devices');tb.replaceChildren();
 for(const d of S.devices){
  const r=d.result||{},tr=el('tr','nd-row'),st=el('td');st.append(tag(d.enabled?(r.level||'unknown'):'disabled'));
  const acts=el('td','nd-acts');
  if(S.can_edit){acts.append(button('Edit','link',e=>{e.stopPropagation();form(d);}),button('Delete','link',e=>{e.stopPropagation();if(confirm('Stop monitoring '+d.name+'? Its open incidents close without a notification.'))send({action:'delete',id:d.id},d.name+' deleted.');}));}
  tr.append(st,el('td','title',d.name),el('td','',S.options.kinds[d.kind]||d.kind),el('td','mono',d.address),el('td','muted',VIA[d.snmp.version]||''),el('td','muted',d.enabled?(r.status||'Waiting for the first check'):'Paused'),el('td','muted',r.checked?ago(r.checked):''),acts);
  tr.addEventListener('click',()=>{open.has(d.id)?open.delete(d.id):open.add(d.id);renderDevices();});
  tb.append(tr);
  if(open.has(d.id)){const dr=el('tr','detail'),td=el('td');td.colSpan=8;td.append(detail(d));dr.append(td);tb.append(dr);}}
 if(!S.devices.length){const tr=el('tr'),td=el('td','muted','No devices yet. Add one, or scan a network and pick hosts from the list below.');td.colSpan=8;tr.append(td);tb.append(tr);}
 $('devices-note').textContent=S.error?S.error:'Sentinel checks each device on its schedule, and a device that fails on every run (about every 30 seconds). Incidents open and close after two checks in a row. Click a device for its details.';
 $('add').hidden=!S.can_edit;}

// HX SNMP TRAPS 1.0: the receiver's settings and the newest traps.
let trapsTouched=false;
function renderTraps(){
 const t=S.traps||{},f=$('trap-form');if(!f)return;
 chip('trap-state',t.enabled?'On, UDP '+t.port:'Off',t.enabled?'ok':'');
 f.hidden=!S.can_edit;
 if(!trapsTouched){$('t-enabled').checked=!!t.enabled;$('t-bind').value=t.bind||'0.0.0.0';$('t-port').value=t.port||162;$('t-notify').value=t.notify||'warning';$('t-any').checked=!!t.any_source;
  $('t-com').value='';$('t-com').placeholder=t.communities_set?`${t.communities_set} saved. Leave empty to keep them.`:'For example a long random word';}
 const tb=$('traps');tb.replaceChildren();
 for(const r of t.recent||[]){const tr=el('tr');const sv=el('td');sv.append(tag(r.severity==='info'?'healthy':r.severity));sv.firstChild.textContent=r.severity[0].toUpperCase()+r.severity.slice(1);
  tr.append(el('td','muted',ago(r.time)),el('td','title',r.device||r.source),el('td','',r.title),sv,el('td','muted small',r.detail||''));tb.append(tr);}
 if(!(t.recent||[]).length){const tr=el('tr'),td=el('td','muted',t.enabled?'No traps received yet.':'The receiver is off.');td.colSpan=5;tr.append(td);tb.append(tr);}
 const c=t.counts||{},drop=Object.entries(c).filter(([k])=>k!=='received'&&k!=='notification held back');
 $('trap-note').textContent=drop.length?'Ignored: '+drop.map(([k,v])=>`${v} (${k})`).join(', ')+'. Traps from addresses that are not monitored devices, and traps with another community, are ignored.':'';}
function renderScan(){
 const sel=$('scan-agent'),cur=sel.value;sel.replaceChildren();
 for(const a of S.agents){const o=el('option','',a.name+(a.ready?'':' (not ready)'));o.value=a.name;o.disabled=!a.ready;sel.append(o);}
 if(!S.agents.length){const o=el('option','',S.agent_error||'No Linux agents enrolled');o.value='';sel.append(o);}
 if(cur&&[...sel.options].some(o=>o.value===cur&&!o.disabled))sel.value=cur;
 if(!portsTouched)$('scan-ports').value=S.scan_ports.join(', ');
 $('scan-form').hidden=!S.can_edit;
 $('scan-note').textContent=!S.command_available?'Command execution is turned off or an update is running: scans start once Command Center accepts jobs again.':'A scan takes up to a minute. The list below updates by itself.';
 const tb=$('scans');tb.replaceChildren();
 for(const s of S.scans){const tr=el('tr');const res=s.state==='completed'?'Done in '+(s.seconds??'?')+' s'+(s.truncated?' (list cut to fit)':''):s.state==='failed'?'Failed: '+(s.error||''):({queued:'Waiting for the agent',running:'Scanning…',expired:'Not picked up by the agent in time',unknown:'No result (agent restarted?)',canceled:'Canceled'}[s.state]||s.state);
  tr.append(el('td','',when(s.started)),el('td','',s.agent),el('td','mono',s.network),el('td',s.state==='failed'?'fail':'',res),el('td','',s.found??''),el('td','muted',(s.actor||'').replace(/^Network discovery · /,'')));tb.append(tr);}
 if(!S.scans.length){const tr=el('tr'),td=el('td','muted','No scans yet.');td.colSpan=6;tr.append(td);tb.append(tr);}}

function renderHosts(){
 const q=$('host-filter').value.trim().toLowerCase(),want=$('host-status').value,tb=$('hosts');tb.replaceChildren();
 const rows=S.hosts.filter(h=>(!want||h.status===want)&&(!q||[h.address,h.name,h.mac,h.agent_name,siteName(h.site),(h.ports||[]).join(' ')].join(' ').toLowerCase().includes(q)));
 for(const h of rows.slice(0,1000)){const tr=el('tr'),c=el('td'),cb=el('input');cb.type='checkbox';cb.value=h.address;cb.className='host-pick';cb.dataset.hxChange='';c.append(cb);
  const a=el('td','nd-acts'),st=el('td'),[cls,txt]=STATUS[h.status]||STATUS.unmanaged;st.append(el('span','tag '+cls,txt));
  if(h.own)st.append(el('span','tag','Scanning agent'));
  hostActions(h,a);
  const name=el('td','',h.name||'');if(h.agent_name&&h.agent_name.toLowerCase()!==(h.name||'').split('.')[0])name.append(el('div','muted small',h.agent_name));
  tr.append(c,st,el('td','mono',h.address),name,el('td','mono',h.mac||''),el('td','',(h.ports||[]).join(', ')),el('td','muted',siteName(h.site)||h.network),el('td',h.missing?'muted':'',(h.missing?'Not in last scan · ':'')+ago(h.last)),a);
  tb.append(tr);}
 if(!rows.length){const tr=el('tr'),td=el('td','muted',S.hosts.length?'No host matches.':'Nothing discovered yet. Add a discovery site, or scan one network now.');td.colSpan=9;tr.append(td);tb.append(tr);}
 $('hosts-note').textContent=S.hosts.length?Math.min(rows.length,1000)+' of '+S.hosts.length+' hosts shown':'';}

function renderMap(){
 const m=S.map||{nodes:[],links:[]},sig=JSON.stringify([mapSite,m.nodes.map(n=>[n.id,n.parent,n.status,n.level,n.missing])]);
 const note=[];
 if(m.error)note.push(m.error);
 if(!m.switches_read)note.push('Add your switches and routers under Network devices (SNMP) to see which port each device is plugged into and how the switches connect. Without them, devices are grouped under their subnet and its gateway.');
 if(m.truncated)note.push('The map shows the first '+m.nodes.length+' devices; choose one site to see all of it.');
 $('map-note').textContent=note.join(' ');
 if(sig===mapDrawn)return;mapDrawn=sig;
 window.HXMap.draw($('map'),m,{onPick:mapDetail,find:$('map-find').value});}
function legend(){
 const box=$('map-legend');box.replaceChildren();const C=window.HXMap.COLOR;
 for(const [c,t,cls] of [[C.agent,'Has an agent'],[C.monitored,'Monitored network device'],[C.unmanaged,'Unmanaged'],[C.known,'Marked as known'],[C.infra,'Switch or router (square)','sq'],[null,'LLDP link','dash']]){
  const sp=el('span'),i=el('i',cls||'');if(c)i.style.background=c;sp.append(i,document.createTextNode(t));box.append(sp);}
 box.append(el('span','','A: agent · R: router or gateway · S: switch · P: printer · U: UPS · ?: neighbour seen only by LLDP · faded: not in the last scan'));}
function mapDetail(n){
 const box=$('map-detail');if(!n){box.hidden=true;return;}
 box.hidden=false;box.replaceChildren();
 const close=button('×','link nm-close',()=>{box.hidden=true;window.HXMap.select(null);});close.setAttribute('aria-label','Close');
 box.append(close,el('h3','',n.label));
 const kind={network:'Subnet',router:'Router or gateway',switch:'Switch',printer:'Printer',ups:'UPS',other:'Network device',host:'Device',neighbor:'Neighbour seen by LLDP'}[n.type]||n.type;
 const st=STATUS[n.status];const p=el('p');p.append(el('span','tag '+(st?st[0]:''),st?st[1]:kind));if(st)p.append(document.createTextNode(' '+kind));box.append(p);
 const parent=(S.map.nodes||[]).find(x=>x.id===n.parent);
 const facts=[['Address',n.type==='network'?'':n.address],['Name',n.name&&n.name!==n.label?n.name:''],['MAC address',n.mac],['Agent',n.agent],['Site',n.type==='network'?n.sub:siteName(n.site)],
  ['Gateway for',(n.gateway_for||[]).join(', ')],['Plugged into',parent&&n.port?parent.label+' '+n.port:''],['Port toward '+(parent?parent.label:'the parent'),parent&&n.uplink?n.uplink:''],['Open ports',(n.ports||[]).join(', ')],
  ['Status',n.device_status||''],['Last seen',n.last?ago(n.last):n.unseen?'Not found by a scan; reported by its agent':''],['First seen',n.first?when(n.first):'']].filter(x=>x[1]);
 const dl=el('dl','nd-facts');for(const [k,v] of facts)dl.append(el('dt','',k),el('dd','',v));box.append(dl);
 const host=S.hosts.find(h=>h.address===n.address);
 const acts=el('div','row');
 if(host)hostActions(host,acts);else if(n.agent){const a=top_('device/'+encodeURIComponent(n.agent)+'/'+(n.agent_kind==='windows'?'agents-windows':n.agent_kind==='linux'?'agents-linux':'agents'));a.textContent='Open '+n.agent;acts.append(a);}
 else if(n.device){const a=top_('network');a.textContent='Open in Network devices';acts.append(a);}
 if(acts.children.length)box.append(acts);}

function render(){kpis();if(VIEW==='devices'){renderDevices();renderTraps();return;}renderSites();renderScan();renderHosts();renderMap();}

async function load(){try{S=await api('state',undefined,VIEW==='discovery'&&mapSite!==null?'?site='+encodeURIComponent(mapSite):'');render();}catch(e){msg(e.message,true);}
 const moving=S&&(S.scans.some(s=>['queued','running'].includes(s.state))||(S.sites||[]).some(x=>x.run&&x.run.state==='running'));
 clearTimeout(timer);timer=setTimeout(load,moving?5000:30000);}

// ---- HX NETWORK MAP 1.0: discovery ----------------------------------------------------------------------------------
function discoveryKpis(){
 const hs=S.hosts,n=st=>hs.filter(h=>h.status===st).length,un=n('unmanaged');
 const box=$('kpis');box.replaceChildren();
 for(const [label,v,cls] of [['Discovered hosts',hs.length,''],['Unmanaged',un,un?'warn':'ok'],['With an agent',n('agent'),'ok'],['Monitored',n('monitored'),''],['Marked as known',n('known'),''],['Discovery sites',(S.sites||[]).length,'']]){
  const k=el('div','kpi '+cls);k.append(el('div','label',label),el('strong','',v));box.append(k);}
 chip('chip-unmanaged',hs.length?(un?un+' unmanaged '+(un===1?'device':'devices'):'No unmanaged devices'):'Nothing discovered yet',hs.length?(un?'warn':'ok'):'');}
const siteName=id=>{const x=(S.sites||[]).find(s=>s.id===id);return x?x.name:'';};
const hourText=h=>String(h).padStart(2,'0')+':00';
const DAYS=['Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'];
function schedText(s){return s.schedule==='off'?'Manual':s.schedule==='daily'?'Daily at '+hourText(s.hour):DAYS[s.weekday]+'s at '+hourText(s.hour);}
function runText(r){
 if(!r)return 'Never';
 if(r.state==='running'){const n=(r.done||[]).length+(r.queue||[]).length+(r.current?1:0);return 'Scanning '+(r.current||'…')+' ('+((r.done||[]).length+1)+' of '+n+')'+(r.error&&!r.current?' · waiting: '+r.error:'');}
 const base={completed:'Done',failed:'Failed',canceled:'Canceled'}[r.state]||r.state;
 return base+' '+ago(r.finished)+(r.state==='completed'&&(r.failed||[]).length?' · '+r.failed.length+' blocks failed':'')+(r.state==='failed'&&r.error?': '+r.error:'');}
function renderSites(){
 const tb=$('sites');tb.replaceChildren();
 for(const s of S.sites||[]){
  const tr=el('tr'),acts=el('td','nd-acts'),r=s.run;
  if(S.can_edit){
   if(r&&r.state==='running')acts.append(button('Stop','link',()=>send({action:'site_cancel',id:s.id},'Scan of '+s.name+' stopped after the current block.')));
   else acts.append(button('Scan now','link',()=>send({action:'site_run',id:s.id},'Scan of '+s.name+' started: '+s.blocks+(s.blocks===1?' block':' blocks')+' of 256 addresses.')));
   acts.append(button('Edit','link',()=>siteForm(s)),button('Delete','link',()=>{if(confirm('Delete the discovery site '+s.name+'? The hosts it found stay in the list.'))send({action:'site_delete',id:s.id},s.name+' deleted.');}));}
  const show=button('Map','link',()=>{mapSite=s.id;$('map-site').value=s.id;mapDrawn='';load();$('map-panel').scrollIntoView({behavior:'smooth'});});acts.prepend(show);
  const nm=el('td','title',s.name);const cs=(S.client_sites||[]).find(c=>c.id===s.client_site);if(cs)nm.append(el('div','muted small',cs.client+' › '+cs.name));
  tr.append(nm,el('td','mono',s.networks.join(', ')),el('td','',s.agent),el('td','muted',schedText(s)+(s.next?' · next '+when(s.next):'')),el('td',r&&r.state==='failed'?'fail':'muted',runText(r)),el('td','',s.hosts),el('td',s.unmanaged?'warn-text':'',s.unmanaged),acts);
  tb.append(tr);}
 if(!(S.sites||[]).length){const tr=el('tr'),td=el('td','muted','No discovery sites yet. Add one for each location, with the subnets there and the Linux agent that scans them.');td.colSpan=8;tr.append(td);tb.append(tr);}
 $('site-add').hidden=!S.can_edit;
 $('sites-note').textContent=S.sites_error||(!S.command_available?'Command execution is turned off or an update is running: scans wait until Command Center accepts jobs again.':'');
 const sel=$('map-site'),cur=mapSite===null?'*':mapSite;sel.replaceChildren();
 for(const [v,t] of [['*','All networks'],...(S.sites||[]).map(x=>[x.id,x.name]),['','Networks outside the sites']]){const o=el('option','',t);o.value=v;sel.append(o);}
 sel.value=[...sel.options].some(o=>o.value===cur)?cur:'*';}
function siteForm(s){
 siteEditing=s||null;$('site-title').textContent=s?'Edit '+s.name:'Add a discovery site';
 const cs=$('s-client-site');cs.replaceChildren(el('option','','None'));cs.firstChild.value='';
 for(const c of S.client_sites||[]){const o=el('option','',c.client+' › '+c.name);o.value=String(c.id);cs.append(o);}
 const ag=$('s-agent');ag.replaceChildren();
 for(const a of S.agents){const o=el('option','',a.name+(a.online?'':' (offline)'));o.value=a.name;ag.append(o);}
 if(s&&!S.agents.some(a=>a.name===s.agent)){const o=el('option','',s.agent+' (not enrolled)');o.value=s.agent;ag.append(o);}
 if(!ag.options.length){const o=el('option','','No Linux agents enrolled');o.value='';ag.append(o);}
 const hr=$('s-hour');if(!hr.options.length)for(let h=0;h<24;h++){const o=el('option','',hourText(h));o.value=String(h);hr.append(o);}
 $('s-name').value=s?s.name:'';cs.value=s&&s.client_site?String(s.client_site):'';if(s)ag.value=s.agent;
 $('s-schedule').value=s?s.schedule:'daily';hr.value=String(s?s.hour:2);$('s-weekday').value=String(s?s.weekday:0);
 $('s-networks').value=s?s.networks.join('\n'):'';$('s-ports').value=s&&s.ports?s.ports.join(', '):'';
 suggest();siteToggle();$('site-dlg').showModal();}
function siteToggle(){const v=$('s-schedule').value;document.querySelector('.s-when').hidden=v==='off';document.querySelector('.s-week').hidden=v!=='weekly';}
function suggest(){
 // The subnets the scanning agent is on, from the hosts it reported as its own.
 const a=$('s-agent').value,own=S.hosts.filter(h=>h.own&&h.agent===a).map(h=>h.network);
 $('s-suggest').textContent=own.length?'Scanned by '+a+' before: '+[...new Set(own)].join(', '):'';}
async function siteSave(){
 const cs=$('s-client-site').value;
 const site={name:$('s-name').value.trim(),client_site:cs?Number(cs):null,agent:$('s-agent').value,networks:$('s-networks').value,ports:$('s-ports').value.trim()||null,
  schedule:$('s-schedule').value,hour:Number($('s-hour').value),weekday:Number($('s-weekday').value)};
 if(siteEditing)site.id=siteEditing.id;
 const r=await send({action:'site_save',site},(siteEditing?'Saved ':'Added ')+site.name+'.');if(r)$('site-dlg').close();}

function hostActions(h,box){
 if(h.status==='agent'&&h.agent_name){const a=top_('device/'+encodeURIComponent(h.agent_name)+'/'+(h.agent_kind==='windows'?'agents-windows':h.agent_kind==='linux'?'agents-linux':'agents'));a.textContent='Open '+h.agent_name;box.append(a);}
 else if(h.status==='monitored'||h.monitored){const a=top_('network');a.textContent='Open in Network devices';box.append(a);}
 else if(S.can_edit){box.append(button('Monitor','link',()=>form(null,h)));const a=top_('enroll');a.textContent='Add an agent';box.append(a);
  box.append(button(h.status==='known'?'Not known':'Mark as known','link',()=>send({action:'known',addresses:[h.address],known:h.status!=='known'},h.address+(h.status==='known'?' is no longer marked as known.':' marked as known.'))));}}

// ---- add / edit form ------------------------------------------------------------------------------------------------
function opts(sel,list){sel.replaceChildren(...list.map(([v,t])=>{const o=el('option','',t);o.value=v;return o;}));}
function toggle(){const v=$('f-version').value,k=$('f-kind').value,auth=$('f-auth').value,priv=$('f-priv').value;
 for(const e of document.querySelectorAll('.snmp'))e.hidden=v==='none';
 for(const e of document.querySelectorAll('.v2c'))e.hidden=v!=='2c';
 for(const e of document.querySelectorAll('.v3'))e.hidden=v!=='3';
 for(const e of document.querySelectorAll('.v3.auth'))e.hidden=v!=='3'||auth==='none';
 for(const e of document.querySelectorAll('.v3.priv'))e.hidden=v!=='3'||priv==='none'||auth==='none';
 document.querySelector('.watch').hidden=k!=='switch'||v==='none';}
function form(d,host){
 editing=d;const s=d?d.snmp:{version:'2c',port:161,auth:'sha256',priv:'aes'};
 $('dlg-title').textContent=d?'Edit '+d.name:'Add a device';
 opts($('f-kind'),Object.entries(S.options.kinds));opts($('f-interval'),S.options.intervals.map(m=>[String(m),m===1?'1 minute':m+' minutes']));
 opts($('f-auth'),S.options.auth.map(a=>[a,{none:'None',md5:'MD5',sha:'SHA-1',sha224:'SHA-224',sha256:'SHA-256',sha384:'SHA-384',sha512:'SHA-512'}[a]||a]));
 $('f-name').value=d?d.name:(host&&host.name?host.name.split('.')[0]:'');$('f-address').value=d?d.address:(host?host.address:'');
 $('f-kind').value=d?d.kind:(host?host.kind_guess:'switch');$('f-interval').value=String(d?d.interval:5);$('f-version').value=s.version;
 $('f-port').value=s.port||161;$('f-user').value=s.user||'';$('f-auth').value=s.auth||'sha256';$('f-priv').value=s.priv||'aes';
 for(const id of ['f-community','f-auth-key','f-priv-key']){$(id).value='';}
 $('f-community').placeholder=s.community_set?'(stored)':'';$('f-auth-key').placeholder=s.auth_key_set?'(stored)':'at least 8 characters';$('f-priv-key').placeholder=s.priv_key_set?'(stored)':'at least 8 characters';
 $('f-secret-note').hidden=!d;$('f-watch').value=(d?d.watch_ports:[]).join('\n');$('f-enabled').checked=d?d.enabled:true;
 $('f-result').hidden=true;toggle();$('dlg').showModal();}
function collect(){const v=$('f-version').value,snmp={version:v};
 if(v!=='none'){snmp.port=Number($('f-port').value)||161;
  if(v==='2c')snmp.community=$('f-community').value;
  else{snmp.user=$('f-user').value.trim();snmp.auth=$('f-auth').value;snmp.priv=$('f-auth').value==='none'?'none':$('f-priv').value;snmp.auth_key=$('f-auth-key').value;snmp.priv_key=$('f-priv-key').value;}}
 const dev={name:$('f-name').value.trim(),address:$('f-address').value.trim(),kind:$('f-kind').value,interval:Number($('f-interval').value),enabled:$('f-enabled').checked,snmp,
  watch_ports:$('f-kind').value==='switch'&&v!=='none'?$('f-watch').value.split('\n').map(x=>x.trim()).filter(Boolean):[]};
 if(editing)dev.id=editing.id;return dev;}
async function test(){const box=$('f-result');box.hidden=false;box.replaceChildren(el('p','muted','Testing…'));
 try{const d=await api('request',{action:'test',device:collect()});const r=d.result;box.replaceChildren();
  const h=el('p');h.append(tag(r.level),document.createTextNode(' '+r.status));box.append(h,detail({result:r,watch_ports:collect().watch_ports}));
  if(r.system&&r.system.name&&!$('f-name').value.trim())$('f-name').value=r.system.name;}
 catch(e){box.replaceChildren(el('p','fail',e.message));}}
async function save(){const name=collect().name;const r=await send({action:'save',device:collect()},(editing?'Saved ':'Added ')+name+'. Sentinel checks it within a minute.');if(r)$('dlg').close();}

function trapSave(e){e.preventDefault();const com=$('t-com').value.split(/\n/).map(x=>x.trim()).filter(Boolean);
 send({action:'traps',traps:{enabled:$('t-enabled').checked,bind:$('t-bind').value.trim()||'0.0.0.0',port:Number($('t-port').value)||162,communities:com,notify:$('t-notify').value,any_source:$('t-any').checked}},'Trap settings saved. The receiver picks them up within a minute.').then(r=>{if(r){trapsTouched=false;renderTraps();}});}
function init(){
 document.body.classList.add('view-'+VIEW);
 if($('trap-form')){$('trap-form').addEventListener('submit',trapSave);$('trap-form').addEventListener('input',()=>{trapsTouched=true;});}
 for(const e of document.querySelectorAll('[data-view]'))e.hidden=e.dataset.view!==VIEW;
 if(VIEW==='discovery')document.title='HyperX RMM · Network discovery';
 if(window.top!==window)document.body.classList.add('embedded');  // the dashboard shows its own page heading
 if(VIEW==='discovery')legend();
 $('add').addEventListener('click',()=>form(null));
 $('site-add').addEventListener('click',()=>siteForm(null));$('s-cancel').addEventListener('click',()=>$('site-dlg').close());$('s-save').addEventListener('click',siteSave);
 $('s-schedule').addEventListener('change',siteToggle);$('s-agent').addEventListener('change',suggest);
 $('map-site').addEventListener('change',e=>{mapSite=e.target.value==='*'?null:e.target.value;mapDrawn='';mapDetail(null);load();});
 $('map-find').addEventListener('input',e=>window.HXMap.find(e.target.value));
 $('map-fit').addEventListener('click',()=>window.HXMap.fit());$('map-in').addEventListener('click',()=>window.HXMap.zoom(1.25));$('map-out').addEventListener('click',()=>window.HXMap.zoom(0.8));
 $('host-status').addEventListener('change',renderHosts);
 const picked=()=>[...document.querySelectorAll('.host-pick:checked')].map(c=>c.value);
 $('known').addEventListener('click',()=>{const a=picked();if(!a.length){msg('Select hosts first.',true);return;}send({action:'known',addresses:a,known:true},a.length+' hosts marked as known.');});
 $('unknown').addEventListener('click',()=>{const a=picked();if(!a.length){msg('Select hosts first.',true);return;}send({action:'known',addresses:a,known:false},a.length+' hosts no longer marked as known.');});
 $('f-cancel').addEventListener('click',()=>$('dlg').close());$('f-test').addEventListener('click',test);$('f-save').addEventListener('click',save);
 for(const id of ['f-version','f-kind','f-auth','f-priv'])$(id).addEventListener('change',toggle);
 $('scan-ports').addEventListener('input',()=>{portsTouched=true;});
 $('scan-go').addEventListener('click',async()=>{const agent=$('scan-agent').value,network=$('scan-net').value.trim();
  if(!agent){msg('Choose a Linux agent that is online.',true);return;}if(!network){msg('Enter the network to scan, such as 172.16.10.0/24.',true);return;}
  await send({action:'scan',agent,network,ports:$('scan-ports').value},'Scan of '+network+' sent to '+agent+'.');});
 $('ports-save').addEventListener('click',()=>send({action:'ports',ports:$('scan-ports').value},'Default ports saved.').then(()=>{portsTouched=false;}));
 $('host-filter').addEventListener('input',renderHosts);
 $('host-all').addEventListener('change',e=>{for(const c of document.querySelectorAll('.host-pick'))c.checked=e.target.checked;});
 $('forget').addEventListener('click',()=>{const a=[...document.querySelectorAll('.host-pick:checked')].map(c=>c.value);if(!a.length){msg('Select the hosts to forget first.',true);return;}
  send({action:'forget',addresses:a},a.length+' hosts forgotten. A new scan finds them again.');});
 load();}
document.addEventListener('DOMContentLoaded',init);
