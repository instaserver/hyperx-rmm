'use strict';
// HX NETWORK DISCOVERY 1.0 — Monitoring › Network devices. All data is rendered as text; no inline script or style (CSP).
const $=id=>document.getElementById(id);
const el=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=String(text);return e;};
let S=null,busy=false,timer=null,editing=null,open=new Set(),portsTouched=false;
const LEVEL={healthy:['ok','Healthy'],warning:['warn','Warning'],critical:['bad','Critical'],unknown:['','Unknown'],disabled:['','Paused']};
const VIA={'2c':'SNMP v2c','3':'SNMP v3',none:'Ping'};
function msg(text,bad){const m=$('message');m.textContent=text||'';m.classList.toggle('bad',!!bad);}
async function api(path,body){
 const opt={credentials:'same-origin',cache:'no-store',headers:{'X-HX-Network':'1'}};
 if(body!==undefined){opt.method='POST';opt.headers['Content-Type']='application/json';opt.body=JSON.stringify(body);}
 const r=await fetch('api/'+path,opt);let d={};try{d=await r.json();}catch(e){}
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
 const q=$('host-filter').value.trim().toLowerCase(),tb=$('hosts');tb.replaceChildren();
 const rows=S.hosts.filter(h=>!q||[h.address,h.name,h.mac,(h.ports||[]).join(' ')].join(' ').toLowerCase().includes(q));
 for(const h of rows){const tr=el('tr'),c=el('td'),cb=el('input');cb.type='checkbox';cb.value=h.address;cb.className='host-pick';cb.dataset.hxChange='';c.append(cb);
  const a=el('td','nd-acts');
  if(h.monitored)a.append(el('span','tag ok','Monitored'));else if(S.can_edit)a.append(button('Monitor','link',()=>form(null,h)));
  if(h.own)a.append(el('span','tag','Scanning agent'));
  tr.append(c,el('td','mono',h.address),el('td','',h.name||''),el('td','mono',h.mac||''),el('td','',(h.ports||[]).join(', ')),el('td','muted',h.ms!=null?h.ms+' ms':(h.missing?'':'no reply')),el('td',h.missing?'muted':'',(h.missing?'Not in last scan · ':'')+ago(h.last)),el('td','muted',h.agent),a);
  tb.append(tr);}
 if(!rows.length){const tr=el('tr'),td=el('td','muted',S.hosts.length?'No host matches the filter.':'Nothing discovered yet. Scan a network above.');td.colSpan=9;tr.append(td);tb.append(tr);}
 $('hosts-note').textContent=S.hosts.length?rows.length+' of '+S.hosts.length+' hosts shown':'';}

function render(){kpis();renderDevices();renderScan();renderHosts();}

async function load(){try{S=await api('state');render();}catch(e){msg(e.message,true);}
 clearTimeout(timer);timer=setTimeout(load,S&&S.scans.some(s=>['queued','running'].includes(s.state))?5000:30000);}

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

function init(){
 $('add').addEventListener('click',()=>form(null));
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
