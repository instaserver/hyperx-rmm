'use strict';
// HX HIGH AVAILABILITY 1.0 — Administration › High availability. All data is rendered as text; no inline script or style (CSP).
const $=id=>document.getElementById(id);
const el=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=String(text);return e;};
let S=null,busy=false,timer=null,editing=null;
const LEVEL={healthy:['ok','Healthy'],warning:['warn','Warning'],critical:['bad','Critical'],unknown:['','Unknown']};
const STATE={enabling:['warn','Turning on'],on:['ok','On'],disabling:['warn','Turning off'],off:['','Off'],failed:['bad','Failed']};
function msg(text,bad){const m=$('message');m.textContent=text||'';m.classList.toggle('bad',!!bad);}
async function api(path,body){
 const opt={credentials:'same-origin',cache:'no-store',headers:{'X-HX-HA':'1'}};
 if(body!==undefined){opt.method='POST';opt.headers['Content-Type']='application/json';opt.body=JSON.stringify(body);}
 const r=await fetch('api/'+path,opt);let d={};try{d=await r.json();}catch(e){}
 if(r.status===401||r.status===403)throw Error(d.error||'HyperX RMM sign-in and the administrator workstation are required.');
 if(!r.ok)throw Error(d.error||('Request failed (HTTP '+r.status+')'));return d;}
async function send(body,done){if(busy)return null;busy=true;document.body.classList.add('busy');
 try{const d=await api('request',body);if(done)msg(done);await load();return d;}catch(e){msg(e.message,true);return null;}finally{busy=false;document.body.classList.remove('busy');}}
const when=t=>t?new Date(t*1000).toLocaleString():'';
function span(s){if(s==null)return '';s=Math.max(0,s);return s<90?Math.round(s)+' s':s<7200?Math.round(s/60)+' min':s<172800?Math.round(s/3600)+' h':(s/86400).toFixed(1)+' days';}
function ago(t){return t?span(Date.now()/1000-t)+' ago':'';}
function tag(map,key){const [c,t]=map[key]||['',key];return el('span','tag '+c,t);}
function chip(id,text,cls){const c=$(id);c.textContent=text;c.className='chip '+(cls||'');}
function button(text,cls,fn){const b=el('button',cls,text);b.type='button';b.addEventListener('click',fn);return b;}
function empty(tb,cols,text){const tr=el('tr'),td=el('td','muted',text);td.colSpan=cols;tr.append(td);tb.append(tr);}

function kpis(){
 const sb=S.standby,box=$('kpis');box.replaceChildren();
 const on=S.relays.filter(r=>r.state==='on'),linked=on.filter(r=>r.linked).length;
 const lev=sb.health?sb.health.level:'';
 for(const [label,v,cls] of [['Standby servers',sb.paired.length,''],['Standby behind by',sb.lag!=null?span(sb.lag):'—',lev==='warning'?'warn':lev==='healthy'?'ok':''],['Agent addresses',1+S.settings.fallback_servers.length,''],['Relays on',on.length,''],['Relays linked',linked,on.length&&linked<on.length?'warn':on.length?'ok':'']]){
  const k=el('div','kpi '+cls);k.append(el('div','label',label),el('strong','',v));box.append(k);}
 chip('chip-standby',sb.health?sb.health.message:'No standby server',lev==='healthy'?'ok':lev==='warning'?'warn':'');
 chip('chip-relays',on.length?linked+' of '+on.length+' relays linked':'No relays',on.length?(linked<on.length?'warn':'ok'):'');}

function renderStandby(){
 const box=$('standby'),sb=S.standby,r=sb.report;box.replaceChildren();
 if(!sb.paired.length){box.append(el('p','muted','No standby server is paired. Follow the steps below to add one.'));return;}
 const h=el('p');if(sb.health)h.append(tag(LEVEL,sb.health.level),document.createTextNode(' '+sb.health.message));box.append(h);
 const dl=el('dl','ha-facts');
 const rows=[['Paired',sb.paired.join(', ')],['Last visit',r?when(r.reported)+' ('+ago(r.reported)+')':'not yet'],['Restored backup',r&&r.restored_name?r.restored_name:'none yet'],
  ['Backup made',r&&r.restored_created?when(r.restored_created):''],['Restored on the standby',r&&r.restored_at?when(r.restored_at):''],
  ['Standby address',r&&r.address||''],['Standby release',r&&r.version||''],['Last sync',r?(r.ok===false?'failed: '+(r.error||''):r.ok?'OK':''):'']];
 for(const [k,v] of rows)if(v){dl.append(el('dt','',k),el('dd','',v));}
 box.append(dl);}

function renderServers(){
 const tb=$('servers');tb.replaceChildren();const st=S.settings;
 const list=[{address:st.effective_primary,port:st.effective_port,role:st.primary?'Primary (set by repoint)':'This server (server address in Settings)'}]
  .concat(st.fallback_servers.map((f,i)=>({address:f.address,port:f.port,role:'Fallback',i})));
 list.forEach((x,n)=>{const tr=el('tr'),a=el('td','ha-acts');
  if(x.i!==undefined&&S.can_edit)a.append(button('Remove','link',()=>{const fb=st.fallback_servers.filter((_,j)=>j!==x.i);send({action:'settings',fallback_servers:fb},'Fallback removed. Agents get the new list within a minute.');}));
  tr.append(el('td','',n+1),el('td','mono',x.address),el('td','',x.port),el('td','muted',x.role),a);tb.append(tr);});
 const relayed=S.relays.filter(r=>r.state==='on').reduce((n,r)=>n+r.agents.length,0);
 if(relayed){const tr=el('tr'),td=el('td','muted',relayed+' agents try their site relay before these addresses.');td.colSpan=5;tr.append(td);tb.prepend(tr);}
 $('fb-form').hidden=!S.can_edit||st.fallback_servers.length>=4;$('sb-form').hidden=!S.can_edit;
 if(document.activeElement!==$('sb-hours'))$('sb-hours').value=st.standby_max_age_hours;}

function renderRelays(){
 const tb=$('relays');tb.replaceChildren();
 for(const r of S.relays){const tr=el('tr'),st=el('td'),a=el('td','ha-acts');st.append(tag(STATE,r.state));
  const link=r.state!=='on'?(r.error||''):r.linked?'Linked '+ago(r.link_up)+(r.link_from?' from '+r.link_from:'')+' · '+(r.streams||0)+' open':'No link'+(r.link_seen?' since '+when(r.link_seen):' yet');
  if(S.can_edit){
   if(['on','failed','off'].includes(r.state))a.append(button(r.state==='on'?'Edit':'Turn on again','link',()=>form(r)));
   if(['on','failed'].includes(r.state))a.append(button('Turn off','link',()=>{if(confirm('Turn off the relay on '+r.host+'? Its agents go back to reaching this server directly.'))send({action:'relay_off',host:r.host},'Turning off the relay on '+r.host+'.');}));
   if(['off','failed'].includes(r.state))a.append(button('Remove','link',()=>send({action:'relay_forget',host:r.host},'Relay '+r.host+' removed.')));}
  tr.append(st,el('td','',r.host),el('td','mono',r.address+':'+r.port),el('td','mono',r.networks.join(', ')),el('td','',r.agents.length?r.agents.length+' ('+r.agents.slice(0,4).join(', ')+(r.agents.length>4?', …':'')+')':'none'),el('td',r.state==='failed'?'fail':r.state==='on'&&!r.linked?'muted':'',link),a);
  tb.append(tr);}
 if(!S.relays.length)empty(tb,7,'No relays. Add one for a remote site whose agents cannot reach this server directly.');
 $('relay-add').hidden=!S.can_edit;}

function render(){kpis();renderStandby();renderServers();renderRelays();}
async function load(){try{S=await api('state');render();}catch(e){msg(e.message,true);}
 clearTimeout(timer);timer=setTimeout(load,S&&S.relays.some(r=>['enabling','disabling'].includes(r.state))?5000:30000);}

function agentList(chosen){const box=$('r-agents'),q=$('r-filter').value.trim().toLowerCase(),relay=$('r-host').value;
 const keep=new Set([...box.querySelectorAll('input:checked')].map(c=>c.value).concat(chosen||[]));box.replaceChildren();
 for(const a of S.agents){if(a.name===relay)continue;const l=el('label'),c=el('input');c.type='checkbox';c.value=a.name;c.checked=keep.has(a.name);
  if(q&&!a.name.toLowerCase().includes(q))l.hidden=true;l.append(c,document.createTextNode(a.name+(a.kind==='windows'?' (Windows)':'')));box.append(l);}
 if(!S.agents.length)box.append(el('p','muted',S.agent_error||'No agents enrolled.'));}
function form(r){editing=r;const sel=$('r-host');sel.replaceChildren();
 for(const a of S.agents.filter(a=>a.kind==='linux')){const o=el('option','',a.name+(a.ready?'':' (not ready)'));o.value=a.name;o.disabled=!a.ready&&!(r&&r.host===a.name);sel.append(o);}
 if(r)sel.value=r.host;sel.disabled=!!r;
 $('dlg-title').textContent=r?'Relay on '+r.host:'Add a relay';$('r-save').textContent=r&&r.state==='on'?'Save':'Turn on';
 $('r-address').value=r?r.address:'';$('r-port').value=r?r.port:S.default_port;$('r-networks').value=r?r.networks.join(', '):'';$('r-filter').value='';
 $('r-agents').replaceChildren();agentList(r?r.agents:[]);$('dlg').showModal();}
async function save(){const relay={host:$('r-host').value,address:$('r-address').value.trim(),port:Number($('r-port').value),networks:$('r-networks').value,
  agents:[...$('r-agents').querySelectorAll('input:checked')].map(c=>c.value)};
 if(!relay.host){msg('Choose a Linux agent that is online.',true);return;}
 const d=await send({action:'relay_on',relay},'Relay on '+relay.host+' saved.');
 if(d){$('dlg').close();if(d.queued)msg('Turning on the relay on '+relay.host+'. It links to this server within a minute.');}}

function init(){
 $('relay-add').addEventListener('click',()=>form(null));$('r-cancel').addEventListener('click',()=>$('dlg').close());$('r-save').addEventListener('click',save);
 $('r-filter').addEventListener('input',()=>agentList());$('r-host').addEventListener('change',()=>agentList());
 $('fb-add').addEventListener('click',()=>{const address=$('fb-address').value.trim(),port=Number($('fb-port').value)||22;if(!address){msg('Enter the fallback server address.',true);return;}
  send({action:'settings',fallback_servers:S.settings.fallback_servers.concat([{address,port}])},'Fallback '+address+' added. Agents get the new list within a minute.').then(d=>{if(d)$('fb-address').value='';});});
 $('sb-save').addEventListener('click',()=>send({action:'settings',standby_max_age_hours:Number($('sb-hours').value)},'Saved.'));
 load();}
document.addEventListener("DOMContentLoaded",init);
