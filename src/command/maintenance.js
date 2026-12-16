'use strict';
// HX NODE MAINTENANCE 1.0.0 — browser console. All data is rendered as text; no inline script or style (CSP).
const $=id=>document.getElementById(id);
const el=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=String(text);return e;};
const DAYS=['Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'];
let S=null,busy=false,timer=null,picked=null,settingsShown=false;
function msg(text,bad){const m=$('message');m.textContent=text||'';m.classList.toggle('bad',!!bad);}
async function api(path,body){
 const opt={credentials:'same-origin',cache:'no-store',headers:{'X-HX-Maintenance':'1'}};
 if(body!==undefined){opt.method='POST';opt.headers['Content-Type']='application/json';opt.body=JSON.stringify(body);}
 const r=await fetch('api/'+path,opt);let d={};try{d=await r.json();}catch(e){}
 if(r.status===401||r.status===403)throw Error(d.error||'HyperX RMM sign-in and the administrator workstation are required.');
 if(!r.ok)throw Error(d.error||('Request failed (HTTP '+r.status+')'));return d;}
async function send(body,done){if(busy)return;busy=true;document.body.classList.add('busy');
 try{const d=await api('request',body);msg(done||'Done.');await load();return d;}catch(e){msg(e.message,true);}finally{busy=false;document.body.classList.remove('busy');}}
const when=t=>t?new Date(t).toLocaleString():'';
function chip(id,text,cls){const c=$(id);c.textContent=text;c.className='chip '+(cls||'');}
function button(text,cls,fn){const b=el('button',cls,text);b.type='button';b.addEventListener('click',fn);return b;}
function selected(){return [...document.querySelectorAll('#node-pick input:checked')].map(x=>x.value);}
function renderPick(){
 const box=$('node-pick'),nodes=S.cluster.nodes||[],st=S.state;
 if(picked===null)picked=new Set(st.status==='running'||st.status==='passed'?(st.scope||nodes):nodes);
 box.replaceChildren(...nodes.map(n=>{const l=el('label','inline'),i=el('input');i.type='checkbox';i.value=n;i.checked=picked.has(n);i.disabled=st.status==='running';
  i.addEventListener('change',()=>{i.checked?picked.add(n):picked.delete(n);});l.append(i,document.createTextNode(n));return l;}));
 if(!nodes.length)box.replaceChildren(el('p','muted',S.cluster.connected?'No nodes found.':'Proxmox VE is not connected. Connect it under Integrations › Proxmox VE & Backup Server.'));}
function renderRun(){
 const st=S.state,box=$('run-buttons');box.replaceChildren();$('force').disabled=st.status==='running';
 if(st.status==='running'){
  box.append(el('span','muted',(st.mode==='check'?'Readiness checks running':'Maintenance running')+(st.node?' · '+st.node:'')+(st.phase?' · '+st.phase:'')+(st.abort_requested?' · abort requested':'')));
  if(!st.abort_requested)box.append(button('Abort safely','secondary',()=>send({action:'abort',job:st.id},'Abort requested: the node in progress is finished and restored first.')));
  return;}
 if(['aborted','interrupted'].includes(st.status)){
  const i=el('input','confirm');i.placeholder='Type INSPECTED';
  box.append(el('span','muted','The last run stopped. Check the cluster in Proxmox (HA maintenance mode, where guests run, packages), then acknowledge.'),i,
   button('Acknowledge','',()=>send({action:'ack',confirm:i.value.trim()},'Acknowledged.')));return;}
 box.append(button('Run readiness checks','',()=>send({action:'check',nodes:selected(),force_reboot:$('force').checked},'Readiness checks started.')));
 if(st.status==='passed'){
  const i=el('input','confirm');i.placeholder='Type '+S.confirm;
  box.append(i,button('Start maintenance','',()=>send({action:'start',job:st.id,nodes:st.scope,confirm:i.value.trim(),force_reboot:$('force').checked},'Maintenance started.')));}}
function renderState(){
 const st=S.state,ev=st.events||[];
 const label={idle:'Idle',running:st.mode==='check'?'Checking':'Running',passed:'Ready to start',failed:'Checks failed',completed:'Completed',aborted:'Stopped',interrupted:'Interrupted',acknowledged:'Acknowledged'}[st.status]||st.status;
 chip('chip-state',label,{passed:'ok',completed:'ok',running:'warn',failed:'bad',aborted:'bad',interrupted:'bad'}[st.status]);
 chip('chip-cluster',S.cluster.connected?(S.cluster.nodes.length+' nodes'+(S.cluster.quorate?', quorate':', NOT quorate')):'Proxmox not connected',S.cluster.connected&&S.cluster.quorate?'ok':'bad');
 const checks=st.checks||[];$('checks-panel').hidden=!checks.length;
 $('checks').replaceChildren(...checks.map(c=>{const tr=el('tr');tr.append(el('td','',c.check),el('td',c.status,c.status==='pass'?'Pass':'Fail'),el('td','muted small',c.detail));return tr;}));
 const plans=st.plans||{},names=Object.keys(plans);$('plans-panel').hidden=!names.length;
 $('plans').replaceChildren(...names.map(n=>{const p=plans[n],d=el('div','plan');d.append(el('h3','',n));const ul=el('ul');
  for(const m of p.moves||[])ul.append(el('li','',m.name+' ('+m.vmid+') → '+m.target+(m.type==='lxc'?' (container: short restart)':'')+(m.local_disks?' (with its local disks)':'')));
  for(const v of p.ha||[])ul.append(el('li','','HA guest '+v+' → moved by HA maintenance mode'));
  for(const v of p.shutdown||[])ul.append(el('li','','Guest '+v+' → shut down, started again afterwards'));
  if(!ul.children.length)ul.append(el('li','muted','No running guests'));d.append(ul);
  if(p.action)d.append(el('p','muted small','Patching action "'+p.action.name+'": '+p.action.before+' steps before its guests move, '+p.action.after+' after they are back.'));return d;}));
 const res=st.node_results||{},rn=Object.keys(res);$('results-panel').hidden=!rn.length;
 $('results').replaceChildren(...rn.map(n=>{const r=res[n],p=r.plan||{},tr=el('tr');tr.append(el('td','',n),el('td','',r.result),el('td','muted small',p.changes===undefined?'':p.changes+' packages'+(p.reboot_required?', restart required':'')));return tr;}));
 $('events-panel').hidden=!ev.length;
 $('events').replaceChildren(...ev.slice(-150).reverse().map(e=>{const li=el('li');li.append(el('time','',when(e.time)),document.createTextNode(e.message));return li;}));
 $('history').replaceChildren(...(S.history||[]).map(h=>{const tr=el('tr');tr.append(el('td','',when(h.time)),el('td','',h.status),el('td','muted small',h.message));return tr;}));}
function renderSettings(){
 if(settingsShown)return;settingsShown=true;const s=S.settings,sc=s.schedule;
 $('s-shutdown').value=(s.shutdown_guests||[]).join(', ');$('s-backups').checked=!!s.require_backups;$('s-copy').checked=!!s.copy_local_disks;$('s-force').checked=!!s.force_reboot;$('s-notify').checked=!!s.notify;
 $('force').checked=!!s.force_reboot;$('s-enabled').checked=!!sc.enabled;
 $('s-day').replaceChildren(...DAYS.map((d,i)=>{const o=el('option','',d);o.value=i;o.selected=i===sc.weekday;return o;}));
 $('s-time').value=sc.time;$('s-window').value=sc.launch_minutes;$('s-nodes').value=(sc.nodes||[]).join(', ');}
function list(v){return v.split(/[\s,]+/).map(x=>x.trim()).filter(Boolean);}
$('s-save').addEventListener('click',()=>{
 const ids=list($('s-shutdown').value);if(ids.some(x=>!/^[0-9]+$/.test(x))){msg('VM IDs are numbers, for example 104, 110.',true);return;}
 send({action:'settings',settings:{shutdown_guests:ids.map(Number),require_backups:$('s-backups').checked,copy_local_disks:$('s-copy').checked,force_reboot:$('s-force').checked,notify:$('s-notify').checked,
  schedule:{enabled:$('s-enabled').checked,weekday:Number($('s-day').value),time:$('s-time').value.trim(),launch_minutes:Number($('s-window').value),nodes:list($('s-nodes').value)}}},'Settings saved.');});
async function load(){
 clearTimeout(timer);
 try{S=await api('state');renderPick();renderRun();renderState();renderSettings();}catch(e){msg(e.message,true);}
 timer=setTimeout(load,S&&S.state.status==='running'?4000:15000);}
load();
