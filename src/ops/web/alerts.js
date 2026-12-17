// HX RMM WARNINGS 1.0.0
// Settings → Warnings & thresholds: which conditions raise a warning or a critical alert, for every feature, and each
// VM's expected replication interval on Cluster & replication. The dashboard reads /api/alerts; Update Center (root)
// saves /updates/api/alerts. Read-only users see everything and change nothing (the servers refuse it anyway).
(()=>{'use strict';
const $=id=>document.getElementById(id);
const H={'X-HX-Update':'1'};
let cfg=null,cfgAt=0,ro=null,vmHosts=null,vmAt=0,dirty=false;
function el(tag,attrs,...kids){const n=document.createElement(tag);for(const [k,v] of Object.entries(attrs||{})){if(v===null||v===undefined||v===false)continue;if(k==='text')n.textContent=v;else if(k==='class')n.className=v;else if(k.startsWith('on'))n.addEventListener(k.slice(2),v);else n.setAttribute(k,v===true?'':v);}for(const c of kids.flat())if(c!==null&&c!==undefined&&c!==false)n.append(c);return n;}
const css=`#hx-alerts .hxa-group{margin:14px 0 4px;font-size:.78rem;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}
#hx-alerts table{width:100%;border-collapse:collapse}#hx-alerts td{padding:6px 8px;border-top:1px solid #ffffff12;vertical-align:middle}
#hx-alerts td small{display:block;color:var(--muted)}#hx-alerts select,#hx-alerts input[type=number]{min-width:7em}
#hx-alerts input[type=number]{width:7em}#hx-alerts .hxa-unit{margin-left:6px;color:var(--muted)}
#hx-alerts tr[data-changed] td:first-child{box-shadow:inset 3px 0 0 var(--accent,#3ba1ff)}
#hx-alerts .hxa-bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:12px}
#hx-alerts [data-state=warn]{color:var(--warning,#f0b429)}#hx-alerts [data-state=good]{color:var(--healthy,#3ecf8e)}
.hxa-vm{color:inherit;text-decoration:underline dotted;text-underline-offset:3px}.hxa-vm:hover{color:var(--accent,#3ba1ff)}
.hxa-exp{white-space:nowrap}.hxa-exp small{display:block;color:var(--muted);white-space:normal}
.hxa-edit{margin-left:6px;padding:1px 8px;font-size:.8rem;border-radius:6px;border:1px solid #ffffff2a;background:transparent;color:inherit;cursor:pointer}
.hxa-edit:hover{border-color:var(--accent,#3ba1ff)}
dialog.hxa-dlg{max-width:30rem;border:1px solid #ffffff2a;border-radius:12px;background:var(--panel,#0d1b28);color:inherit;padding:20px}
dialog.hxa-dlg::backdrop{background:#0009}dialog.hxa-dlg label{display:block;margin:10px 0 4px}
dialog.hxa-dlg select,dialog.hxa-dlg input{width:100%;box-sizing:border-box}dialog.hxa-dlg .hxa-bar{display:flex;gap:8px;justify-content:flex-end;margin-top:16px}
tr.hxa-target td{box-shadow:inset 0 0 0 2px var(--accent,#3ba1ff)}
html.hx-readonly .hxa-edit,html.hxa-ro .hxa-edit{display:none}`;
document.head.append(el('style',{text:css}));

// ------------------------------------------------------------------ data
async function load(force){
 if(cfg&&!force&&Date.now()-cfgAt<30000)return cfg;
 const r=await fetch('/api/alerts',{cache:'no-store',credentials:'same-origin'});
 if(!r.ok)throw Error('Could not read the warning settings');
 cfg=await r.json();cfgAt=Date.now();return cfg;}
async function save(change){
 const r=await fetch('/updates/api/alerts',{method:'POST',headers:{...H,'Content-Type':'application/json'},cache:'no-store',credentials:'same-origin',body:JSON.stringify(change)});
 const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'The change was refused');
 cfg=d;cfgAt=Date.now();return d;}
async function readOnly(){
 if(ro!==null)return ro;
 try{const r=await fetch('/auth/api/me',{cache:'no-store',credentials:'same-origin'});if(r.ok){ro=(await r.json()).read_only===true;}}catch{}
 document.documentElement.classList.toggle('hxa-ro',ro===true);return ro===true;}
window.addEventListener('hx-role',e=>{ro=!!e.detail?.readOnly;document.documentElement.classList.toggle('hxa-ro',ro);if(location.hash==='#settings')render();});

// ------------------------------------------------------------------ helpers shared with the dashboard
const rule=k=>cfg?.rules?.[k];
function span(sec){if(sec==null)return 'never';const h=sec/3600;if(h<1)return `${Math.round(sec/60)} min`;if(h<48)return `${+h.toFixed(1)} h`;const d=h/24;return d%1?`${+d.toFixed(1)} days`:`${d} days`;}
function vmHref(j){const vmid=String(j.vmid||'');const host=vmHosts&&vmHosts.get(vmid);
 if(host)return {href:`#device/${encodeURIComponent(host)}/agents`,title:`Open ${host}`};
 if(/^[1-9][0-9]{2,8}$/.test(vmid))return {href:`${location.pathname}?vm=${vmid}#agents`,title:`VM ${vmid} has no HyperX Agent: show it under Proxmox VMs without the agent`};
 return null;}
function vmCell(j){const t=vmHref(j);if(!t)return String(j.name||'—');return el('a',{class:'hxa-vm',href:t.href,title:t.title,'data-vmid':String(j.vmid),'data-name':String(j.name||''),text:String(j.name||'VM '+j.vmid)});}
// The VM list arrives after the table was drawn: point the links that are already there at the device pages.
function relink(){for(const a of document.querySelectorAll('#replication a.hxa-vm[data-vmid]')){const t=vmHref({vmid:a.dataset.vmid,name:a.dataset.name});if(t&&a.getAttribute('href')!==t.href){a.setAttribute('href',t.href);a.title=t.title;}}}
function expectedCell(j){
 const s=j.expected_source,sec=j.expected_seconds;
 const main=s==='vm'?(sec==null?'Never (age not monitored)':`Every ${span(sec)}`):s==='template'?`${span(sec)} (template)`:s==='default'?`${span(sec)} (default)`:'—';
 const n=el('span',{class:'hxa-exp'},main);
 if(/^[1-9][0-9]{2,8}$/.test(String(j.vmid||''))&&s)n.append(el('button',{type:'button',class:'hxa-edit','data-hx-change':'','data-hxa-vm':String(j.vmid),'data-hxa-name':String(j.name||''),title:'Set how often this VM is expected to replicate',text:'Change'}));
 if(j.note)n.append(el('small',{text:j.note}));
 return n;}
function level(k,fallback){const r=rule(k);if(!r)return fallback;return r.severity==='off'?'healthy':r.severity;}
function snapshotTone(t){const r=rule('snapshot.old');if(!r)return 'warn';if(r.severity==='off')return 'muted';if(typeof t!=='number')return 'warn';return (Date.now()/1000-t)>=r.value*86400?'warn':'muted';}
window.hxAlerts={vmCell,expectedCell,level,snapshotTone};

// ------------------------------------------------------------------ Cluster & replication: VM links and intervals
async function loadVmHosts(){
 if(Date.now()-vmAt<60000)return;vmAt=Date.now();
 try{const r=await fetch('/api/proxmox/vms',{cache:'no-store',credentials:'same-origin'});const d=r.ok?await r.json():null;
  const m=new Map();for(const [h,v] of Object.entries(d?.hosts||{}))if(v&&v.vmid&&v.match!=='not_a_vm')m.set(String(v.vmid),h);vmHosts=m;relink();}
 catch{/* links fall back to the VM list */}}
let dlg=null;
function intervalDialog(vmid,name){
 if(!dlg){dlg=el('dialog',{class:'hxa-dlg','aria-labelledby':'hxa-dlg-title'});document.body.append(dlg);}
 const own=cfg?.replication_vms?.[vmid];const def=rule('replication.stale');
 const opts=[['','Default for all VMs'+(def?` (${def.value} min)`:'')],['24','Every day'],['168','Every week'],['744','Every month (31 days)'],['2232','Every 3 months'],['custom','Another interval…'],['0','Never warn about its age (template or replicated by hand)']];
 const cur=own?(['24','168','744','2232','0'].includes(String(own.hours))?String(own.hours):'custom'):'';
 const sel=el('select',{id:'hxa-int'},...opts.map(([v,t])=>el('option',{value:v,text:t,selected:v===cur||null})));
 const hours=el('input',{type:'number',id:'hxa-hours',min:'1',max:'8784',step:'1',value:own&&cur==='custom'?String(own.hours):'48'});
 const hoursBox=el('div',{},el('label',{for:'hxa-hours',text:'Hours between replications'}),hours);hoursBox.hidden=cur!=='custom';
 sel.addEventListener('change',()=>{hoursBox.hidden=sel.value!=='custom';});
 const note=el('input',{type:'text',id:'hxa-note',maxlength:'80',placeholder:'For example: template, replicated monthly',value:own?.note||''});
 const msg=el('p',{role:'status'});
 const ok=el('button',{type:'button',class:'button',text:'Save'}),cancel=el('button',{type:'button',class:'button secondary',text:'Cancel',onclick:()=>dlg.close()});
 ok.addEventListener('click',async()=>{
  const v=sel.value;const h=v===''?null:v==='custom'?Number(hours.value):Number(v);
  if(v==='custom'&&!(Number.isInteger(h)&&h>=1&&h<=8784)){msg.textContent='Enter whole hours from 1 to 8784.';return;}
  ok.disabled=true;msg.textContent='Saving…';
  try{await save({vm:{vmid,hours:h,note:note.value.trim()}});msg.textContent='Saved. The Cluster & replication view uses it at the next collection (within a minute).';setTimeout(()=>dlg.open&&dlg.close(),1500);}
  catch(e){msg.textContent=e.message;}finally{ok.disabled=false;}});
 dlg.replaceChildren(el('h2',{id:'hxa-dlg-title',text:`Expected replication of ${name||'VM '+vmid}`}),
  el('p',{text:`How old the last successful replication of VM ${vmid} may get before HyperX RMM warns. A failed job always alerts.`}),
  el('label',{for:'hxa-int',text:'Replicates'}),sel,hoursBox,el('label',{for:'hxa-note',text:'Note (shown in the list)'}),note,msg,el('div',{class:'hxa-bar'},cancel,ok));
 dlg.showModal();}
document.addEventListener('click',async e=>{const b=e.target.closest('[data-hxa-vm]');if(!b)return;
 if(await readOnly())return;try{await load(true);}catch{}intervalDialog(b.dataset.hxaVm,b.dataset.hxaName);});
// A link from the replication list to a VM without the agent: mark its row in "Proxmox VMs without the HyperX Agent".
function markVm(){const vm=new URLSearchParams(location.search).get('vm');if(!vm||!/^#agents/.test(location.hash))return;
 const box=$('px-unmanaged');if(!box)return;for(const tr of box.querySelectorAll('tr')){const id=tr.querySelector('td .px-mono')?.textContent?.trim();
  if(id===vm&&!tr.classList.contains('hxa-target')){tr.classList.add('hxa-target');tr.scrollIntoView({block:'center'});}}}
new MutationObserver(()=>{if(/^#agents/.test(location.hash))markVm();}).observe(document.documentElement,{childList:true,subtree:true});

// ------------------------------------------------------------------ Settings → Warnings & thresholds
function pane(){let p=$('hx-alerts');if(p)return p;const page=$('settings');if(!page)return null;
 p=el('div',{class:'panel hx-content-panel',id:'hx-alerts'});const first=page.querySelector('.panel');if(first)first.after(p);else page.append(p);return p;}
const SEV={critical:'Critical',warning:'Warning',off:'Don’t warn'};
async function render(){
 const p=pane();if(!p)return;if(dirty&&p.contains(document.activeElement))return;
 let d;try{d=await load(true);}catch(e){p.replaceChildren(el('h2',{text:'Warnings & thresholds'}),el('p',{'data-state':'warn',text:e.message}));return;}
 const view=await readOnly();dirty=false;
 const head=[el('h2',{text:'Warnings & thresholds'}),el('p',{text:'Choose what raises a warning or a critical alert in every part of HyperX RMM, and at which threshold. “Don’t warn” still shows the condition, but it counts as healthy: no warning, no Sentinel incident and no notification. Notifications use the same critical and warning levels. Changes apply at the next collection (certificates and backups within 5 minutes).'})];
 if(view)head.push(el('p',{'data-state':'warn',text:'Read-only access: you can see these settings but not change them.'}));
 const rows=[];let group='';
 for(const c of d.catalog){
  if(c.group!==group){group=c.group;rows.push(el('tr',{},el('td',{colspan:'3'},el('div',{class:'hxa-group',text:group}))));}
  const r=d.rules[c.key]||{};const def=`Default: ${SEV[c.default]}${c.unit?`, ${c.default_value} ${c.unit}`:''}`;
  const sel=el('select',{'data-key':c.key,'data-f':'severity','aria-label':c.label+': raises',disabled:view||null},...d.severities.map(s=>el('option',{value:s,text:SEV[s]||s,selected:r.severity===s||null})));
  const num=c.unit?el('span',{},el('input',{type:'number','data-key':c.key,'data-f':'value',min:String(c.min),max:String(c.max),step:'1',value:String(r.value),'aria-label':c.label+' ('+c.unit+')',readonly:view||null}),el('span',{class:'hxa-unit',text:c.unit})):el('span',{class:'hxa-unit',text:'—'});
  const changed=r.severity!==c.default||(c.unit&&r.value!==c.default_value);
  rows.push(el('tr',{'data-changed':changed||null},el('td',{},c.label,el('small',{text:[c.help,def].filter(Boolean).join(' · ')})),el('td',{},num),el('td',{},sel)));}
 const table=el('table',{},el('tbody',{},...rows));
 const status=el('span',{id:'hxa-status',role:'status'});
 const saveB=el('button',{type:'button',class:'button','data-hx-change':'',text:'Save warning settings',disabled:view||null});
 const resetB=el('button',{type:'button',class:'button secondary','data-hx-change':'',text:'Restore defaults',disabled:view||null});
 saveB.addEventListener('click',async()=>{const ch={},sm={};for(const i of p.querySelectorAll('[data-key]')){const k=i.dataset.key;ch[k]=ch[k]||{};ch[k][i.dataset.f]=i.dataset.f==='value'?Number(i.value):i.value;}
  for(const i of p.querySelectorAll('[data-smart]'))sm[i.dataset.smart]=i.tagName==='SELECT'?i.value:Number(i.value);
  saveB.disabled=true;status.dataset.state='';status.textContent='Saving…';
  try{await save({rules:ch,smart:sm});dirty=false;await render();const s=$('hxa-status');if(s){s.dataset.state='good';s.textContent='Saved. HyperX RMM uses these settings from the next collection.';}}
  catch(e){status.dataset.state='warn';status.textContent=e.message;saveB.disabled=false;}});
 resetB.addEventListener('click',async()=>{resetB.disabled=true;try{await save({reset:true});dirty=false;await render();const s=$('hxa-status');if(s){s.dataset.state='good';s.textContent='Every warning and the smart alerting settings are back to their defaults. VM replication intervals are kept.';}}catch(e){status.dataset.state='warn';status.textContent=e.message;resetB.disabled=false;}});
 // HX SMART ALERTING 1.0: how learned baselines judge "unusual" and how incidents are grouped (hxbaselines, hxcorrelate).
 const CHOICE={low:'Low (fewer alerts)',normal:'Normal',high:'High (more alerts)',on:'On',off:'Off'};
 const smart=el('table',{},el('tbody',{},...(d.smart_catalog||[]).map(c=>{const v=(d.smart||{})[c.key]??c.default;
  const input=c.choices?el('select',{'data-smart':c.key,'aria-label':c.label,disabled:view||null},...c.choices.map(x=>el('option',{value:x,text:CHOICE[x]||x,selected:v===x||null}))):
   el('input',{type:'number','data-smart':c.key,min:String(c.min),max:String(c.max),step:'1',value:String(v),'aria-label':c.label,readonly:view||null});
  return el('tr',{'data-changed':v!==c.default||null},el('td',{},c.label,el('small',{text:`Default: ${CHOICE[c.default]||c.default}`})),el('td',{colspan:'2'},input));})));
 const smartBox=[el('div',{class:'hxa-group',text:'Smart alerting'}),el('p',{text:'Learned baselines compare each device with its own normal for the hour of the day (rules under Learned baselines above). Flapping incidents, agents that go offline together and incidents of an offline device are grouped into one notice. Acknowledged incidents send no further notices until they resolve.'}),smart];
 for(const t of [table,smart])t.addEventListener('input',()=>{dirty=true;status.dataset.state='';status.textContent='Unsaved changes';});
 // Each VM's own expected replication interval (set on Cluster & replication).
 const vms=Object.entries(d.replication_vms||{}).sort((a,b)=>Number(a[0])-Number(b[0]));
 const vmBox=[el('div',{class:'hxa-group',text:'VM replication intervals'}),
  el('p',{text:vms.length?'VMs with their own expected replication interval. Change or add one with the Change button next to the VM on Cluster & replication.':'No VM has its own interval yet. Set one with the Change button next to a VM on Cluster & replication, for example for a template or a VM that is replicated monthly.'})];
 if(vms.length)vmBox.push(el('table',{},el('tbody',{},...vms.map(([id,v])=>el('tr',{},el('td',{text:`VM ${id}`}),el('td',{text:v.hours?`Every ${span(v.hours*3600)}`:'Never (age not monitored)'}),el('td',{text:v.note||''}),
  el('td',{},el('button',{type:'button',class:'button secondary','data-hx-change':'',text:'Use default',disabled:view||null,onclick:async ev=>{ev.target.disabled=true;try{await save({vm:{vmid:id,hours:null}});await render();}catch(e){status.dataset.state='warn';status.textContent=e.message;ev.target.disabled=false;}}})))))));
 p.replaceChildren(...head,table,...smartBox,el('div',{class:'hxa-bar'},saveB,resetB,status),...vmBox);}
async function route(){
 if(location.hash==='#settings')render();
 if(location.hash==='#compute'||location.hash.startsWith('#compute')){loadVmHosts();try{await load();}catch{}}
 if(/^#agents/.test(location.hash))markVm();}
window.addEventListener('hashchange',route);route();
// The overview and the device list use the levels for agent versions and snapshot badges: have them early.
load().catch(()=>{});readOnly();
})();
