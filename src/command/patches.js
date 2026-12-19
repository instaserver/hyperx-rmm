'use strict';
// HX PATCH CENTER 1.7.0 — browser console. All data is rendered as text; no inline script or style (CSP).
const $=id=>document.getElementById(id);
const el=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=String(text);return e;};
const DAYS=['Mon','Tue','Wed','Thu','Fri','Sat','Sun'];
let S=null,busy=false,tab='hosts';const selHosts=new Set(),selUpdates=new Set(),open=new Set(),openRuns=new Set(),dirty=new Set();
function msg(text,bad){const m=$('message');m.textContent=text||'';m.classList.toggle('bad',!!bad);}
async function api(path,body){
 const opt={credentials:'same-origin',cache:'no-store',headers:{'X-HX-Patch':'1'}};
 if(body!==undefined){opt.method='POST';opt.headers['Content-Type']='application/json';opt.body=JSON.stringify(body);}
 const r=await fetch('api/'+path,opt);let d={};try{d=await r.json();}catch(e){}
 if(r.status===401||r.status===403)throw Error(d.error||'HyperX RMM sign-in and the administrator workstation are required.');
 if(!r.ok)throw Error(d.error||('Request failed (HTTP '+r.status+')'));return d;}
async function act(path,body,done){if(busy)return;busy=true;document.body.classList.add('busy');
 try{const d=await api(path,body);msg(done?done(d):'Saved.');await load();}catch(e){msg(e.message,true);}finally{busy=false;document.body.classList.remove('busy');}}
const when=t=>t?new Date(t*1000).toLocaleString([], {month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}):'—';
function ago(t){if(!t)return 'never';const s=Math.max(0,S.now-t);if(s<90)return 'just now';if(s<5400)return Math.round(s/60)+' min ago';if(s<172800)return Math.round(s/3600)+' h ago';return Math.round(s/86400)+' d ago';}
const mb=v=>v>=1024?(v/1024).toFixed(1)+' GB':v>0?Math.round(v)+' MB':'—';
const STATE={queued:'Queued',snapshot:'Taking snapshot',stopping_services:'Before-restart steps',starting_services:'After-restart steps',sending:'Sending to agent',installing:'Installing',rebooting:'Restarting',succeeded:'Succeeded',partial:'Partly failed',failed:'Failed',interrupted:'Interrupted',timed_out:'Timed out',canceled:'Canceled',expired:'Expired',skipped:'Skipped'};
const LEVEL={succeeded:'ok',partial:'warn',failed:'bad',interrupted:'bad',timed_out:'bad',canceled:'',expired:'warn',skipped:''};
const ACTIVE=['queued','snapshot','stopping_services','sending','installing','rebooting','starting_services'];
function tag(text,level){return el('span','tag'+(level?' '+level:''),text);}
function cell(tr,content,cls){const td=el('td',cls||'');if(content instanceof Node)td.append(content);else td.textContent=content??'—';tr.append(td);return td;}
function ringOf(name){return S.rings.find(r=>r.name===name);}

function kpis(){
 const hs=S.hosts,managed=hs.filter(h=>h.ring),inv=hs.filter(h=>h.inventory);
 const needing=inv.filter(h=>h.inventory.updates.length).length,sec=inv.reduce((n,h)=>n+h.inventory.security,0);
 const restart=hs.filter(h=>h.inventory?.reboot_pending||h.legacy?.reboot).length,review=S.updates.filter(u=>u.approval==='unreviewed').length;
 const active=S.runs.filter(r=>ACTIVE.includes(r.state)).length;
 const k=[['Managed hosts',managed.length+' / '+hs.length,'in a ring / agents'],['Need updates',needing,'hosts with pending updates',needing?'warn':'ok'],['Security & critical',sec,'pending across hosts',sec?'bad':'ok'],['Restart required',restart,'hosts',restart?'warn':'ok'],['Awaiting review',review,'updates not yet approved',review?'warn':''],['In progress',active,'install or restart runs','']];
 $('kpis').replaceChildren(...k.map(([l,v,d,lv])=>{const c=el('div','kpi'+(lv?' '+lv:''));c.append(el('div','label',l),el('div','value',v),el('div','detail',d));return c;}));
 $('count-review').textContent=review||'';$('count-active').textContent=active||'';}

function chips(){
 const c=$('chip-command');c.textContent=S.available?'Command ready':'Commands off · turn on in Command Center';c.className='chip'+(S.available?' ok':'');
 const sc=$('chip-scheduler'),age=S.now-(S.scheduler.at||0);sc.textContent=S.paused?'Patching paused':S.scheduler.error?'Scheduler error: '+S.scheduler.error:age<120?'Scheduler running':'Scheduler starting';sc.className='chip '+(S.paused||S.scheduler.error?'warn':'ok');
 const sn=$('chip-snapshot');sn.textContent=S.snapshot_hook?'Pre-patch snapshots on':'No snapshot hook';sn.className='chip '+(S.snapshot_hook?'ok':'');sn.title=S.snapshot_hook?'Proxmox VMs get a snapshot before each install.':'Installs start without a VM snapshot. The Proxmox integration adds this.';
 $('pause').textContent=S.paused?'Resume patching':'Pause patching';}

function hostStatus(h){
 if(h.lifecycle)return tag('Proxmox VE node','');
 if(h.active)return tag(STATE[h.active.state]||h.active.state,'info');
 if(h.error)return tag(h.error,'warn');
 if(!h.capable)return tag(h.version?'Agent '+h.version+': summary only (needs '+(h.needs||'1.0.0')+')':'Not reporting','');
 if(!h.ready)return tag('Agent offline','warn');
 if(h.inventory?.disabled)return tag('Patching disabled on endpoint','warn');
 if(h.last)return tag('Last run: '+(STATE[h.last.state]||h.last.state)+(h.last.reboot_needed?' · restart required':''),LEVEL[h.last.state]);
 return tag('Ready','ok');}
function hostRow(h){
 const tr=el('tr'),inv=h.inventory,cb=el('input');cb.type='checkbox';cb.checked=selHosts.has(h.name);cb.setAttribute('aria-label','Select '+h.name);
 cb.addEventListener('change',()=>{cb.checked?selHosts.add(h.name):selHosts.delete(h.name);selCounts();});cell(tr,cb,'check');
 const name=el('button','link',h.name);name.type='button';name.setAttribute('aria-expanded',String(open.has(h.name)));name.addEventListener('click',()=>{open.has(h.name)?open.delete(h.name):open.add(h.name);renderHosts();});cell(tr,name);
 cell(tr,h.ring?h.ring+(h.ring_source==='policy'?' (policy)':''):'Not managed',h.ring?'':'muted');/*HX POLICIES 1.0: a ring chosen by the device's policy*/cell(tr,(h.kind==='linux'?'Linux ':h.kind==='windows'?'Windows ':h.kind==='macos'?'macOS ':'')+(h.version||'—')+(h.online?'':' · offline'),h.capable?'':'muted');
 if(inv){const p=el('span','',inv.updates.length+(inv.truncated?'+':''));if(inv.security)p.append(' ',tag(inv.security+' security','bad'));cell(tr,p);cell(tr,inv.approved+(h.ring?' · '+inv.ready_now+' due':''));}
 else if(h.legacy){cell(tr,h.legacy.ok?String(h.legacy.pending):'scan failed');cell(tr,'—','muted');}else{cell(tr,'—','muted');cell(tr,'—','muted');}
 const rb=inv?inv.reboot_pending:h.legacy?.reboot;cell(tr,rb===true?tag('Required','warn'):rb===false?'No':'—');
 cell(tr,inv?ago(inv.scanned):h.legacy?ago(h.legacy.sampled):'—');cell(tr,hostStatus(h));
 const b=el('button','secondary small','Restart…');b.type='button';b.disabled=!h.capable||!!h.active||!!h.lifecycle;b.addEventListener('click',()=>rebootDialog(h.name));cell(tr,b);
 return tr;}
function hostDetail(h){
 const tr=el('tr','detail'),td=el('td');td.colSpan=10;tr.append(td);const inv=h.inventory;
 if(inv){
  if(inv.apps&&(Object.keys(inv.apps.sources||{}).length||inv.apps.error))td.append(el('p','muted small','Third-party applications: '+(Object.entries(inv.apps.sources||{}).map(([k,v])=>(SRC[k]||k)+(v?'':' (not read)')).join(', ')||'none found')+(inv.apps.scanned?' · checked '+ago(inv.apps.scanned):'')+(inv.apps.error?' · '+inv.apps.error:'')));
  const meta=el('p','muted small',`Scanned ${when(inv.scanned)} · fetched ${ago(inv.fetched)} · ${inv.total} pending reported${inv.truncated?' (the 60 most important are listed)':''}`+(inv.error?' · last scan error: '+inv.error:'')+(inv.boot_epoch?' · last boot '+when(inv.boot_epoch):''));td.append(meta);
  if(inv.updates.length){const t=el('table','grid inner'),tb=el('tbody');t.append(tb);for(const id of inv.updates){const u=S.updates.find(x=>x.id===id);if(!u)continue;const r=el('tr');cell(r,u.kb||'—');cell(r,u.title);cell(r,u.classification);cell(r,approvalTag(u));cell(r,eligibility(u,ringOf(h.ring)));tb.append(r);}td.append(t);}else td.append(el('p','','No pending updates.'));
 }else if(h.legacy){td.append(el('p','muted small',`Summary scan from agent ${h.version||'?'} (${ago(h.legacy.sampled)}). Update the agent for approvals and installs.`));const ul=el('ul');for(const t of h.legacy.items||[])ul.append(el('li','',t));td.append(ul);}
 else td.append(el('p','muted small',h.capable?'Waiting for the first detailed scan (requested automatically).':'No scan data.'));
 const last=S.runs.find(r=>r.host===h.name);if(last)td.append(el('p','small','Latest run: '+(STATE[last.state]||last.state)+' · '+when(last.created)+' · '+runDetail(last)));
 return tr;}
function renderHosts(){
 const q=$('host-search').value.trim().toUpperCase(),rf=$('host-ring-filter').value;const tb=$('hosts-table').tBodies[0],rows=[];
 for(const h of S.hosts){if(q&&!h.name.includes(q))continue;if(rf==='__none'&&h.ring)continue;if(rf&&rf!=='__none'&&h.ring!==rf)continue;if(!hxHostMatch(h))continue;/*HX OPS LINKS 1.0.0*/rows.push(hostRow(h));if(open.has(h.name))rows.push(hostDetail(h));}
 if(!rows.length){const tr=el('tr');const td=cell(tr,S.hosts.length?'No hosts match the filter.':'No agents reported yet.','muted');td.colSpan=10;rows.push(tr);}
 tb.replaceChildren(...rows);selCounts();}

const SRC={winget:'winget',flatpak:'Flatpak',snap:'Snap'};
function approvalTag(u){return u.approval==='approved'?tag('Approved','ok'):u.approval==='declined'?tag('Declined',''):tag('Needs review','warn');}
function eligibility(u,ring){
 if(u.approval!=='approved')return '—';if(!ring)return 'Install now only';
 const at=u.approved_at+ring.delay_days*86400;return at<=S.now?'Due in '+ring.name:ring.name+' from '+when(at);}
function renderUpdates(){
 const q=$('update-search').value.trim().toLowerCase(),cf=$('update-class').value,af=$('update-state').value,tb=$('updates-table').tBodies[0],rows=[];
 for(const u of S.updates){
  if(q&&!(u.kb.toLowerCase().includes(q)||u.title.toLowerCase().includes(q)||(u.source||'').includes(q)))continue;if(cf&&u.classification!==cf)continue;if(af&&u.approval!==af)continue;
  const tr=el('tr'),cb=el('input');cb.type='checkbox';cb.checked=selUpdates.has(u.id);cb.setAttribute('aria-label','Select '+(u.kb||u.title));
  cb.addEventListener('change',()=>{cb.checked?selUpdates.add(u.id):selUpdates.delete(u.id);selCounts();});cell(tr,cb,'check');
  cell(tr,u.kb||(u.source?SRC[u.source]||u.source:'—'));const t=cell(tr,u.title,'title');t.title=u.title+(u.published?' · published '+when(u.published):'');
  const cl=cell(tr,u.classification);const ap=u.app_key&&S.app_catalog.apps.find(a=>a.key===u.app_key);if(ap&&ap.mode!=='manual')cl.append(' ',tag(ap.mode==='auto'?'Automatic':'Kept',ap.mode==='auto'?'info':''));cell(tr,u.severity||'—');cell(tr,mb(u.size));const hc=cell(tr,String(u.hosts.length));hc.title=u.hosts.join(', ');
  const a=cell(tr,approvalTag(u));if(u.approved_by)a.title=u.approval+' by '+u.approved_by+' · '+when(u.approved_at);
  cell(tr,u.approval==='approved'?S.rings.filter(r=>r.hosts.some(x=>u.hosts.includes(x))).map(r=>eligibility(u,r)).join(' · ')||'No ringed host':'—','small');
  rows.push(tr);}
 if(!rows.length){const tr=el('tr');const td=cell(tr,S.updates.length?'No updates match the filter.':'No pending updates reported by 1.7.0 agents.','muted');td.colSpan=9;rows.push(tr);}
 tb.replaceChildren(...rows);selCounts();
 if(!document.querySelector('#auto-classes input:focus')&&!dirty.has('auto')){$('auto-classes').replaceChildren(...S.classes.filter(c=>!(S.manual||['Upgrades']).includes(c)).map(c=>{const l=el('label','check-label'),i=el('input');i.type='checkbox';i.value=c;i.checked=S.auto_approve.includes(c);i.addEventListener('change',()=>dirty.add('auto'));l.append(i,' '+c);return l;}));}}

function ringCard(r,isNew){
 const f=el('form','ring'),key=isNew?'__new':r.name;f.dataset.ring=key;
 const head=el('div','row');const name=el('input');name.value=r.name;name.maxLength=32;name.setAttribute('aria-label','Ring name');name.className='ring-name';
 const st=r.schedule?(r.window_open?tag('Window open now','ok'):tag('Next: '+when(r.next_window),'info')):tag('Schedule off','');head.append(name,st);f.append(head);
 const grid=el('div','ring-grid');
 const field=(label,input)=>{const l=el('label','',label);l.append(input);grid.append(l);return input;};
 const num=(v,min,max)=>{const i=el('input');i.type='number';i.min=min;i.max=max;i.value=v;return i;};
 const sched=el('input');sched.type='checkbox';sched.checked=r.schedule;const sl=el('label','check-label');sl.append(sched,' Install automatically in the window');grid.append(sl);
 const days=el('div','days');for(let d=0;d<7;d++){const l=el('label','day'),i=el('input');i.type='checkbox';i.value=d;i.checked=r.days.includes(d);l.append(i,DAYS[d]);days.append(l);}
 const dl=el('div','field');dl.append(el('span','',`Days (${S.tz})`),days);grid.append(dl);
 const start=field('Start',el('input'));start.type='time';start.value=r.start;
 const hours=field('Window (hours)',num(r.hours,1,12));const delay=field('Delay after approval (days)',num(r.delay_days,0,60));
 const par=field('Hosts at a time',num(r.parallel,1,50));const pos=field('Order',num(r.position,1,99));
 const reboot=field('Restart',el('select'));for(const [v,t] of [['if_required','Restart if the host needs it'],['never','Never (report "restart required")']]){const o=el('option','',t);o.value=v;reboot.append(o);}reboot.value=r.reboot;
 f.append(grid);
 f.append(el('p','muted small',isNew?'':(r.hosts.length?r.hosts.length+' host(s): '+r.hosts.join(', '):'No hosts yet: select hosts on the Hosts tab and use "Set ring".')));
 const row=el('div','row end');const save=el('button','',isNew?'Add ring':'Save');save.type='submit';row.append(save);
 if(!isNew){const del=el('button','secondary','Delete');del.type='button';del.disabled=r.hosts.length>0;del.title=r.hosts.length?'Move its hosts first':'';del.addEventListener('click',()=>{if(confirm('Delete ring '+r.name+'?'))act('ring_delete',{name:r.name},()=>'Ring deleted.').then(()=>{dirty.delete(key);renderRings(true);});});row.prepend(del);}
 else{const cancel=el('button','secondary','Cancel');cancel.type='button';cancel.addEventListener('click',()=>{dirty.delete(key);renderRings(true);});row.prepend(cancel);}
 f.append(row);f.addEventListener('input',()=>dirty.add(key));f.addEventListener('change',()=>dirty.add(key));
 f.addEventListener('submit',e=>{e.preventDefault();const ring={name:name.value.trim(),position:+pos.value,delay_days:+delay.value,schedule:sched.checked,days:[...days.querySelectorAll('input:checked')].map(i=>+i.value),start:start.value,hours:+hours.value,reboot:reboot.value,parallel:+par.value};
  act('ring',isNew?{ring}:{ring,old_name:r.name},()=>'Ring '+ring.name+' saved.').then(()=>{if(!$('message').classList.contains('bad')){dirty.delete(key);renderRings(true);}});});
 return f;}
let addingRing=false;
function renderRings(force){
 if(!force&&(dirty.size&&[...dirty].some(k=>k!=='auto')||document.activeElement?.closest?.('#rings')))return;
 const cards=S.rings.map(r=>ringCard(r,false));if(addingRing&&dirty.has('__new')||addingRing)cards.push(ringCard({name:'',position:S.rings.length+1,delay_days:1,schedule:false,days:[],start:'22:00',hours:4,reboot:'if_required',parallel:5,hosts:[]},true));
 $('rings').replaceChildren(...cards);$('ring-add').hidden=addingRing||S.rings.length>=8;}

function runDetail(r){
 if(r.kind==='reboot')return r.error||(r.state==='succeeded'?'Restarted and reported back':r.state==='rebooting'?'Waiting for the host to come back':'Restart');
 const last=r.status?.last;if(last&&last.results?.length){const n=s=>last.results.filter(x=>s.includes(x.result)).length;const ok=n(['succeeded','succeeded_with_errors']),bad=last.results.length-ok-n(['not_applicable','pending']);
  return (last.phase&&last.phase!=='done'?'Phase: '+last.phase+' · ':'')+ok+' installed'+(bad?' · '+bad+' failed':'')+(r.reboot_needed?' · restart required':'')+(r.error?' · '+r.error:'');}
 return (r.snapshot?'Snapshot: '+r.snapshot+' · ':'')+(r.error||(r.state==='queued'?'Waiting for the host and a free slot':''))+(r.reboot_needed?' restart required':'');}
function renderActivity(){
 const tb=$('runs-table').tBodies[0],rows=[];
 for(const r of S.runs){if(!hxRunMatch(r))continue;/*HX OPS LINKS 1.0.0*/
  const tr=el('tr');cell(tr,when(r.created));cell(tr,r.host);cell(tr,(r.kind==='reboot'?'Restart':'Install')+' · '+r.trigger);cell(tr,r.ring||'—');
  const ub=el('button','link',String(r.updates.length));ub.type='button';ub.disabled=!r.updates.length;ub.addEventListener('click',()=>{openRuns.has(r.id)?openRuns.delete(r.id):openRuns.add(r.id);renderActivity();});cell(tr,ub);
  cell(tr,tag(STATE[r.state]||r.state,LEVEL[r.state]??'info'));cell(tr,runDetail(r),'small');
  const c=el('button','secondary small','Cancel');c.type='button';c.hidden=!['queued','sending'].includes(r.state);c.addEventListener('click',()=>act('cancel',{run:r.id},()=>'Run canceled.'));cell(tr,c);rows.push(tr);
  if(openRuns.has(r.id)){const d=el('tr','detail'),td=el('td');td.colSpan=8;d.append(td);const res=new Map((r.status?.last?.results||[]).map(x=>[x.id,x]));const t=el('table','grid inner'),b=el('tbody');t.append(b);
   for(const id of r.updates){const x=res.get(id),u=S.catalog[id]||{};const rr=el('tr');cell(rr,x?.kb||u.kb||'—');cell(rr,x?.title||u.title||id);cell(rr,x?tag(x.result.replace(/_/g,' '),x.result.startsWith('succeeded')?'ok':x.result==='pending'||x.result==='not_applicable'?'':'bad'):'—');cell(rr,x&&x.hresult?'0x'+(x.hresult>>>0).toString(16).toUpperCase():'');b.append(rr);}
   td.append(t);rows.push(d);}}
 if(!rows.length){const tr=el('tr');const td=cell(tr,'No deployments yet.','muted');td.colSpan=8;rows.push(tr);}
 tb.replaceChildren(...rows);
 $('events').replaceChildren(...S.events.map(e=>{const li=el('li');li.append(el('time','',when(e.at)),el('b','',e.actor),el('span','',(e.host?e.host+': ':'')+e.message));return li;}));}

function selCounts(){
 for(const h of [...selHosts])if(!S.hosts.some(x=>x.name===h))selHosts.delete(h);for(const u of [...selUpdates])if(!S.updates.some(x=>x.id===u))selUpdates.delete(u);
 $('host-selected').textContent=selHosts.size+' selected';$('update-selected').textContent=selUpdates.size+' selected';
 for(const id of ['assign','scan','install'])$(id).disabled=!selHosts.size;for(const id of ['approve','decline','reset'])$(id).disabled=!selUpdates.size;}
function options(sel,list,keep){const v=sel.options.length?sel.value:null;sel.replaceChildren(...list.map(([value,text])=>{const o=el('option','',text);o.value=value;return o;}));if(keep&&[...sel.options].some(o=>o.value===v))sel.value=v;}
function render(){
 kpis();chips();
 options($('host-ring-filter'),[['','All rings'],...S.rings.map(r=>[r.name,r.name]),['__none','Not managed']],true);
 options($('assign-ring'),[...S.rings.map(r=>[r.name,r.name]),['','Not managed']],true);
 options($('update-class'),[['','All classifications'],...[...new Set(S.updates.map(u=>u.classification))].map(c=>[c,c])],true);
 renderHosts();renderUpdates();renderCatalog();renderRings(false);renderActivity();}
// HX BULK ACTIONS 1.1: devices selected on Devices › All devices arrive here selected, for Scan now or Install approved.
function handoff(){let d=null;try{d=JSON.parse(sessionStorage.getItem('hx-bulk-patch')||'null');sessionStorage.removeItem('hx-bulk-patch');}catch{}
 if(!d||!Array.isArray(d.hosts)||!(Date.now()-d.at<600000))return;
 const want=new Set(d.hosts.filter(n=>typeof n==='string').slice(0,500));selHosts.clear();
 for(const h of S.hosts)if(want.has(h.name))selHosts.add(h.name);
 renderHosts();msg(`${selHosts.size} of ${want.size} device${want.size===1?'':'s'} from All devices selected`+(selHosts.size<want.size?' (the others are not in Patch management)':'')+'. Use Scan now or Install approved.');}
async function load(){try{S=await api('state');render();handoff();}catch(e){msg(e.message,true);}}

function rebootDialog(host){$('reboot-host').textContent=host;$('reboot-dialog').dataset.host=host;$('reboot-dialog').showModal();$('reboot-go').focus();}
for(const b of document.querySelectorAll('[data-close]'))b.addEventListener('click',()=>b.closest('dialog').close());
$('reboot-go').addEventListener('click',()=>{const h=$('reboot-dialog').dataset.host;$('reboot-dialog').close();act('reboot',{host:h,confirm:true},()=>'Restart of '+h+' queued.');});
$('install').addEventListener('click',()=>{const hs=[...selHosts].map(n=>S.hosts.find(h=>h.name===n)).filter(Boolean);
 const n=hs.reduce((a,h)=>a+(h.inventory?.approved||0),0);$('install-summary').textContent=`${hs.length} host(s): ${hs.map(h=>h.name+' ('+(h.inventory?.approved??0)+' approved)').join(', ')}. ${n} approved update installation(s) in total.`;$('install-dialog').showModal();});
$('install-go').addEventListener('click',()=>{$('install-dialog').close();act('install',{hosts:[...selHosts],reboot:$('install-reboot').value,confirm:true},d=>`${d.runs.length} install run(s) queued.`+(d.skipped.length?' Skipped: '+d.skipped.join('; '):''));});
$('scan').addEventListener('click',()=>act('scan',{hosts:[...selHosts]},()=>'Scan requested. Results usually arrive within 10–20 minutes.'));
$('assign').addEventListener('click',()=>{const r=$('assign-ring').value;act('assign',{hosts:[...selHosts],ring:r},()=>(r?'Moved to '+r:'Removed from patch rings')+'.');});
for(const [id,st] of [['approve','approved'],['decline','declined'],['reset','unreviewed']])$(id).addEventListener('click',()=>act('approve',{ids:[...selUpdates],state:st},()=>selUpdates.size+' update(s) '+(st==='unreviewed'?'reset':st)+'.').then(()=>{if(!$('message').classList.contains('bad'))selUpdates.clear();selCounts();renderUpdates();}));
$('auto-save').addEventListener('click',()=>act('settings',{auto_approve:[...document.querySelectorAll('#auto-classes input:checked')].map(i=>i.value)},()=>'Auto-approval saved.').then(()=>{dirty.delete('auto');renderUpdates();}));
$('pause').addEventListener('click',()=>{const p=!S.paused;if(p||confirm('Resume patching? Scheduled rings start installing in their next window.'))act('settings',{paused:p},()=>p?'Patching paused: no new installs or restarts start. Runs already on a host finish.':'Patching resumed.');});
$('ring-add').addEventListener('click',()=>{addingRing=true;dirty.add('__new');renderRings(true);});
$('hosts-all').addEventListener('change',e=>{for(const h of S.hosts)e.target.checked?selHosts.add(h.name):selHosts.delete(h.name);renderHosts();});
$('updates-all').addEventListener('change',e=>{const vis=[...$('updates-table').tBodies[0].querySelectorAll('input[type=checkbox]')];for(const i of vis){i.checked=e.target.checked;i.dispatchEvent(new Event('change'));}});
for(const id of ['host-search','host-ring-filter'])$(id).addEventListener('input',renderHosts);
for(const id of ['update-search','update-class','update-state'])$(id).addEventListener('input',renderUpdates);
for(const b of document.querySelectorAll('[role=tab]'))b.addEventListener('click',()=>{tab=b.dataset.tab;for(const x of document.querySelectorAll('[role=tab]'))x.setAttribute('aria-selected',String(x===b));for(const s of document.querySelectorAll('[data-view]'))s.hidden=s.dataset.view!==tab;});
const _rr=renderRings;renderRings=function(force){if(force&&!dirty.has('__new'))addingRing=false;_rr(force);};
load();setInterval(()=>{if(!document.hidden&&!document.querySelector('dialog[open]'))load();},10000);
/*HX OPS LINKS 1.0.0 BEGIN*/
// HX OPS LINKS 1.0.0 — the summary cards open the matching filtered list. The view and its filter live in the address
// (#view=hosts&host=needs); inside Ops they are mirrored to the Ops address (/?view=hosts&host=needs#patches), so both can
// be bookmarked. Presentation only: no request or action changes.
let hxHost='',hxRun='',hxPending=null,hxQuiet=false;
const HX_HOST={needs:['Hosts that need updates',h=>(h.inventory?h.inventory.updates.length:h.legacy?.ok?h.legacy.pending:0)>0],
 security:['Hosts with security or critical updates',h=>(h.inventory?.security||0)>0],
 restart:['Hosts that need a restart',h=>!!(h.inventory?h.inventory.reboot_pending:h.legacy?.reboot)]};
const HX_ACTIVE=['queued','snapshot','sending','installing','rebooting'];
function hxHostMatch(h){const f=HX_HOST[hxHost];return !f||f[1](h);}
function hxRunMatch(r){return hxRun!=='active'||HX_ACTIVE.includes(r.state);}
function hxQuery(){const q=new URLSearchParams();if(tab!=='hosts')q.set('view',tab);if(hxHost)q.set('host',hxHost);
 const rf=$('host-ring-filter').value||hxPending?.ring;if(rf)q.set('ring',rf);const ap=$('update-state').value;if(ap)q.set('approval',ap);if(hxRun)q.set('run',hxRun);return q;}
function hxSave(){const q=hxQuery().toString();history.replaceState(null,'',location.pathname+location.search+(q?'#'+q:''));
 try{const p=window.parent;if(p!==window&&p.location.hash==='#patches')p.history.replaceState({hxPage:'patches'},'',p.location.pathname+(q?'?'+q:'')+'#patches');}catch(e){}
 hxBar();}
function hxTab(v){const b=document.querySelector(`[role=tab][data-tab="${CSS.escape(v)}"]`);if(b&&b.getAttribute('aria-selected')!=='true'){hxQuiet=true;try{b.click();}finally{hxQuiet=false;}}}
function hxLoad(){
 const q=new URLSearchParams(location.hash.slice(1));
 hxHost=HX_HOST[q.get('host')]?q.get('host'):'';
 const hq=q.get('host')||'';if(hq&&!HX_HOST[hq]&&/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/.test(hq)){$('host-search').value=hq;}hxRun=q.get('run')==='active'?'active':'';
 hxTab(['hosts','updates','rings','actions','activity'].includes(q.get('view'))?q.get('view'):'hosts');
 const ap=q.get('approval')||'';if([...$('update-state').options].some(o=>o.value===ap))$('update-state').value=ap;
 hxPending={ring:q.get('ring')||''};if(S)hxSelects();hxBar();}
function hxSelects(){if(!hxPending)return;const s=$('host-ring-filter'),r=hxPending.ring;if(!r||[...s.options].some(o=>o.value===r)){s.value=r;hxPending=null;}
 renderHosts();renderUpdates();renderActivity();}
function hxGo(state){location.hash=new URLSearchParams(Object.entries(state).filter(([,v])=>v)).toString();}
function hxBar(){
 let b=$('hx-pc-filter');if(!b){b=el('p','hx-pc-filter');b.id='hx-pc-filter';b.setAttribute('role','status');document.querySelector('nav.tabs').before(b);}
 const parts=[];if(hxHost&&tab==='hosts')parts.push(HX_HOST[hxHost][0]);
 const rf=$('host-ring-filter').value;if(rf&&tab==='hosts')parts.push(rf==='__none'?'Hosts not in a ring':'Ring '+rf);
 const ap=$('update-state').value;if(ap&&tab==='updates')parts.push({unreviewed:'Updates that need review',approved:'Approved updates',declined:'Declined updates'}[ap]||ap);
 if(hxRun&&tab==='activity')parts.push('Runs in progress');
 b.hidden=!parts.length;if(!parts.length)return;
 let count=null;if(S&&tab==='hosts'){const m=S.hosts.filter(h=>hxHostMatch(h)&&(!rf||(rf==='__none'?!h.ring:h.ring===rf)));count=m.length+' of '+S.hosts.length;}
 const clear=el('a','hx-pc-clear','Clear filter ✕');clear.href='#'+(tab!=='hosts'?'view='+tab:'');
 b.replaceChildren(el('span','hx-pc-kicker','Filtered'),el('strong','',parts.join(' · ')),...(count?[el('span','hx-pc-count',count)]:[]),el('span','hx-pc-gap'),clear);}
const hxKpis=kpis;kpis=function(){hxKpis();
 const hs=S.hosts,managed=hs.filter(h=>h.ring).length;
 const map={'Managed hosts':managed<hs.length?{view:'hosts',ring:'__none'}:{view:'hosts'},'Need updates':{view:'hosts',host:'needs'},'Security & critical':{view:'hosts',host:'security'},
  'Restart required':{view:'hosts',host:'restart'},'Awaiting review':{view:'updates',approval:'unreviewed'},'In progress':{view:'activity',run:'active'}};
 for(const c of $('kpis').children){const l=c.querySelector('.label')?.textContent,st=map[l];if(!st)continue;
  const a=el('a','hx-kpi-link');a.href='#'+new URLSearchParams(Object.entries(st).filter(([,v])=>v));a.setAttribute('aria-label',l);a.title='Show: '+l;c.classList.add('hx-linked');c.prepend(a);
  const cur=new URLSearchParams(location.hash.slice(1)),same=Object.entries(st).every(([k,v])=>k==='view'?(cur.get('view')||'hosts')===v:cur.get(k)===v);c.classList.toggle('hx-active',same&&[...cur.keys()].length>0);}};
const hxRender=render;render=function(){hxRender();hxSelects();hxBar();};
// Hand-made changes to the view or a filter update the address.
for(const b of document.querySelectorAll('[role=tab]'))b.addEventListener('click',()=>{if(!hxQuiet)hxSave();});
for(const id of ['host-ring-filter','update-state'])$(id).addEventListener('input',()=>{if(!hxQuiet){if(id==='host-ring-filter')hxPending=null;hxSave();}});
window.addEventListener('hashchange',()=>{hxLoad();if(S){kpis();renderHosts();renderUpdates();renderActivity();}hxSave();});
hxLoad();
/*HX OPS LINKS 1.0.0 END*/
/*HX PATCHING ACTIONS 1.0.0 BEGIN*/
// Custom Patching Actions: list, editor (two step lists), test run and run history. The editor keeps its own state
// (ED) and is only redrawn by the user's own changes, never by the 10-second refresh.
let ED=null;const openAct=new Set(),actDetail=new Map();
const ARES={passed:['Passed','ok'],failed:['Failed','bad'],canceled:['Canceled',''],not_run:['Not run','']};
const ASTEP={pending:['Pending',''],running:['Running','info'],passed:['Passed','ok'],failed:['Failed','bad'],skipped:['Skipped','']};
const APHASE={waiting:'Waiting to start',before:'Running before-restart steps',ready:'Restarting',blocked:'Not restarted',after:'Running after-restart steps',done:'Done'};
const TRIG={manual:'Restart…',scheduled:'Ring',test:'Test run'};
function P(){return S.patching||{actions:[],runs:[],types:{},scripts:[]};}
function dur(a,b){if(!a)return '—';const s=Math.max(0,Math.round(((b||S.now)-a)));return s<90?s+' s':s<5400?Math.round(s/60)+' min':(s/3600).toFixed(1)+' h';}
function actRunTag(r){if(r.phase!=='done')return tag(APHASE[r.phase]||r.phase,r.phase==='blocked'?'bad':'info');const x=ARES[r.result]||[r.result||'—',''];return tag(x[0],x[1]);}
function actionRunOf(id){return P().runs.find(r=>r.id===id);}
function enrolled(){return S.hosts.filter(h=>h.kind==='windows'||h.kind==='linux'||h.kind==='macos').map(h=>h.name);}
function kindOf(n){return (S.hosts.find(h=>h.name===n)||{}).kind;}
function inOther(n){const a=P().actions.find(a=>a.devices.includes(n));return a&&(!ED||a.id!==ED.id)?a.name:null;}

function renderActionNotes(){
 const p=P(),n=[];
 if(!p.notify)n.push('No notification channel is on (Administration → Notifications), so a failed run is shown here only.');
 if(!p.library)n.push('The Script Library cannot be reached (Remote service not running): script, service and mount steps cannot run or be saved right now.');
 $('action-notes').replaceChildren(...n.map(t=>el('p','note',t)));
 const att=p.runs.filter(r=>r.attention);$('count-actions').textContent=att.length||'';
 $('action-attention').replaceChildren(...att.map(r=>{const d=el('div','alert');const a=el('button','small','Run the failed steps again');a.type='button';
  a.addEventListener('click',()=>act('action_retry',{run:r.id},()=>'Running the failed after-restart steps again.'));
  const b=el('button','small secondary','Mark resolved');b.type='button';b.addEventListener('click',()=>{if(confirm('Mark these failed steps as resolved? New restarts of '+r.host+' with this action are allowed again.'))act('action_resolve',{run:r.id},()=>'Marked resolved.');});
  d.append(el('span','','"'+r.name+'" on '+r.host+' ('+when(r.created)+'): after-restart steps failed: '+(r.error||'see the run')+'. Restarts of '+r.host+' with an action wait until this is cleared.'),a,b);return d;}));}

function stepSummary(list){return list.length?list.map(s=>stepText(s)).join(' → '):'none';}
function stepText(s){const dev=s.device||'this device',sc=P().scripts.find(x=>x.id===s.script);
 return {script:()=>'Run "'+(sc?sc.name:s.script_name||'script')+'" on '+dev,wait_device:()=>'Wait for '+dev,tcp_port:()=>'Wait for '+(s.address||dev)+':'+s.port,
  mount:()=>'Check mount '+s.path+' on '+dev,service:()=>(s.op==='start'?'Start ':'Stop ')+s.name+' on '+dev,pause:()=>'Pause '+s.minutes+' min'}[s.type]?.()||s.type;}
function renderActionList(){
 const p=P(),cards=p.actions.map(a=>{const c=el('div','action-card');
  const head=el('div','row');const t=el('strong','',a.name);head.append(t);
  if(a.last){const r=actionRunOf(a.last.id);head.append(el('span','small muted','Last run '+when(a.last.created)+' on '+a.last.host+' '),r?actRunTag(r):tag(a.last.result||a.last.phase,''));}else head.append(tag('Never run',''));
  c.append(head,el('p','small','Devices: '+(a.devices.join(', ')||'none')));
  c.append(el('p','small muted','Before restart: '+stepSummary(a.before)),el('p','small muted','After restart: '+stepSummary(a.after)));
  const row=el('div','row end');
  const del=el('button','secondary small','Delete');del.type='button';del.addEventListener('click',()=>{if(confirm('Delete the action "'+a.name+'"? Its devices restart without it from now on. Its run history is kept.'))act('action_delete',{id:a.id},()=>'Action deleted.');});
  const ed=el('button','secondary small','Edit');ed.type='button';ed.addEventListener('click',()=>openEditor(a));
  const te=el('button','small','Test run…');te.type='button';te.disabled=!a.devices.length;te.addEventListener('click',()=>testDialog(a));
  row.append(del,ed,te);c.append(row);return c;});
 if(!cards.length)cards.push(el('p','muted','No patching actions yet. "New action" builds one: for example, stop a service before the restart, then wait for a port and start it again.'));
 $('action-list').replaceChildren(...cards);}

function renderActionRuns(){
 const tb=$('action-runs').tBodies[0],rows=[];
 for(const r of P().runs){const tr=el('tr');cell(tr,when(r.created));cell(tr,r.name);cell(tr,r.host);cell(tr,TRIG[r.trigger]||r.trigger);cell(tr,actRunTag(r));
  const n=k=>r.steps.filter(s=>s.state===k).length;const b=el('button','link',[n('passed')+' passed',n('failed')?n('failed')+' failed':'',n('skipped')?n('skipped')+' skipped':''].filter(Boolean).join(' · ')||r.steps.length+' steps');
  b.type='button';b.setAttribute('aria-expanded',String(openAct.has(r.id)));b.addEventListener('click',()=>toggleRun(r.id));cell(tr,b);cell(tr,dur(r.created,r.finished));rows.push(tr);
  if(openAct.has(r.id))rows.push(runSteps(r));}
 if(!rows.length){const tr=el('tr');const td=cell(tr,'No action runs yet.','muted');td.colSpan=7;rows.push(tr);}
 tb.replaceChildren(...rows);}
async function toggleRun(id){if(openAct.has(id)){openAct.delete(id);renderActionRuns();return;}openAct.add(id);renderActionRuns();
 try{actDetail.set(id,await api('action_run?id='+encodeURIComponent(id)));}catch(e){msg(e.message,true);}renderActionRuns();}
function runSteps(r){
 const tr=el('tr','detail'),td=el('td');td.colSpan=7;tr.append(td);const full=actDetail.get(r.id),steps=full?full.steps:r.steps;
 if(r.error)td.append(el('p','small',r.error));if(r.notified)td.append(el('p','small muted','Notice: '+r.notified));
 const t=el('table','grid inner'),b=el('tbody');t.append(b);
 for(const s of steps){const x=ASTEP[s.state]||[s.state,''],rr=el('tr');cell(rr,s.phase==='before'?'Before restart':'After restart','small muted');cell(rr,s.label);cell(rr,tag(x[0],x[1]));cell(rr,s.started?dur(s.started,s.finished):'—','small');
  const m=cell(rr,s.message||'','small');if(s.output){const d=el('details'),sm=el('summary','','Output');d.append(sm,el('pre','out',s.output));m.append(d);}b.append(rr);}
 td.append(t);return tr;}

// ---- editor
function openEditor(a){ED=a?{id:a.id,name:a.name,devices:[...a.devices],before:JSON.parse(JSON.stringify(a.before)),after:JSON.parse(JSON.stringify(a.after))}:{id:null,name:'',devices:[],before:[],after:[]};renderEditor();$('action-editor').scrollIntoView({block:'start',behavior:'smooth'});}
function newStep(type){const t=P().types[type]||{};const s={type,device:''};if(type!=='pause')s.timeout=t.timeout;
 if(type==='tcp_port'){s.address='';s.port=22;}if(type==='service'){s.op='stop';s.name='';}if(type==='mount'){s.path='';s.server='';}if(type==='pause')s.minutes=1;if(type==='script')s.script=(P().scripts[0]||{}).id||'';return s;}
function field(label,input,cls){const l=el('label','field'+(cls?' '+cls:''),label);l.append(input);return l;}
function inputOf(v,on,type){const i=el('input');if(type)i.type=type;i.value=v??'';i.addEventListener('input',()=>on(type==='number'?(i.value===''?'':+i.value):i.value));return i;}
function deviceSelect(s,linuxOnly){const sel=el('select');const opts=[['','This device (the one restarting)'],...enrolled().filter(n=>!linuxOnly||kindOf(n)==='linux').map(n=>[n,n+' ('+kindOf(n)+')'])];
 for(const [v,t] of opts){const o=el('option','',t);o.value=v;sel.append(o);}sel.value=s.device||'';sel.addEventListener('change',()=>s.device=sel.value);return sel;}
function stepCard(list,i,phase){
 const s=list[i],t=P().types[s.type]||{label:s.type},c=el('div','step-card'),head=el('div','row');
 head.append(el('strong','',(i+1)+'. '+t.label));const tools=el('span','tools');
 for(const [txt,fn,dis] of [['↑',()=>{[list[i-1],list[i]]=[list[i],list[i-1]];},i===0],['↓',()=>{[list[i+1],list[i]]=[list[i],list[i+1]];},i===list.length-1],['Remove',()=>list.splice(i,1),false]]){
  const b=el('button','secondary small',txt);b.type='button';b.disabled=dis;b.setAttribute('aria-label',txt==='↑'?'Move up':txt==='↓'?'Move down':'Remove step');b.addEventListener('click',()=>{fn();renderEditor();});tools.append(b);}
 head.append(tools);c.append(head);const g=el('div','step-grid');
 if(s.type==='script'){const sel=el('select');for(const x of P().scripts){const o=el('option','',x.name+' ('+(x.shell==='bash'?'Bash':'PowerShell')+')');o.value=x.id;sel.append(o);}
  if(!P().scripts.length){const o=el('option','','No scripts in the Script Library');o.value='';sel.append(o);}sel.value=s.script||'';sel.addEventListener('change',()=>s.script=sel.value);g.append(field('Script',sel),field('Device',deviceSelect(s)));}
 if(s.type==='wait_device')g.append(field('Device',deviceSelect(s)));
 if(s.type==='tcp_port'){const a=inputOf(s.address,v=>s.address=v.trim());a.placeholder='Device address';g.append(field('Address (empty: the device\'s address)',a),field('Port',inputOf(s.port,v=>s.port=v,'number')),field('Device',deviceSelect(s)));}
 if(s.type==='mount'){const pth=inputOf(s.path,v=>s.path=v.trim());pth.placeholder='/mnt/share';const sv=inputOf(s.server,v=>s.server=v.trim());sv.placeholder='fs01.example.com (optional)';
  g.append(field('Linux device',deviceSelect(s,true)),field('Mount path',pth),field('Expected server',sv));}
 if(s.type==='service'){const op=el('select');for(const [v,tx] of [['stop','Stop'],['start','Start']]){const o=el('option','',tx);o.value=v;op.append(o);}op.value=s.op;op.addEventListener('change',()=>{s.op=op.value;if(s.op==='start'&&s.only_if_was_running===undefined)s.only_if_was_running=true;renderEditor();});
  const n=inputOf(s.name,v=>s.name=v.trim());n.placeholder=phase==='before'?'nginx.service or Spooler':'same name as the stop step';g.append(field('Action',op),field('Service name',n),field('Device',deviceSelect(s)));
  if(s.op==='start'){const l=el('label','check-label wide'),cb=el('input');cb.type='checkbox';cb.checked=s.only_if_was_running!==false;cb.addEventListener('change',()=>s.only_if_was_running=cb.checked);l.append(cb,' Only if a stop step found it running');g.append(l);}}
 if(s.type==='pause')g.append(field('Minutes',inputOf(s.minutes,v=>s.minutes=v,'number')));
 if(s.type!=='pause'){const tl=inputOf(s.timeout,v=>s.timeout=v,'number');tl.min=1;tl.max=t.max||60;g.append(field('Time limit (min)',tl));}
 c.append(g);return c;}
function stepList(phase,title,help){
 const box=el('div','step-list'),list=ED[phase];box.append(el('h3','',title),el('p','muted small',help));
 list.forEach((s,i)=>box.append(stepCard(list,i,phase)));
 const add=el('div','row');const sel=el('select');sel.setAttribute('aria-label','Step to add '+title.toLowerCase());
 for(const [k,v] of Object.entries(P().types)){const o=el('option','',v.label+(v.only?' (Linux)':''));o.value=k;sel.append(o);}
 const b=el('button','secondary small','Add step');b.type='button';b.disabled=list.length>=(P().max_steps||12);b.addEventListener('click',()=>{list.push(newStep(sel.value));renderEditor();});
 add.append(sel,b);box.append(add);return box;}
function renderEditor(){
 const box=$('action-editor');box.hidden=!ED;if(!ED){box.replaceChildren();return;}
 const f=el('form','action-editor');f.append(el('h2','',ED.id?'Edit action':'New action'));
 const name=inputOf(ED.name,v=>ED.name=v);name.maxLength=60;name.placeholder='e.g. App servers';f.append(field('Name',name,'wide'));
 const devs=el('div','device-picks');for(const n of enrolled()){const l=el('label','check-label'),cb=el('input');cb.type='checkbox';cb.checked=ED.devices.includes(n);const other=inOther(n);cb.disabled=!!other&&!cb.checked;
  cb.addEventListener('change',()=>{cb.checked?ED.devices.push(n):ED.devices.splice(ED.devices.indexOf(n),1);});l.append(cb,' '+n+' ('+kindOf(n)+')'+(other?' · in "'+other+'"':''));devs.append(l);}
 if(!enrolled().length)devs.append(el('span','muted','No enrolled agents yet.'));
 const fs=el('fieldset','');fs.append(el('legend','','Devices (one action per device)'),devs);f.append(fs);
 const cols=el('div','step-cols');cols.append(stepList('before','Before restart','Run in order. The first failure stops here and the device is not restarted.'),
  stepList('after','After restart','Run once the device has restarted and reported back. Every step runs, even after a failure.'));f.append(cols);
 const row=el('div','row end');const cancel=el('button','secondary','Cancel');cancel.type='button';cancel.addEventListener('click',()=>{ED=null;renderEditor();});
 const save=el('button','','Save action');save.type='submit';row.append(cancel,save);f.append(row);
 f.addEventListener('submit',e=>{e.preventDefault();const body={id:ED.id||undefined,action:{name:ED.name,devices:ED.devices,before:ED.before,after:ED.after}};
  act('action',body,()=>'Action "'+ED.name.trim()+'" saved.').then(()=>{if(!$('message').classList.contains('bad')){ED=null;renderEditor();}});});
 box.replaceChildren(f);}
function testDialog(a){$('action-test-name').textContent=a.name;const sel=$('action-test-host');sel.replaceChildren(...a.devices.map(n=>{const o=el('option','',n);o.value=n;return o;}));
 $('action-test-dialog').dataset.id=a.id;$('action-test-dialog').showModal();}
$('action-test-go').addEventListener('click',()=>{const d=$('action-test-dialog'),h=$('action-test-host').value;d.close();
 act('action_test',{id:d.dataset.id,host:h,confirm:true},()=>'Test run queued on '+h+'. Its steps appear under Run history.'+(S.paused?' Patching is paused: it starts when you resume.':''));});
$('action-new').addEventListener('click',()=>openEditor(null));
function renderActions(){renderActionNotes();renderActionList();renderActionRuns();}
const _paRender=render;render=function(){_paRender();renderActions();};
// Activity and restart dialog: name the action and its phase instead of the legacy file-server wording.
const _paDetail=runDetail;runDetail=function(r){const a=actionRunOf(r.id);if(!a)return _paDetail(r);
 const cur=a.steps.find(s=>s.state==='running');
 if(['stopping_services','starting_services'].includes(r.state))return r.error&&a.phase==='waiting'?r.error:'"'+a.name+'": '+(APHASE[a.phase]||a.phase)+(cur?' · '+cur.label:'');
 if(a.phase==='ready'&&ACTIVE.includes(r.state))return '"'+a.name+'": before-restart steps passed; '+(r.state==='rebooting'?'waiting for the device to come back':'restarting');
 return _paDetail(r)+' · action "'+a.name+'": '+(ARES[a.result]||[a.phase])[0];};
const _paDialog=rebootDialog;rebootDialog=function(host){const a=P().actions.find(x=>x.devices.includes(host));const n=$('reboot-action');n.hidden=!a;
 if(a)n.textContent='Patching action "'+a.name+'" runs around this restart: before: '+stepSummary(a.before)+'; after: '+stepSummary(a.after)+'. If a before step fails, '+host+' is not restarted.';
 _paDialog(host);};
// Activity rows of runs with an action link to that run's steps on the Patching actions tab.
const _paActivity=renderActivity;renderActivity=function(){_paActivity();
 const rows=[...$('runs-table').tBodies[0].rows].filter(r=>!r.classList.contains('detail')),runs=S.runs.filter(r=>hxRunMatch(r));
 rows.forEach((tr,i)=>{const r=runs[i],a=r&&actionRunOf(r.id);if(!a||!tr.cells[6])return;const b=el('button','link small',' Steps');b.type='button';b.title='Show the steps of "'+a.name+'"';
  b.addEventListener('click',()=>{location.hash='view=actions';if(!openAct.has(a.id))toggleRun(a.id);});tr.cells[6].append(' ',b);});};
/*HX PATCHING ACTIONS 1.0.0 END*/
/*HX INTEGRATION STEPS 1.0.0 BEGIN*/
// Steps that use the Integrations page: Portainer stacks and Docker containers, plus the action templates.
const INTEG='/#integrations';
function integLink(text,page){const a=el('a','',text);a.href=page?'/#int-'+page:INTEG;a.target='_top';return a;}
function pinv(){return P().portainer||null;}
function dhosts(){return P().docker||{};}
function checkList(label,items,chosen,empty){
 // items: [[value,text]]; chosen: the step's array, edited in place. Chosen values no longer listed stay visible so they can be cleared.
 const fs=el('fieldset','wide pick'),box=el('div','checks');fs.append(el('legend','',label));
 const all=[...items];for(const v of chosen)if(!items.some(([x])=>x===v))all.push([v,v+' (not found now)']);
 for(const [v,tx] of all){const l=el('label','check-label'),cb=el('input');cb.type='checkbox';cb.checked=chosen.includes(v);
  cb.addEventListener('change',()=>{const i=chosen.indexOf(v);if(cb.checked&&i<0)chosen.push(v);if(!cb.checked&&i>=0)chosen.splice(i,1);});l.append(cb,' '+tx);box.append(l);}
 if(!all.length)box.append(el('span','muted small',empty));fs.append(box);return fs;}
function onlyIfRunning(s,text){const l=el('label','check-label wide'),cb=el('input');cb.type='checkbox';cb.checked=s.only_if_was_running!==false;cb.addEventListener('change',()=>s.only_if_was_running=cb.checked);l.append(cb,' '+text);return l;}
function portainerFields(s){
 const inv=pinv(),out=[];
 if(!inv){const n=el('p','note wide','Portainer is not connected yet. Connect it on the ');n.append(integLink('Portainer integration page','portainer'),document.createTextNode(' (Integrations › Portainer), then come back to choose the stacks.'));return [n];}
 const envs=(inv.environments||[]),sel=el('select');
 for(const e of envs){const o=el('option','',e.name+(e.up===false?' (down)':''));o.value=String(e.id);sel.append(o);}
 if(s.environment==null&&envs.length)s.environment=envs[0].id;sel.value=String(s.environment??'');
 sel.addEventListener('change',()=>{s.environment=+sel.value;s.env_name=(envs.find(e=>e.id===s.environment)||{}).name;s.stacks=[];renderEditor();});
 out.push(field('Portainer environment',sel));
 out.push(el('p','muted small','Stacks are stopped and started through Portainer, so the restarting device does not need Docker. Stacks list: '+(inv.checked?'refreshed '+ago(inv.checked):'not refreshed yet')+'.'));
 const st=(inv.stacks||[]).filter(x=>x.environment===s.environment).map(x=>[x.name,x.name+(x.running?' (running)':' (stopped)')]);
 s.stacks=s.stacks||[];out.push(checkList('Stacks',st,s.stacks,'No Compose stacks in this environment. Refresh stacks on the Integrations page.'));
 if(s.type==='portainer_start')out.push(onlyIfRunning(s,'Only stacks that were running when a stop step ran'));
 return out;}
function dockerChoices(s){
 // Containers of the chosen Docker host; for "this device", of every Docker host among the action's devices.
 const hs=dhosts(),names=s.device?[s.device]:ED.devices.filter(n=>hs[n]),cs=[],seen=new Set();
 for(const n of names)for(const c of (hs[n]||{}).containers||[])if(!seen.has(c.name)){seen.add(c.name);cs.push(c);}return cs;}
function dockerFields(s){
 const hs=dhosts(),out=[];
 if(!Object.keys(hs).length){const n=el('p','note wide','No Docker hosts yet. Add one on the ');n.append(integLink('Docker hosts integration page','docker'),document.createTextNode(' (Integrations › Docker hosts). It must be an enrolled Linux agent.'));return [n];}
 const sel=el('select');for(const [v,t] of [['','This device (the one restarting)'],...Object.keys(hs).sort().map(n=>[n,n+' (Docker '+(hs[n].version||'?')+')'])]){const o=el('option','',t);o.value=v;sel.append(o);}
 sel.value=s.device||'';sel.addEventListener('change',()=>{s.device=sel.value;renderEditor();});out.push(field('Docker host',sel));
 const cs=dockerChoices(s);s.containers=s.containers||[];s.projects=s.projects||[];
 const projects=[...new Set(cs.map(c=>c.project).filter(Boolean))].sort();
 out.push(checkList('Compose projects (every container of the project)',projects.map(p=>[p,p+' ('+cs.filter(c=>c.project===p).length+' containers)']),s.projects,'No Compose projects found.'));
 out.push(checkList('Single containers',cs.map(c=>[c.name,c.name+' · '+c.state+(c.project?' · in '+c.project:'')]),s.containers,s.device||ED.devices.some(n=>hs[n])?'No containers found.':'Choose a Docker host, or add a Docker host to this action\'s devices.'));
 out.push(el('p','muted small','Missing a container? Use "Check again" on the Integrations page. Stop steps wait until the containers have stopped; start steps wait until they run (and are healthy, when they have a health check).'));
 if(s.type==='docker_start')out.push(onlyIfRunning(s,'Only containers that were running when a stop step ran'));
 return out;}
const _isNew=newStep;newStep=function(type){const s=_isNew(type);
 if(type==='portainer_stop'||type==='portainer_start'){const e=(pinv()?.environments||[])[0];s.environment=e?e.id:null;s.env_name=e?e.name:'';s.stacks=[];if(type==='portainer_start')s.only_if_was_running=true;}
 if(type==='docker_stop'||type==='docker_start'){s.containers=[];s.projects=[];if(type==='docker_start')s.only_if_was_running=true;}
 return s;};
const _isText=stepText;stepText=function(s){const w=(s.containers||[]).concat((s.projects||[]).map(p=>p+' (Compose)')).join(', ')||'containers';
 if(s.type==='portainer_stop')return 'Stop stacks '+(s.stacks||[]).join(', ')+' on '+(s.env_name||'Portainer');
 if(s.type==='portainer_start')return 'Start stacks '+(s.stacks||[]).join(', ')+' on '+(s.env_name||'Portainer');
 if(s.type==='docker_stop')return 'Stop '+w+' on '+(s.device||'this device');
 if(s.type==='docker_start')return 'Start '+w+' on '+(s.device||'this device');
 return _isText(s);};
const _isCard=stepCard;stepCard=function(list,i,phase){const c=_isCard(list,i,phase),s=list[i],g=c.querySelector('.step-grid');
 const extra=s.type.startsWith('portainer_')?portainerFields(s):s.type.startsWith('docker_')?dockerFields(s):null;
 if(extra&&g)g.prepend(...extra);return c;};
const TEMPLATES={
 'fs-portainer':()=>{const n=newStep('portainer_start');return {name:'File server',before:[newStep('portainer_stop')],after:[newStep('wait_device'),Object.assign(newStep('tcp_port'),{port:445}),n]};},
 'fs-docker':()=>{const d=Object.keys(dhosts()).sort()[0]||'';const st=Object.assign(newStep('docker_stop'),{device:d}),go=Object.assign(newStep('docker_start'),{device:d});
  return {name:'File server (Docker)',before:[st],after:[newStep('wait_device'),Object.assign(newStep('tcp_port'),{port:445}),...(d?[Object.assign(newStep('mount'),{device:d,path:'/mnt/share'})]:[]),go]};},
 'service':()=>({name:'Linux service',before:[Object.assign(newStep('service'),{op:'stop',name:''})],after:[newStep('wait_device'),Object.assign(newStep('service'),{op:'start',name:'',only_if_was_running:true})]})};
$('action-template').addEventListener('change',()=>{$('action-from-template').disabled=!$('action-template').value;});
$('action-from-template').addEventListener('click',()=>{const k=$('action-template').value;if(!TEMPLATES[k])return;openEditor(null);const t=TEMPLATES[k]();
 let nm=t.name,i=2;while(P().actions.some(a=>a.name.toLowerCase()===nm.toLowerCase()))nm=t.name+' '+(i++);Object.assign(ED,t,{name:nm});renderEditor();
 $('action-template').value='';$('action-from-template').disabled=true;
 msg(k==='service'?'Template loaded: enter the service name in both steps, choose the devices, then save.':'Template loaded: choose the devices and the '+(k==='fs-portainer'?'stacks':'containers')+', check the steps, then save. The TCP port step waits for SMB (445); change or remove it if the device is not a file server.');});
/*HX INTEGRATION STEPS 1.0.0 END*/
/*HX APP CATALOG 1.0 BEGIN*/
// App catalog tab: one rule per third-party application. Changes are kept in `ruleEdits` until "Save rules".
const MODE_TEXT={manual:'Approve by hand',auto:'Update automatically',hold:'Keep the installed version'};
const ruleEdits=new Map();let appEditing=null;
function appRule(a){return Object.assign({mode:a.mode,wait_days:a.wait_days},ruleEdits.get(a.key)||{});}
function appIds(a){const w=el('div','catalog-ids');for(const [s,label] of [['winget','winget'],['flatpak','Flatpak'],['snap','Snap']])if(a[s]&&a[s].length){const d=el('div','',label+': ');a[s].forEach((x,i)=>{if(i)d.append(', ');d.append(el('code','',x));});w.append(d);}
 if(a.key==='*')w.textContent='Every application update the catalog does not list, and updates from agents that do not report package IDs yet';return w;}
function appWaiting(a){
 if(!a.updates.length)return el('span','muted','None');const w=el('div','');
 for(const u of a.updates.slice(0,4)){const lab=(u.app||'')+(u.version?' '+u.version:'')||u.title;
  const t=u.approval==='approved'?tag(lab+' · approved',u.by_rule?'info':'ok'):u.approval==='declined'?tag(lab+' · declined',''):u.auto_at?tag(lab+' · approves '+when(u.auto_at),'info'):tag(lab+' · needs review','warn');
  t.title=u.title+' · '+u.hosts+' device(s)';w.append(t,' ');}
 if(a.updates.length>4)w.append(el('span','muted small','+'+(a.updates.length-4)+' more'));return w;}
function appRow(a){
 const tr=el('tr',ruleEdits.has(a.key)?'dirty':''),r=appRule(a);
 const n=el('div','');n.append(el('b','',a.name));if(a.vendor)n.append(el('div','muted small',a.vendor));else if(!a.builtin)n.append(el('div','muted small','Added by '+(a.created_by||'?').split(' @ ')[0]));cell(tr,n);
 cell(tr,a.category||'—');cell(tr,appIds(a));
 const sel=el('select');sel.setAttribute('aria-label','Rule for '+a.name);for(const m of S.app_catalog.modes){const o=el('option','',MODE_TEXT[m]);o.value=m;sel.append(o);}sel.value=r.mode;cell(tr,sel);
 const w=el('input','wait');w.type='number';w.min=0;w.max=S.app_catalog.max_wait;w.value=r.wait_days;w.disabled=r.mode!=='auto';w.setAttribute('aria-label','Days to wait for '+a.name);w.title='Days a new version must have been out (first reported by any agent) before it is approved';cell(tr,w);
 const edit=()=>{const v={mode:sel.value,wait_days:Math.max(0,Math.min(S.app_catalog.max_wait,parseInt(w.value,10)||0))};if(v.mode===a.mode&&v.wait_days===a.wait_days)ruleEdits.delete(a.key);else ruleEdits.set(a.key,v);w.disabled=v.mode!=='auto';tr.classList.toggle('dirty',ruleEdits.has(a.key));catalogButtons();};
 sel.addEventListener('change',edit);w.addEventListener('change',edit);
 cell(tr,appWaiting(a));
 const dv=el('span','',String(a.hosts.length));if(a.hosts.length)dv.title=a.hosts.join(', ');if(r.mode==='auto'&&a.unscheduled.length){dv.append(' ',tag(a.unscheduled.length+' not scheduled','warn'));dv.lastChild.title='In no ring with a schedule: '+a.unscheduled.join(', ');}cell(tr,dv);
 const act2=el('span','row');
 if(!a.builtin){const e=el('button','secondary small','Edit');e.type='button';e.dataset.hxChange='';e.addEventListener('click',()=>appForm(a));
  const d=el('button','secondary small','Delete');d.type='button';d.dataset.hxChange='';d.addEventListener('click',()=>{if(confirm('Delete '+a.name+' from the catalog? Its updates then follow "Other applications".'))act('app_custom_delete',{key:a.key},()=>a.name+' deleted.');});act2.append(e,d);}
 cell(tr,act2);return tr;}
function renderCatalog(force){
 const C=S.app_catalog;if(!C)return;
 const cats=[...new Set(C.apps.map(a=>a.category).filter(Boolean))].sort();options($('catalog-category'),[['','All categories'],...cats.map(c=>[c,c])],true);
 const q=$('catalog-search').value.trim().toLowerCase(),cf=$('catalog-category').value,mf=$('catalog-mode').value,rows=[];
 const apps=[...C.apps].sort((a,b)=>(a.key==='*')-(b.key==='*')||(b.updates.length>0)-(a.updates.length>0)||a.name.localeCompare(b.name));
 for(const a of apps){
  if(q&&![a.name,a.vendor,a.category,...a.winget,...a.flatpak,...a.snap].some(x=>(x||'').toLowerCase().includes(q)))continue;
  if(cf&&a.category!==cf)continue;if(mf==='waiting'?!a.updates.length:mf&&appRule(a).mode!==mf)continue;rows.push(appRow(a));}
 if(!rows.length){const tr=el('tr');const td=cell(tr,'No applications match the filter.','muted');td.colSpan=8;rows.push(tr);}
 const tb=$('catalog-table').tBodies[0];if(force||!tb.contains(document.activeElement))tb.replaceChildren(...rows);
 catalogButtons();
 $('count-catalog').textContent=C.apps.filter(a=>a.mode==='manual'&&a.updates.some(u=>u.approval==='unreviewed')).length||'';
 const auto=C.apps.filter(a=>a.mode==='auto'&&a.unscheduled.length),un=[...new Set(auto.flatMap(a=>a.unscheduled))];
 const box=$('catalog-warning');box.replaceChildren();
 if(un.length){const n=el('p','note',un.length+' device(s) wait for updates of automatically updated applications but are in no ring with a schedule, so nothing installs there: '+un.slice(0,8).join(', ')+(un.length>8?' …':'')+'. Put them in a ring on the Hosts tab and turn on its schedule under Rings & schedule.');box.append(n);}}
function catalogButtons(){$('catalog-save').disabled=!ruleEdits.size;$('catalog-discard').hidden=!ruleEdits.size;$('catalog-dirty').textContent=ruleEdits.size?ruleEdits.size+' unsaved change(s)':'';}
function appForm(a){appEditing=a?a.key:null;$('app-form-box').open=true;$('app-name').value=a?a.name:'';$('app-category').value=a&&a.category!=='Custom'?a.category:'';
 for(const s of ['winget','flatpak','snap'])$('app-'+s).value=a?a[s].join(', '):'';$('app-save').textContent=a?'Save application':'Add application';$('app-cancel').hidden=!a;$('app-name').focus();}
$('app-cancel').addEventListener('click',()=>appForm(null));
$('app-form').addEventListener('submit',e=>{e.preventDefault();const split=v=>v.split(/[\s,]+/).filter(Boolean);
 const app={name:$('app-name').value.trim(),category:$('app-category').value.trim()||'Custom',winget:split($('app-winget').value),flatpak:split($('app-flatpak').value),snap:split($('app-snap').value)};
 act('app_custom',appEditing?{key:appEditing,app}:{app},()=>app.name+' saved.').then(()=>{if(!$('message').classList.contains('bad')){appForm(null);$('app-form-box').open=false;}});});
$('catalog-save').addEventListener('click',()=>{const rules=[...ruleEdits].map(([key,v])=>Object.assign({key},v));
 const autos=rules.filter(r=>r.mode==='auto').length;if(autos&&!confirm(autos+' application(s) will update on their own: new versions are approved after the wait and install in each device\'s ring window. Continue?'))return;
 act('app_rules',{rules},d=>d.changed+' rule(s) saved.').then(()=>{if(!$('message').classList.contains('bad')){ruleEdits.clear();renderCatalog(true);}});});
$('catalog-discard').addEventListener('click',()=>{ruleEdits.clear();renderCatalog(true);});
for(const id of ['catalog-search','catalog-category','catalog-mode'])$(id).addEventListener('input',()=>renderCatalog(true));
/*HX APP CATALOG 1.0 END*/
