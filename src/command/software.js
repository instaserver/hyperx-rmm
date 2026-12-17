'use strict';
// HX SOFTWARE 1.0 — Remote Management › Software. All data is rendered as text; no inline script or style (CSP).
const $=id=>document.getElementById(id);
const el=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=String(text);return e;};
let S=null,busy=false,tab='apps',openApp=null,editingPkg=null,editingPol=null,deployPkg=null,picked=new Set(),searchTimer=null;
const KIND={windows:'Windows',linux:'Linux'};
const STATE={waiting:['','Waiting'],sent:['','Sent'],running:['','Running'],succeeded:['ok','Done'],not_applicable:['ok','Nothing to do'],failed:['bad','Failed'],
 refused:['warn','Refused'],canceled:['','Canceled'],expired:['warn','Expired'],timed_out:['bad','Timed out'],skipped:['','Skipped']};
// Common applications to start a library entry from. IDs as published by winget, Chocolatey and Debian; check them before deploying widely.
const PRESETS=[
 {name:'7-Zip',category:'Tools',windows:{source:'winget',package:'7zip.7zip',detect:'7-Zip*'},linux:{source:'apt',package:'7zip'}},
 {name:'Mozilla Firefox',category:'Browsers',windows:{source:'winget',package:'Mozilla.Firefox',detect:'Mozilla Firefox*'},linux:{source:'apt',package:'firefox-esr'}},
 {name:'Google Chrome',category:'Browsers',windows:{source:'winget',package:'Google.Chrome',detect:'Google Chrome*'}},
 {name:'Notepad++',category:'Tools',windows:{source:'winget',package:'Notepad++.Notepad++',detect:'Notepad++*'}},
 {name:'VLC media player',category:'Media',windows:{source:'winget',package:'VideoLAN.VLC',detect:'VLC media player*'},linux:{source:'apt',package:'vlc'}},
 {name:'Git',category:'Development',windows:{source:'winget',package:'Git.Git',detect:'Git*'},linux:{source:'apt',package:'git'}},
 {name:'PuTTY',category:'Tools',windows:{source:'winget',package:'PuTTY.PuTTY',detect:'PuTTY*'},linux:{source:'apt',package:'putty'}},
 {name:'htop',category:'Tools',linux:{source:'apt',package:'htop'}}];
function msg(text,bad){const m=$('message');m.textContent=text||'';m.classList.toggle('bad',!!bad);}
async function api(path,body){
 const opt={credentials:'same-origin',cache:'no-store',headers:{'X-HX-Software':'1'}};
 if(body!==undefined){opt.method='POST';opt.headers['Content-Type']='application/json';opt.body=JSON.stringify(body);}
 const r=await fetch('api/'+path,opt);let d={};try{d=await r.json();}catch(e){}
 if(r.status===409)throw Error(d.error||'Waiting for a second person\'s approval');
 if(r.status===401||r.status===403)throw Error(d.error||'HyperX RMM sign-in and the administrator workstation are required.');
 if(!r.ok)throw Error(d.error||('Request failed (HTTP '+r.status+')'));return d;}
async function send(op,body,done){if(busy)return null;busy=true;document.body.classList.add('busy');
 try{const d=await api(op,body);if(done)msg(done);await load();return d;}catch(e){msg(e.message,true);return null;}finally{busy=false;document.body.classList.remove('busy');}}
const when=t=>t?new Date(t*1000).toLocaleString():'';
function ago(t){if(!t)return '';const s=Math.max(0,Date.now()/1000-t);return s<90?Math.round(s)+' s ago':s<5400?Math.round(s/60)+' min ago':s<172800?Math.round(s/3600)+' h ago':Math.round(s/86400)+' days ago';}
function button(text,cls,fn,change=true){const b=el('button',cls,text);b.type='button';if(change)b.dataset.hxChange='';b.addEventListener('click',fn);return b;}
function chip(id,text,cls){const c=$(id);c.textContent=text;c.className='chip '+(cls||'');}
function tag(state){const [c,t]=STATE[state]||['',state];return el('span','tag '+c,t);}
function row(cells){const tr=el('tr');for(const c of cells){const td=el('td');if(c instanceof Node)td.append(c);else td.textContent=c==null?'':String(c);tr.append(td);}return tr;}
function empty(tbody,cols,text){tbody.replaceChildren();const tr=el('tr'),td=el('td','muted',text);td.colSpan=cols;tr.append(td);tbody.append(tr);}
const pkgName=id=>(S.packages.find(p=>p.id===id)||{}).name||'(deleted package)';
function platformText(p){return p?(S.source_labels[p.source]+': '+p.package+(p.version?' = '+p.version:'')):'—';}

async function load(){
 const q=new URLSearchParams({q:$('app-search').value.trim(),platform:$('app-platform').value});
 try{S=await api('state?'+q);}catch(e){msg(e.message,true);return;}
 render();}

function render(){
  const open=S.deployments.reduce((n,d)=>n+d.open,0),vio=S.violations.length,auto=S.policies.filter(p=>p.enabled&&p.enforce==='auto').length;
 const box=$('kpis');box.replaceChildren();
 for(const [label,v,cls] of [['Devices with inventory',S.inventory_hosts,''],['Applications',S.applications_total,''],['Library packages',S.packages.length,''],
   ['Deploying now',open,open?'warn':''],['Policy violations',vio,vio?'bad':'ok'],['Automatic policies',auto,'']]){
  const k=el('div','kpi '+cls);k.append(el('div','label',label),el('strong','',v));box.append(k);}
 chip('chip-inventory',S.inventory_sampled?'Inventory '+ago(S.inventory_sampled):'No inventory yet',S.inventory_sampled?'ok':'');
 chip('chip-command',S.command_available?'Command on':'Command off: nothing is sent',S.command_available?'ok':'bad');
 $('count-library').textContent=S.packages.length||'';$('count-deploy').textContent=open||'';$('count-violations').textContent=vio||'';
 $('lib-add').hidden=!S.can.edit;$('pol-add').hidden=!S.can.edit;
 if(S.error)msg('Software scheduler: '+S.error,true);
 apps();library();deployments();policies();violations();changes();}

// ---- applications
function apps(){
 const tb=$('apps');$('app-shown').textContent=S.applications.length<S.applications_total?S.applications.length+' of '+S.applications_total+' shown, most common first':S.applications_total+' applications';
 if(!S.applications.length)return empty(tb,4,S.inventory_hosts?'No application matches':'No inventory yet: agents send it after their patch scan');
 tb.replaceChildren();
 for(const a of S.applications){
  const key=a.kind+'|'+a.name,tr=row([a.name,KIND[a.kind],a.count,a.versions.map(v=>v.version+(a.versions.length>1?' ('+v.count+')':'')).join(', ')]);
  tr.className='sw-click';tr.tabIndex=0;const toggle=()=>{openApp=openApp===key?null:key;apps();};
  tr.addEventListener('click',toggle);tr.addEventListener('keydown',e=>{if(e.key==='Enter')toggle();});tb.append(tr);
  if(openApp===key){const d=el('tr','detail'),td=el('td');td.colSpan=4;td.append(el('div','sw-hosts',a.devices.join(', ')));d.append(td);tb.append(d);}}}

// ---- library
function library(){
 const tb=$('library'),f=$('lib-search').value.trim().toLowerCase();
 const rows=S.packages.filter(p=>!f||(p.name+' '+p.category+' '+(p.windows||{}).package+' '+(p.linux||{}).package).toLowerCase().includes(f));
 if(!rows.length)return empty(tb,6,S.packages.length?'No package matches':'The library is empty. Add the applications you deploy.');
 tb.replaceChildren();
 const inst=installedCounts();
 for(const p of rows){
  const acts=el('div','sw-acts');
  if(S.can.deploy&&S.command_available){acts.append(button('Deploy','',()=>openDeploy(p,'install')));if(p.removable.windows||p.removable.linux)acts.append(button('Remove from devices','secondary',()=>openDeploy(p,'remove')));}
  if(S.can.edit){acts.append(button('Edit','link',()=>openPkg(p)),button('Delete','link',()=>delPkg(p)));}
  const name=el('div');name.append(el('strong','',p.name));if(p.description)name.append(el('div','muted small',p.description));
  tb.append(row([name,p.category,platformText(p.windows),platformText(p.linux),inst[p.id]===undefined?'':inst[p.id]+(inst[p.id]===1?' device':' devices'),acts]));}}
function installedCounts(){
 // Counted from the Applications list the server sent (the most common 500); a package not shown there counts as 0.
 const out={};for(const p of S.packages){let n=0;for(const k of ['windows','linux']){const pl=p[k];if(!pl)continue;
  const pat=pl.detect||(k==='linux'?pl.package:p.name+'*');const re=globRe(pat);
  const hosts=new Set();for(const a of S.applications)if(a.kind===k&&re.test(a.name))a.devices.forEach(h=>hosts.add(h));n+=hosts.size;}out[p.id]=S.query?undefined:n;}
 return out;}
function globRe(p){return new RegExp('^'+p.replace(/[.+^${}()|[\]\\]/g,'\\$&').replace(/\*/g,'.*').replace(/\?/g,'.')+'$','i');}
function fillPlatform(prefix,p){$(prefix+'-source').value=p?p.source:$(prefix+'-source').options[0].value;$(prefix+'-package').value=p?p.package:'';$(prefix+'-version').value=p&&p.version||'';$(prefix+'-detect').value=p&&p.detect||'';}
function readPlatform(prefix){const pkg=$(prefix+'-package').value.trim();return pkg?{source:$(prefix+'-source').value,package:pkg,version:$(prefix+'-version').value.trim(),detect:$(prefix+'-detect').value.trim()}:null;}
function openPkg(p){
 editingPkg=p?p.id:null;$('pkg-title').textContent=p?'Edit '+p.name:'Add a package';$('pkg-preset-row').hidden=!!p;$('pkg-preset').value='';
 $('pkg-name').value=p?p.name:'';$('pkg-category').value=p&&p.category||'';$('pkg-description').value=p&&p.description||'';
 fillPlatform('pkg-w',p&&p.windows);fillPlatform('pkg-l',p&&p.linux);$('pkg-dlg').showModal();}
async function savePkg(){
 const body={package:{name:$('pkg-name').value,category:$('pkg-category').value,description:$('pkg-description').value,windows:readPlatform('pkg-w'),linux:readPlatform('pkg-l')}};
 if(editingPkg)body.id=editingPkg;
 if(await send('package',body,'Saved '+$('pkg-name').value.trim()))$('pkg-dlg').close();}
function delPkg(p){if(confirm('Delete '+p.name+' from the library? Deployments already made keep their history.'))send('package_delete',{id:p.id},'Deleted '+p.name);}

// ---- deploy dialog
function scopeOptions(sel,withAll){sel.replaceChildren();if(withAll)sel.append(new Option('All devices','all'));
 for(const c of S.clients)sel.append(new Option('Client: '+c.name,'c'+c.id));for(const g of S.groups)sel.append(new Option('Group: '+g.name,'g'+g.id));}
function inScope(d,v){if(v==='all')return true;if(v[0]==='c')return String(d.client)===v.slice(1);const g=S.groups.find(x=>'g'+x.id===v);return !!g&&g.hosts.some(h=>h.toUpperCase()===d.name.toUpperCase());}
function openDeploy(p,op){
 deployPkg=p;picked=new Set();$('dep-op').value=op;$('dep-search').value='';scopeOptions($('dep-scope'),true);
 $('dep-op').querySelector('option[value=remove]').disabled=!(p.removable.windows||p.removable.linux);deployList();$('dep-dlg').showModal();}
function deployShown(){const p=deployPkg,op=$('dep-op').value,f=$('dep-search').value.trim().toLowerCase(),scope=$('dep-scope').value;
 return S.devices.filter(d=>inScope(d,scope)&&(!f||d.name.toLowerCase().includes(f))&&(op==='install'?!!p[d.kind]:!!p.removable[d.kind]));}
function deployList(){
 const p=deployPkg,op=$('dep-op').value,box=$('dep-devices');box.replaceChildren();
 $('dep-title').textContent=(op==='install'?'Install ':'Remove ')+p.name;
 const shown=deployShown();
 if(!shown.length)box.append(el('p','muted','No device here can take this package'+(op==='remove'?' (it is protected on the other platform)':'')));
 for(const d of shown){const l=el('label','sw-dev'),cb=el('input');cb.type='checkbox';cb.checked=picked.has(d.name);
  cb.addEventListener('change',()=>{cb.checked?picked.add(d.name):picked.delete(d.name);deployCount();});
  const note=!d.capable?'agent '+(d.version||'?')+': waits for the agent update':!d.online?'offline: waits up to 7 days':'';
  l.append(cb,el('span','',d.name),el('span','muted small',KIND[d.kind]+(note?' · '+note:'')));box.append(l);}
 for(const n of [...picked])if(!S.devices.some(d=>d.name===n&&(op==='install'?p[d.kind]:p.removable[d.kind])))picked.delete(n);
 deployCount();
 const plat=['windows','linux'].filter(k=>op==='install'?p[k]:p.removable[k]).map(k=>KIND[k]+': '+platformText(p[k]));
 $('dep-note').textContent=plat.join(' · ')+(op==='remove'?' · Removal uses the same package ID.':'');}
function deployCount(){$('dep-count').textContent=picked.size+' selected';$('dep-go').disabled=!picked.size;}
async function deploy(){
 const p=deployPkg,op=$('dep-op').value,hosts=[...picked].sort();
 if(!hosts.length)return;
 if(!confirm((op==='install'?'Install ':'Remove ')+p.name+' on '+hosts.length+' device'+(hosts.length>1?'s':'')+'?\n\n'+hosts.slice(0,20).join(', ')+(hosts.length>20?' and '+(hosts.length-20)+' more':'')))return;
 if(await send('deploy',{op,package:p.id,hosts,confirm:true,action:op+' '+p.name},'Deployment queued: '+(op==='install'?'install ':'remove ')+p.name+' on '+hosts.length+' devices')){$('dep-dlg').close();select('deployments');}}

// ---- deployments
function deployments(){
 const box=$('deployments'),f=$('dep-filter').value;box.replaceChildren();
 const rows=S.deployments.filter(d=>f==='all'||f==='open'&&d.open||f==='problems'&&d.devices.some(t=>['failed','refused','expired','timed_out'].includes(t.state)));
 if(!rows.length){box.append(el('p','muted','No deployments yet'));return;}
 for(const d of rows){
  const card=el('details','sw-dep');if(d.open)card.open=true;
  const sum=el('summary'),counts={};for(const t of d.devices)counts[t.state]=(counts[t.state]||0)+1;
  sum.append(el('strong','',(d.op==='install'?'Install ':'Remove ')+d.name),el('span','muted small',' · '+when(d.created)+' · '+d.actor+(d.trigger.startsWith('policy:')?' (policy)':'')));
  const tags=el('span','sw-tags');for(const [s,n] of Object.entries(counts)){const t=tag(s);t.textContent+=' '+n;tags.append(t);}sum.append(tags);
  card.append(sum);
  const t=el('table','grid inner'),tb=el('tbody');
  for(const x of d.devices)tb.append(row([x.host,KIND[x.kind],tag(x.state),x.message||'',ago(x.changed)]));
  t.append(tb);card.append(t);
  if(d.open&&!d.canceled&&S.can.deploy){const r=el('div','row end');r.append(button('Cancel','secondary',()=>{if(confirm('Cancel this deployment? Devices that already started finish.'))send('cancel',{id:d.id},'Canceled');}));card.append(r);}
  box.append(card);}}

// ---- policies and violations
function scopeText(s){if(s.all)return 'Every device';if(s.clients)return 'Clients: '+s.clients.map(i=>(S.clients.find(c=>c.id===i)||{name:'#'+i}).name).join(', ');
 return 'Groups: '+(s.groups||[]).map(i=>(S.groups.find(g=>g.id===i)||{name:'#'+i}).name).join(', ');}
function policies(){
 const box=$('policies');box.replaceChildren();$('pol-evaluated').textContent=S.evaluated?'Checked '+ago(S.evaluated):'Not checked yet';
 if(!S.policies.length){box.append(el('p','muted','No policies yet. A policy lists applications that are not allowed and packages every device must have.'));}
 for(const p of S.policies){
  const card=el('div','sw-pol'+(p.enabled?'':' off')),head=el('div','sw-pol-head');
  head.append(el('strong','',p.name),el('span','tag '+(p.enforce==='auto'?'warn':''),p.enforce==='auto'?'Automatic':'Report only'));if(!p.enabled)head.append(el('span','tag','Off'));
  const n=S.violations.filter(v=>v.policy===p.id).length;head.append(el('span','tag '+(n?'bad':'ok'),n?n+' violations':'Compliant'));
  const acts=el('span','sw-acts');if(S.can.edit&&(p.enforce!=='auto'||S.can.auto))acts.append(button('Edit','link',()=>openPol(p)),button('Delete','link',()=>{if(confirm('Delete the policy '+p.name+'?'))send('policy_delete',{id:p.id},'Deleted '+p.name);}));
  head.append(acts);card.append(head);
  if(p.description)card.append(el('div','muted small',p.description));
  const facts=[scopeText(p.scope)];
  if(p.blocked.length)facts.push('Not allowed: '+p.blocked.map(b=>b.pattern+(b.platform!=='any'?' ('+KIND[b.platform]+')':'')+(b.package?' → remove with '+pkgName(b.package):'')).join('; '));
  if(p.required.length)facts.push('Required: '+p.required.map(pkgName).join(', '));
  for(const f of facts)card.append(el('div','small',f));
  box.append(card);}
 const sel=$('vio-policy'),cur=sel.value;sel.replaceChildren(new Option('All policies',''));for(const p of S.policies)sel.append(new Option(p.name,p.id));sel.value=[...sel.options].some(o=>o.value===cur)?cur:'';}
function violations(){
 const tb=$('violations'),pid=$('vio-policy').value,f=$('vio-search').value.trim().toLowerCase();
 const rows=S.violations.filter(v=>(!pid||v.policy===pid)&&(!f||(v.host+' '+v.app).toLowerCase().includes(f)));
 $('vio-shown').textContent=rows.length+' shown';
 if(!rows.length)return empty(tb,6,S.violations.length?'No violation matches':'No violations');
 tb.replaceChildren();
 for(const v of rows.slice(0,500)){
  let act='';
  if(v.pending)act=el('span','muted small','Fix queued');
  else if(v.fix&&S.can.deploy&&S.command_available)act=button(v.fix==='remove'?'Remove':'Install','secondary',()=>fixOne(v));
  tb.append(row([v.host,v.policy_name,v.type==='blocked'?'Not allowed':'Missing',v.app+(v.version?' '+v.version:''),v.fix?(v.fix==='remove'?'Remove with ':'Install ')+pkgName(v.package):'Report only (no library package to remove it with)',act]));}}
function fixOne(v){if(confirm((v.fix==='remove'?'Remove ':'Install ')+pkgName(v.package)+' on '+v.host+'?'))send('fix',{policy:v.policy,hosts:[v.host],confirm:true,action:v.fix+' '+pkgName(v.package)},'Fix queued on '+v.host);}
function blockRow(b){
 const r=el('div','sw-block'),pat=el('input'),plat=el('select'),pkg=el('select'),del=button('Remove','link',()=>r.remove(),false);
 pat.placeholder='uTorrent* or *Toolbar*';pat.maxLength=120;pat.value=b?b.pattern:'';pat.className='b-pattern';pat.setAttribute('aria-label','Application name pattern');
 for(const [v,t] of [['any','Windows and Linux'],['windows','Windows'],['linux','Linux']])plat.append(new Option(t,v));plat.value=b?b.platform:'any';plat.className='b-platform';
 pkg.append(new Option('Report only',''));for(const p of S.packages)if(p.removable.windows||p.removable.linux)pkg.append(new Option('Remove with '+p.name,p.id));pkg.value=b?b.package:'';pkg.className='b-package';
 r.append(pat,plat,pkg,del);$('pol-blocked').append(r);}
function polScope(){
 const kind=$('pol-scope-kind').value,box=$('pol-scope');box.replaceChildren();box.hidden=kind==='all';
 const list=kind==='clients'?S.clients:kind==='groups'?S.groups:[];const sel=editingPol&&editingPol.scope[kind]||[];
 if(kind!=='all'&&!list.length)box.append(el('span','muted small','None defined yet'));
 for(const x of list){const l=el('label','inline'),cb=el('input');cb.type='checkbox';cb.value=x.id;cb.checked=sel.includes(x.id);l.append(cb,el('span','',x.name));box.append(l);}}
function openPol(p){
 editingPol=p||null;$('pol-title').textContent=p?'Edit '+p.name:'Add a policy';
 $('pol-name').value=p?p.name:'';$('pol-description').value=p&&p.description||'';$('pol-enabled').checked=p?p.enabled:true;
 $('pol-enforce').value=p?p.enforce:'report';$('pol-enforce').querySelector('option[value=auto]').disabled=!S.can.auto;
 $('pol-scope-kind').value=!p||p.scope.all?'all':p.scope.clients?'clients':'groups';polScope();
 $('pol-blocked').replaceChildren();(p?p.blocked:[null]).forEach(blockRow);
 const req=$('pol-required');req.replaceChildren();if(!S.packages.length)req.append(el('span','muted small','Add packages to the library first'));
 for(const k of S.packages){const l=el('label','inline'),cb=el('input');cb.type='checkbox';cb.value=k.id;cb.checked=!!p&&p.required.includes(k.id);l.append(cb,el('span','',k.name));req.append(l);}
 $('pol-dlg').showModal();}
async function savePol(){
 const kind=$('pol-scope-kind').value,ids=[...$('pol-scope').querySelectorAll('input:checked')].map(x=>Number(x.value));
 const blocked=[...$('pol-blocked').querySelectorAll('.sw-block')].map(r=>({pattern:r.querySelector('.b-pattern').value,platform:r.querySelector('.b-platform').value,package:r.querySelector('.b-package').value})).filter(b=>b.pattern.trim());
 const policy={name:$('pol-name').value,description:$('pol-description').value,enabled:$('pol-enabled').checked,enforce:$('pol-enforce').value,
  scope:kind==='all'?{all:true}:{[kind]:ids},blocked,required:[...$('pol-required').querySelectorAll('input:checked')].map(x=>x.value)};
 if(policy.enforce==='auto'&&!confirm('Automatic enforcement removes the applications that are not allowed and installs the required packages on every device this policy covers, without asking. Save?'))return;
 const body={policy};if(editingPol)body.id=editingPol.id;
 if(await send('policy',body,'Saved the policy '+policy.name.trim()))$('pol-dlg').close();}

// ---- changes
function changes(){
 const tb=$('changes'),f=$('chg-search').value.trim().toLowerCase(),k=$('chg-kind').value;
 const rows=S.changes.filter(c=>(!k||c.change===k)&&(!f||(c.host+' '+c.name).toLowerCase().includes(f)));
 if(!rows.length)return empty(tb,5,S.changes.length?'No change matches':'No changes recorded yet');
 tb.replaceChildren();
 for(const c of rows)tb.append(row([when(c.at),c.host,el('span','tag '+(c.change==='removed'?'warn':c.change==='installed'?'ok':''),c.change),c.name,c.change==='updated'?c.old+' → '+c.new:c.new||c.old]));}

// ---- wiring
function select(t){tab=t;for(const b of document.querySelectorAll('.tabs button'))b.setAttribute('aria-selected',String(b.dataset.tab===t));
 for(const s of document.querySelectorAll('[data-view]'))s.hidden=s.dataset.view!==t;}
document.querySelector('.tabs').addEventListener('click',e=>{const b=e.target.closest('button[data-tab]');if(b)select(b.dataset.tab);});
$('app-search').addEventListener('input',()=>{clearTimeout(searchTimer);searchTimer=setTimeout(load,350);});
$('app-platform').addEventListener('change',load);
$('lib-search').addEventListener('input',library);$('dep-filter').addEventListener('change',deployments);
$('vio-policy').addEventListener('change',violations);$('vio-search').addEventListener('input',violations);
$('chg-search').addEventListener('input',changes);$('chg-kind').addEventListener('change',changes);
$('lib-add').addEventListener('click',()=>openPkg(null));$('pkg-cancel').addEventListener('click',()=>$('pkg-dlg').close());$('pkg-save').addEventListener('click',savePkg);
$('pkg-preset').append(new Option('(empty)',''));PRESETS.forEach((p,i)=>$('pkg-preset').append(new Option(p.name,String(i))));
$('pkg-preset').addEventListener('change',()=>{const p=PRESETS[Number($('pkg-preset').value)];if(!$('pkg-preset').value||!p)return;
 $('pkg-name').value=p.name;$('pkg-category').value=p.category;$('pkg-description').value='';fillPlatform('pkg-w',p.windows);fillPlatform('pkg-l',p.linux);});
$('dep-op').addEventListener('change',deployList);$('dep-scope').addEventListener('change',deployList);$('dep-search').addEventListener('input',deployList);
$('dep-all').addEventListener('click',()=>{deployShown().forEach(d=>picked.add(d.name));deployList();});$('dep-none').addEventListener('click',()=>{picked.clear();deployList();});
$('dep-cancel').addEventListener('click',()=>$('dep-dlg').close());$('dep-go').addEventListener('click',deploy);
$('pol-add').addEventListener('click',()=>openPol(null));$('pol-cancel').addEventListener('click',()=>$('pol-dlg').close());$('pol-save').addEventListener('click',savePol);
$('pol-scope-kind').addEventListener('change',polScope);$('pol-block-add').addEventListener('click',()=>blockRow(null));
load();setInterval(()=>{if(!busy&&!document.querySelector('dialog[open]'))load();},20000);
