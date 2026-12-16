'use strict';/* HX SCRIPT LIBRARY 1.0.0: saved scripts, host groups, runs and per-device output. */
const $=id=>document.getElementById(id);
const API='scripts/api/';
let S={scripts:[],groups:[],hosts:[],operator:''},cur=null,curGroup=null,runs=[],openRun=null,runTimer=null,dirty=false;
const SHELL={powershell:'PowerShell',bash:'Bash'},KIND={windows:'Windows',linux:'Linux'};
const STATE={queued:'Waiting',running:'Running',success:'Success',failed:'Failed',timeout:'Timed out',error:'Could not run',cancelled:'Cancelled',skipped:'Skipped',interrupted:'Cut off'};
const el=(tag,props={},...kids)=>{const e=document.createElement(tag);for(const [k,v] of Object.entries(props)){if(k==='class')e.className=v;else if(k==='text')e.textContent=v;else if(k.startsWith('on'))e.addEventListener(k.slice(2),v);else if(v!==false&&v!=null)e.setAttribute(k,v===true?'':v);}e.append(...kids.filter(x=>x!=null));return e;};
const when=t=>t?new Date(t*1000).toLocaleString(undefined,{month:'short',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'}):'—';
const dur=s=>{if(s==null||!isFinite(s))return '—';s=Math.max(0,Math.round(s));const m=Math.floor(s/60),x=s%60;return m>=60?`${Math.floor(m/60)} h ${m%60} min`:m?`${m} min ${x} s`:`${x} s`;};
function msg(t,bad){$('msg').textContent=t||'';$('msg').className=bad?'bad':'';if(t&&!bad)setTimeout(()=>{if($('msg').textContent===t)$('msg').textContent='';},5000);}
async function api(path,body){
 const r=await fetch(API+path,body===undefined?{cache:'no-store',credentials:'same-origin'}:{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
 if(r.status===401){window.top.location.href='/auth/';throw Error('Signed out');}
 let d={};try{d=await r.json();}catch{}
 if(!r.ok)throw Error(d.error||('Request failed ('+r.status+')'));
 return d;}

// ---------------------------------------------------------------------------------------------- tabs
function tab(name){for(const b of document.querySelectorAll('[data-tab]'))b.setAttribute('aria-selected',String(b.dataset.tab===name));for(const t of ['scripts','groups','history','secrets'])if($('tab-'+t))$('tab-'+t).hidden=t!==name;if(name==='history')loadRuns();if(name==='secrets'&&window.hxVault)window.hxVault.load();}
for(const b of document.querySelectorAll('[data-tab]'))b.onclick=()=>tab(b.dataset.tab);

// ---------------------------------------------------------------------------------------------- state
async function load(keep){
 try{S=await api('state');}catch(e){msg(e.message,true);return;}
 if(S.disabled)msg('Script runs are turned off on the RMM server (script-library.disabled). Saving and history still work.',true);
 renderScripts();renderGroups();renderTargets();renderHosts();
 if(!keep&&!cur&&S.scripts.length)pick(S.scripts[0].id);}

// ---------------------------------------------------------------------------------------------- scripts
function renderScripts(){
 const q=$('s-search').value.trim().toLowerCase(),ul=$('s-list');ul.replaceChildren();
 const list=S.scripts.filter(s=>!q||(s.name+' '+s.description).toLowerCase().includes(q));
 for(const s of list){ul.append(el('li',{class:cur&&cur.id===s.id?'on':'',onclick:()=>pick(s.id)},el('span',{class:'badge '+s.shell,text:s.shell==='bash'?'sh':'ps'}),el('span',{class:'grow'},el('b',{text:s.name}),el('small',{text:s.description||(s.last_run?'Last run '+when(s.last_run):'Never run')}))));}
 $('s-empty').hidden=S.scripts.length>0;}
async function pick(id){
 if(dirty&&!confirm('Discard unsaved changes to this script?'))return;
 try{cur=await api('script?id='+encodeURIComponent(id));}catch(e){msg(e.message,true);return;}
 $('s-title').textContent=cur.name;$('s-meta').textContent=`Saved ${when(cur.updated)} by ${cur.updated_by}`;
 $('s-name').value=cur.name;$('s-shell').value=cur.shell;$('s-desc').value=cur.description;$('s-body').value=cur.body;
 $('s-delete').disabled=$('s-copy').disabled=false;dirty=false;size();renderScripts();renderTargets();renderHosts();}
function blank(){
 if(dirty&&!confirm('Discard unsaved changes to this script?'))return;
 cur=null;dirty=false;$('s-title').textContent='New script';$('s-meta').textContent='';$('s-form').reset();$('s-delete').disabled=$('s-copy').disabled=true;size();renderScripts();renderHosts();$('s-name').focus();}
function size(){const n=new TextEncoder().encode($('s-body').value).length;$('s-size').textContent=(n/1024).toFixed(1)+' KB of 64 KB';$('s-size').className='muted push'+(n>65536?' bad':'');}
$('s-new').onclick=blank;$('s-search').oninput=renderScripts;
for(const id of ['s-name','s-desc','s-body','s-shell'])$(id).addEventListener('input',()=>{dirty=true;size();if(id==='s-shell')renderHosts();});
$('s-body').addEventListener('keydown',e=>{if(e.key==='Tab'&&!e.shiftKey&&!e.ctrlKey&&!e.altKey){e.preventDefault();const t=e.target,a=t.selectionStart;t.setRangeText('    ',a,t.selectionEnd,'end');dirty=true;}});
$('s-form').onsubmit=async e=>{e.preventDefault();
 try{const d=await api('script',{id:cur?cur.id:undefined,name:$('s-name').value,shell:$('s-shell').value,description:$('s-desc').value,body:$('s-body').value});
  dirty=false;await load(true);await pick(d.id);msg('Script saved.');}catch(x){msg(x.message,true);}};
$('s-copy').onclick=()=>{if(!cur)return;const base=$('s-name').value;cur=null;dirty=true;$('s-name').value=(base+' (copy)').slice(0,80);$('s-title').textContent='New script';$('s-meta').textContent='Duplicate: save to keep it';$('s-delete').disabled=$('s-copy').disabled=true;renderScripts();renderHosts();$('s-name').focus();};
$('s-delete').onclick=async()=>{if(!cur||!confirm(`Delete the script "${cur.name}"? Its run history is kept.`))return;
 try{await api('script/delete',{id:cur.id});dirty=false;cur=null;blank();await load(true);msg('Script deleted.');}catch(x){msg(x.message,true);}};

// ---------------------------------------------------------------------------------------------- run panel
function shellNow(){return $('s-shell').value;}
function renderTargets(){
 const sel=$('r-target'),old=sel.value;sel.replaceChildren(el('option',{value:'',text:'Chosen below'}));
 const kind=shellNow()==='bash'?'linux':'windows';
 sel.append(el('option',{value:'all:'+kind,text:'All '+KIND[kind]}));
 for(const g of S.groups)sel.append(el('option',{value:'g:'+g.id,text:g.name+' ('+g.hosts.length+')'}));
 if([...sel.options].some(o=>o.value===old))sel.value=old;}
function chosen(){return [...$('r-hosts').querySelectorAll('input:checked')].map(i=>i.value);}
function renderHosts(){
 const box=$('r-hosts'),keep=new Set(chosen()),q=$('r-filter').value.trim().toUpperCase(),kind=shellNow()==='bash'?'linux':'windows',t=$('r-target').value;
 let pre=null;if(t.startsWith('all:'))pre=new Set(S.hosts.filter(h=>h.kind===kind).map(h=>h.name));else if(t.startsWith('g:')){const g=S.groups.find(x=>'g:'+x.id===t);pre=new Set(g?g.hosts:[]);}
 box.replaceChildren();
 const list=S.hosts.filter(h=>h.kind===kind||(pre&&pre.has(h.name)));
 const missing=pre?[...pre].filter(n=>!S.hosts.some(h=>h.name===n)):[];
 for(const h of list){const ready=!!h.shell&&h.shell===shellNow()&&!h.busy;const why=h.busy?'Busy with another run':h.shell&&h.shell!==shellNow()?KIND[h.kind]+' device':h.reason;
  const on=pre?pre.has(h.name)&&ready:keep.has(h.name)&&ready;
  const row=el('label',{class:'host'+(ready?'':' off'),hidden:!!(q&&!h.name.includes(q)),title:why||''},el('input',{type:'checkbox',value:h.name,checked:on,disabled:!ready,onchange:()=>{$('r-target').value='';count();}}),el('span',{class:'dot '+(ready?'ok':h.online?'warn':'down')}),el('b',{text:h.name}),el('small',{text:ready?(KIND[h.kind]+(h.version?' · agent '+h.version:'')):why}));
  box.append(row);}
 for(const n of missing)box.append(el('label',{class:'host off'},el('input',{type:'checkbox',disabled:true}),el('span',{class:'dot down'}),el('b',{text:n}),el('small',{text:'Not in the agent list'})));
 if(!list.length&&!missing.length)box.append(el('p',{class:'muted',text:'No '+KIND[kind]+' devices enrolled.'}));
 count();}
function count(){const n=chosen().length,ok=!!cur&&!dirty&&!S.disabled;$('r-run').disabled=!ok||!n;
 $('r-count').textContent=n?`${n} device${n===1?'':'s'} selected`:'Select devices';
 $('r-note').textContent=!cur?'Save the script first.':dirty?'Save your changes first.':`${SHELL[cur.shell]} · runs as ${cur.shell==='bash'?'root':'SYSTEM'}`;}
$('r-target').onchange=renderHosts;$('r-filter').oninput=renderHosts;
$('r-all').onclick=()=>{for(const i of $('r-hosts').querySelectorAll('input:not(:disabled)'))if(!i.closest('label').hidden)i.checked=true;$('r-target').value='';count();};
$('r-none').onclick=()=>{for(const i of $('r-hosts').querySelectorAll('input'))i.checked=false;$('r-target').value='';count();};
$('r-run').onclick=async()=>{
 const hosts=chosen();if(!cur||!hosts.length)return;
 const t=$('r-target'),label=t.value?t.options[t.selectedIndex].text.replace(/ \(\d+\)$/,''):'';
 const limit=+$('r-timeout').value;
 if(!confirm(`Run "${cur.name}" as ${cur.shell==='bash'?'root':'SYSTEM'} on ${hosts.length} device${hosts.length===1?'':'s'}?\n\n${hosts.slice(0,12).join(', ')}${hosts.length>12?' …':''}\n\nTime limit: ${dur(limit)}`))return;
 $('r-run').disabled=true;
 try{const d=await api('run',{script:cur.id,hosts,timeout:limit,target:label,confirm:true});msg('Run started.');tab('history');showRun(d.id);load(true);}
 catch(x){msg(x.message,true);count();}};

// ---------------------------------------------------------------------------------------------- groups
function renderGroups(){
 const ul=$('g-list');ul.replaceChildren();
 for(const g of S.groups)ul.append(el('li',{class:curGroup&&curGroup.id===g.id?'on':'',onclick:()=>pickGroup(g.id)},el('span',{class:'grow'},el('b',{text:g.name}),el('small',{text:g.hosts.length+' device'+(g.hosts.length===1?'':'s')+' · '+g.hosts.slice(0,4).join(', ')+(g.hosts.length>4?' …':'')}))));
 if(curGroup)curGroup=S.groups.find(g=>g.id===curGroup.id)||null;
 renderGroupHosts();}
function pickGroup(id){curGroup=S.groups.find(g=>g.id===id)||null;$('g-title').textContent=curGroup?curGroup.name:'New group';$('g-meta').textContent=curGroup?`Saved ${when(curGroup.updated)} by ${curGroup.updated_by}`:'';$('g-name').value=curGroup?curGroup.name:'';$('g-delete').disabled=!curGroup;renderGroups();}
function renderGroupHosts(){
 const box=$('g-hosts'),keep=new Set(curGroup?curGroup.hosts:[...box.querySelectorAll('input:checked')].map(i=>i.value)),q=$('g-filter').value.trim().toUpperCase();box.replaceChildren();
 const names=new Set(S.hosts.map(h=>h.name));
 for(const h of S.hosts)box.append(el('label',{class:'host',hidden:!!(q&&!h.name.includes(q))},el('input',{type:'checkbox',value:h.name,checked:keep.has(h.name),onchange:gcount}),el('span',{class:'dot '+(h.online?'ok':'down')}),el('b',{text:h.name}),el('small',{text:KIND[h.kind]})));
 for(const n of keep)if(!names.has(n))box.append(el('label',{class:'host off'},el('input',{type:'checkbox',value:n,checked:true,onchange:gcount}),el('span',{class:'dot down'}),el('b',{text:n}),el('small',{text:'Not in the agent list'})));
 gcount();}
function gcount(){const n=$('g-hosts').querySelectorAll('input:checked').length;$('g-count').textContent=n+' selected';}
$('g-filter').oninput=()=>{const q=$('g-filter').value.trim().toUpperCase();for(const l of $('g-hosts').children)l.hidden=q&&!l.querySelector('b').textContent.includes(q);};
$('g-new').onclick=()=>{curGroup=null;$('g-form').reset();for(const i of $('g-hosts').querySelectorAll('input'))i.checked=false;pickGroup(null);$('g-name').focus();};
$('g-form').onsubmit=async e=>{e.preventDefault();const hosts=[...$('g-hosts').querySelectorAll('input:checked')].map(i=>i.value);
 try{const d=await api('group',{id:curGroup?curGroup.id:undefined,name:$('g-name').value,hosts});await load(true);pickGroup(d.id);msg('Group saved.');}catch(x){msg(x.message,true);}};
$('g-delete').onclick=async()=>{if(!curGroup||!confirm(`Delete the group "${curGroup.name}"? Devices and scripts are not affected.`))return;
 try{await api('group/delete',{id:curGroup.id});curGroup=null;await load(true);pickGroup(null);msg('Group deleted.');}catch(x){msg(x.message,true);}};

// ---------------------------------------------------------------------------------------------- history
function result(r){
 if(r.state==='running')return el('span',{class:'st running',text:`Running · ${r.success+r.failed}/${r.total-r.skipped}`});
 const bits=[];if(r.success)bits.push(el('span',{class:'st success',text:r.success+' ok'}));if(r.failed)bits.push(el('span',{class:'st failed',text:r.failed+' failed'}));if(r.skipped)bits.push(el('span',{class:'st skipped',text:r.skipped+' skipped'}));
 if(r.state==='cancelled')bits.push(el('span',{class:'st cancelled',text:'cancelled'}));if(r.state==='interrupted')bits.push(el('span',{class:'st failed',text:'cut off'}));
 return el('span',{},...bits);}
function renderRuns(){
 const q=$('h-search').value.trim().toLowerCase(),tb=$('h-rows');tb.replaceChildren();
 const list=runs.filter(r=>!q||[r.script_name,r.target,r.operator,SHELL[r.shell]].join(' ').toLowerCase().includes(q));
 for(const r of list)tb.append(el('tr',{class:openRun===r.id?'on':'',onclick:()=>showRun(r.id)},el('td',{text:when(r.created)}),el('td',{},el('span',{class:'badge '+r.shell,text:r.shell==='bash'?'sh':'ps'}),' ',el('b',{text:r.script_name})),el('td',{text:r.target+' ('+r.total+')'}),el('td',{text:r.operator}),el('td',{},result(r)),el('td',{text:r.finished?dur(r.finished-r.created):'…'})));
 $('h-empty').hidden=runs.length>0;$('h-summary').textContent=`${list.length} run${list.length===1?'':'s'} kept`;}
async function loadRuns(){try{runs=(await api('runs')).runs;renderRuns();}catch(e){msg(e.message,true);}}
$('h-search').oninput=renderRuns;
async function showRun(id,quiet){
 clearTimeout(runTimer);openRun=id;const box=$('h-detail');let d;
 try{d=await api('run?id='+encodeURIComponent(id));}catch(e){if(!quiet)msg(e.message,true);return;}
 const r=d.run,open=new Set([...box.querySelectorAll('tr.out:not([hidden])')].map(x=>x.dataset.host));
 const head=el('div',{class:'row head'},el('h2',{class:'grow'},el('span',{class:'badge '+r.shell,text:r.shell==='bash'?'sh':'ps'}),' '+r.script_name),
  r.state==='running'?el('button',{type:'button',class:'danger',onclick:async()=>{if(!confirm('Cancel this run? Scripts still running are stopped on the devices.'))return;try{await api('run/cancel',{id:r.id});msg('Cancelling…');}catch(x){msg(x.message,true);}}},'Cancel run'):null,
  el('button',{type:'button',class:'secondary',onclick:()=>{openRun=null;clearTimeout(runTimer);box.hidden=true;renderRuns();}},'Close'));
 const meta=el('p',{class:'muted',text:`Started ${when(r.created)} by ${r.operator}${r.client?' from '+r.client:''} · ${r.target} · time limit ${dur(r.timeout)} · ${r.state==='running'?'running':r.state==='done'?'finished '+when(r.finished):r.state}`});
 const tb=el('tbody');
 for(const h of d.hosts){
  const row=el('tr',{class:'clickable',onclick:()=>{const o=row.nextSibling;o.hidden=!o.hidden;}},el('td',{class:'hostname',text:h.host}),el('td',{},el('span',{class:'st '+h.state,text:STATE[h.state]||h.state})),el('td',{text:h.exit_code==null?'—':String(h.exit_code)}),el('td',{text:h.started?dur((h.finished||Date.now()/1000)-h.started):'—'}),el('td',{class:'why',text:h.message||(h.output_bytes?(h.output_bytes/1024).toFixed(1)+' KB output':'')}));
  const pre=el('pre',{text:h.output||(h.state==='queued'?'Waiting for a free slot…':h.state==='running'?'Running…':'(no output)')});
  const out=el('tr',{class:'out','data-host':h.host,hidden:!open.has(h.host)},el('td',{colspan:'5'},pre,h.output?el('a',{href:API+'output?id='+encodeURIComponent(r.id)+'&host='+encodeURIComponent(h.host),download:''},'Download output'):null));
  tb.append(row,out);}
 const script=el('details',{},el('summary',{text:`Script as run (sha256 ${r.sha256.slice(0,16)}…)`}),el('pre',{text:r.body}));
 box.replaceChildren(head,meta,el('div',{class:'tablewrap'},el('table',{},el('thead',{},el('tr',{},...['Device','Result','Exit code','Duration','Details'].map(t=>el('th',{text:t})))),tb)),script);
 box.hidden=false;renderRuns();
 if(r.state==='running')runTimer=setTimeout(()=>{if(openRun===id){showRun(id,true);loadRuns();}},2500);}

$('refresh').onclick=()=>{load(true);if(!$('tab-history').hidden)loadRuns();if(openRun)showRun(openRun,true);};
window.addEventListener('beforeunload',e=>{if(dirty){e.preventDefault();e.returnValue='';}});
size();load();
