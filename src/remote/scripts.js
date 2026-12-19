'use strict';/* HX SCRIPT LIBRARY 1.1.0: saved scripts with typed parameters and versions, starter scripts, host groups, runs,
 * per-device output and results summarised across devices. */
const $=id=>document.getElementById(id);
const API='scripts/api/';
let S={scripts:[],groups:[],hosts:[],starter:[],operator:''},cur=null,curGroup=null,runs=[],openRun=null,runTimer=null,dirty=false,versions=[],runDef=null;
const SHELL={powershell:'PowerShell',bash:'Bash'},KIND={windows:'Windows',linux:'Linux',macos:'macOS'};
// HX MACOS MANAGEMENT 1.0: Bash scripts run on Linux and macOS devices.
function kindsNow(){return shellNow()==='bash'?['linux','macos']:['windows'];}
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
function tab(name){for(const b of document.querySelectorAll('[data-tab]'))b.setAttribute('aria-selected',String(b.dataset.tab===name));for(const t of ['scripts','starter','groups','history','secrets'])if($('tab-'+t))$('tab-'+t).hidden=t!==name;if(name==='history')loadRuns();if(name==='starter')renderStarter();if(name==='secrets'&&window.hxVault)window.hxVault.load();}
for(const b of document.querySelectorAll('[data-tab]'))b.onclick=()=>tab(b.dataset.tab);

// ---------------------------------------------------------------------------------------------- state
async function load(keep){
 try{S=await api('state');}catch(e){msg(e.message,true);return;}
 if(S.disabled)msg('Script runs are turned off on the RMM server (script-library.disabled). Saving and history still work.',true);
 renderScripts();renderGroups();renderTargets();renderHosts();renderStarter();handoff();
 $('s-cats').replaceChildren(...[...new Set(S.scripts.map(s=>s.category).filter(Boolean))].sort().map(c=>el('option',{value:c})));
 if(!keep&&!cur&&S.scripts.length)pick(S.scripts[0].id);}

// ---------------------------------------------------------------------------------------------- scripts
function renderScripts(){
 const q=$('s-search').value.trim().toLowerCase(),ul=$('s-list');ul.replaceChildren();
 const list=S.scripts.filter(s=>!q||[s.name,s.description,s.category].join(' ').toLowerCase().includes(q));
 const cats=[...new Set(list.map(s=>s.category||''))].sort((a,b)=>(a===''?1:0)-(b===''?1:0)||a.localeCompare(b));
 for(const c of cats){if(cats.length>1)ul.append(el('li',{class:'cat',text:c||'Other'}));
  for(const s of list.filter(s=>(s.category||'')===c))ul.append(el('li',{class:cur&&cur.id===s.id?'on':'',onclick:()=>pick(s.id)},el('span',{class:'badge '+s.shell,text:s.shell==='bash'?'sh':'ps'}),el('span',{class:'grow'},el('b',{text:s.name}),el('small',{text:'v'+s.version+(s.params.length?' · '+s.params.length+' parameter'+(s.params.length===1?'':'s'):'')+' · '+(s.description||(s.last_run?'Last run '+when(s.last_run):'Never run'))}))));}
 $('s-empty').hidden=S.scripts.length>0;}
async function pick(id){
 if(dirty&&!confirm('Discard unsaved changes to this script?'))return;
 try{cur=await api('script?id='+encodeURIComponent(id));}catch(e){msg(e.message,true);return;}
 $('s-title').textContent=cur.name;$('s-meta').textContent=`Version ${cur.version} · saved ${when(cur.updated)} by ${cur.updated_by}`;
 $('s-name').value=cur.name;$('s-shell').value=cur.shell;$('s-desc').value=cur.description;$('s-body').value=cur.body;$('s-cat').value=cur.category||'';$('s-note').value='';
 setParams(cur.params);$('ver-panel').hidden=true;
 $('s-delete').disabled=$('s-copy').disabled=$('s-versions').disabled=false;dirty=false;size();renderScripts();renderTargets();renderHosts();await renderVersionPick();renderRunParams(cur);}
function blank(){
 if(dirty&&!confirm('Discard unsaved changes to this script?'))return;
 cur=null;dirty=false;$('s-title').textContent='New script';$('s-meta').textContent='';$('s-form').reset();setParams([]);$('ver-panel').hidden=true;$('s-delete').disabled=$('s-copy').disabled=$('s-versions').disabled=true;size();renderScripts();renderHosts();renderVersionPick();renderRunParams(null);$('s-name').focus();}
function size(){const n=new TextEncoder().encode($('s-body').value).length;$('s-size').textContent=(n/1024).toFixed(1)+' KB of 64 KB';$('s-size').className='muted push'+(n>65536?' bad':'');}
$('s-new').onclick=blank;$('s-search').oninput=renderScripts;
for(const id of ['s-name','s-desc','s-body','s-shell','s-cat'])$(id).addEventListener('input',()=>{dirty=true;size();if(id==='s-shell')renderHosts();});
$('s-body').addEventListener('keydown',e=>{if(e.key==='Tab'&&!e.shiftKey&&!e.ctrlKey&&!e.altKey){e.preventDefault();const t=e.target,a=t.selectionStart;t.setRangeText('    ',a,t.selectionEnd,'end');dirty=true;}});
$('s-form').onsubmit=async e=>{e.preventDefault();
 let params;try{params=getParams();}catch(x){msg(x.message,true);return;}
 try{const d=await api('script',{id:cur?cur.id:undefined,name:$('s-name').value,shell:$('s-shell').value,description:$('s-desc').value,body:$('s-body').value,category:$('s-cat').value,params,note:$('s-note').value});
  dirty=false;await load(true);await pick(d.id);msg(`Script saved (version ${cur.version}).`);}catch(x){msg(x.message,true);}};
$('s-copy').onclick=()=>{if(!cur)return;const base=$('s-name').value;cur=null;dirty=true;$('s-name').value=(base+' (copy)').slice(0,80);$('s-title').textContent='New script';$('s-meta').textContent='Duplicate: save to keep it';$('s-delete').disabled=$('s-copy').disabled=$('s-versions').disabled=true;$('ver-panel').hidden=true;renderScripts();renderHosts();renderVersionPick();renderRunParams(null);$('s-name').focus();};
$('s-delete').onclick=async()=>{if(!cur||!confirm(`Delete the script "${cur.name}"? Its run history is kept.`))return;
 try{await api('script/delete',{id:cur.id});dirty=false;cur=null;blank();await load(true);msg('Script deleted.');}catch(x){msg(x.message,true);}};

// ---------------------------------------------------------------------------------------------- run panel
function shellNow(){return $('s-shell').value;}
function renderTargets(){
 const sel=$('r-target'),old=sel.value;sel.replaceChildren(el('option',{value:'',text:'Chosen below'}));
 for(const kind of kindsNow())sel.append(el('option',{value:'all:'+kind,text:'All '+KIND[kind]}));
 for(const g of S.groups)sel.append(el('option',{value:'g:'+g.id,text:g.name+' ('+g.hosts.length+')'}));
 if([...sel.options].some(o=>o.value===old))sel.value=old;}
// HX BULK ACTIONS 1.0: devices selected on Devices › All devices arrive here selected (taken once, within 10 minutes).
let bulkWant=null;
function handoff(){let d=null;try{d=JSON.parse(sessionStorage.getItem('hx-bulk-hosts')||'null');sessionStorage.removeItem('hx-bulk-hosts');}catch{}
 if(!d||!Array.isArray(d.hosts)||!(Date.now()-d.at<600000))return;
 const want=new Set(d.hosts.filter(n=>typeof n==='string').slice(0,100));bulkWant=want;$('r-target').value='';let n=0;
 for(const i of $('r-hosts').querySelectorAll('input[type=checkbox]')){const on=want.has(i.value)&&!i.disabled;i.checked=on;n+=on?1:0;}
 count();msg(`${n} of ${want.size} device${want.size===1?'':'s'} from All devices selected`+(n<want.size?' (the others are offline, busy or run another shell)':'')+'. Choose a script, then Run.');}
function chosen(){return [...$('r-hosts').querySelectorAll('input:checked')].map(i=>i.value);}
function renderHosts(){
 const box=$('r-hosts'),keep=new Set([...chosen(),...(bulkWant||[])]),q=$('r-filter').value.trim().toUpperCase(),kinds=kindsNow(),t=$('r-target').value;
 let pre=null;if(t.startsWith('all:'))pre=new Set(S.hosts.filter(h=>h.kind===t.slice(4)).map(h=>h.name));else if(t.startsWith('g:')){const g=S.groups.find(x=>'g:'+x.id===t);pre=new Set(g?g.hosts:[]);}
 box.replaceChildren();
 const list=S.hosts.filter(h=>kinds.includes(h.kind)||(pre&&pre.has(h.name)));
 const missing=pre?[...pre].filter(n=>!S.hosts.some(h=>h.name===n)):[];
 for(const h of list){const ready=!!h.shell&&h.shell===shellNow()&&!h.busy;const why=h.busy?'Busy with another run':h.shell&&h.shell!==shellNow()?KIND[h.kind]+' device':h.reason;
  const on=pre?pre.has(h.name)&&ready:keep.has(h.name)&&ready;
  const row=el('label',{class:'host'+(ready?'':' off'),hidden:!!(q&&!h.name.includes(q)),title:why||''},el('input',{type:'checkbox',value:h.name,checked:on,disabled:!ready,onchange:()=>{$('r-target').value='';count();}}),el('span',{class:'dot '+(ready?'ok':h.online?'warn':'down')}),el('b',{text:h.name}),el('small',{text:ready?(KIND[h.kind]+(h.version?' · agent '+h.version:'')):why}));
  box.append(row);}
 for(const n of missing)box.append(el('label',{class:'host off'},el('input',{type:'checkbox',disabled:true}),el('span',{class:'dot down'}),el('b',{text:n}),el('small',{text:'Not in the agent list'})));
 if(!list.length&&!missing.length)box.append(el('p',{class:'muted',text:'No '+kinds.map(k=>KIND[k]).join(' or ')+' devices enrolled.'}));
 count();}
function count(){const n=chosen().length,ok=!!cur&&!dirty&&!S.disabled&&!!runDef;$('r-run').disabled=!ok||!n;
 $('r-count').textContent=n?`${n} device${n===1?'':'s'} selected`:'Select devices';
 $('r-note').textContent=!cur?'Save the script first.':dirty?'Save your changes first.':`${SHELL[cur.shell]} · runs as ${cur.shell==='bash'?'root':'SYSTEM'}`;}
$('r-target').onchange=renderHosts;$('r-filter').oninput=renderHosts;
$('r-all').onclick=()=>{for(const i of $('r-hosts').querySelectorAll('input:not(:disabled)'))if(!i.closest('label').hidden)i.checked=true;$('r-target').value='';count();};
$('r-none').onclick=()=>{bulkWant=null;for(const i of $('r-hosts').querySelectorAll('input'))i.checked=false;$('r-target').value='';count();};
$('r-run').onclick=async()=>{
 const hosts=chosen();if(!cur||!hosts.length)return;
 const t=$('r-target'),label=t.value?t.options[t.selectedIndex].text.replace(/ \(\d+\)$/,''):'';
 const limit=+$('r-timeout').value;let params;
 try{params=runValues();}catch(x){msg(x.message,true);return;}
 const v=runDef.version,pv=Object.entries(params).map(([k,x])=>`${k} = ${x===''?'(empty)':x}`).join('\n');
 if(!confirm(`Run "${runDef.name}" (version ${v}) as ${runDef.shell==='bash'?'root':'SYSTEM'} on ${hosts.length} device${hosts.length===1?'':'s'}?\n\n${hosts.slice(0,12).join(', ')}${hosts.length>12?' …':''}\n\n${pv?pv+'\n\n':''}Time limit: ${dur(limit)}`))return;
 $('r-run').disabled=true;
 try{const d=await api('run',{script:cur.id,hosts,timeout:limit,target:label,confirm:true,params,version:v===cur.version?undefined:v});msg('Run started.');tab('history');showRun(d.id);load(true);}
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
 const list=runs.filter(r=>!q||[r.script_name,r.target,r.operator,SHELL[r.shell],paramText(r.params)].join(' ').toLowerCase().includes(q));
 for(const r of list)tb.append(el('tr',{class:openRun===r.id?'on':'',onclick:()=>showRun(r.id)},el('td',{text:when(r.created)}),el('td',{},el('span',{class:'badge '+r.shell,text:r.shell==='bash'?'sh':'ps'}),' ',el('b',{text:r.script_name}),Object.keys(r.params||{}).length?el('small',{class:'pv',text:paramText(r.params)}):null),el('td',{text:r.version?'v'+r.version:'—'}),el('td',{text:r.target+' ('+r.total+')'}),el('td',{text:r.operator}),el('td',{},result(r)),el('td',{text:r.finished?dur(r.finished-r.created):'…'})));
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
 const meta=el('p',{class:'muted',text:`Started ${when(r.created)} by ${r.operator}${r.client?' from '+r.client:''} · ${r.version?'version '+r.version+' · ':''}${r.target} · time limit ${dur(r.timeout)} · ${r.state==='running'?'running':r.state==='done'?'finished '+when(r.finished):r.state}`});
 const pv=Object.keys(r.params||{}).length?el('p',{class:'muted'},el('b',{text:'Parameters: '}),paramText(r.params)):null;
 const tb=el('tbody');
 for(const h of d.hosts){
  const row=el('tr',{class:'clickable',onclick:()=>{const o=row.nextSibling;o.hidden=!o.hidden;}},el('td',{class:'hostname',text:h.host}),el('td',{},el('span',{class:'st '+h.state,text:STATE[h.state]||h.state})),el('td',{text:h.exit_code==null?'—':String(h.exit_code)}),el('td',{text:h.started?dur((h.finished||Date.now()/1000)-h.started):'—'}),el('td',{class:'why',text:h.message||(h.output_bytes?(h.output_bytes/1024).toFixed(1)+' KB output':'')}));
  const pre=el('pre',{text:h.output||(h.state==='queued'?'Waiting for a free slot…':h.state==='running'?'Running…':'(no output)')});
  const out=el('tr',{class:'out','data-host':h.host,hidden:!open.has(h.host)},el('td',{colspan:'5'},pre,h.output?el('a',{href:API+'output?id='+encodeURIComponent(r.id)+'&host='+encodeURIComponent(h.host),download:''},'Download output'):null));
  tb.append(row,out);}
 const script=el('details',{},el('summary',{text:`Script as run (sha256 ${r.sha256.slice(0,16)}…)`}),el('pre',{text:r.body}));
 const view=box.dataset.view||'summary',tabs=el('div',{class:'row subtabs'},...[['summary','Summary'],['devices','Devices']].map(([k,t])=>el('button',{type:'button',class:k===view?'':'secondary',onclick:()=>{box.dataset.view=k;showRun(id,true);}},t)),
  el('button',{type:'button',class:'secondary push',onclick:()=>csv(d)},'Export CSV'));
 const devices=el('div',{class:'tablewrap'},el('table',{},el('thead',{},el('tr',{},...['Device','Result','Exit code','Duration','Details'].map(t=>el('th',{text:t})))),tb));
 box.replaceChildren(head,meta,pv,tabs,view==='summary'?summary(d):devices,script);
 box.hidden=false;renderRuns();
 if(r.state==='running')runTimer=setTimeout(()=>{if(openRun===id){showRun(id,true);loadRuns();}},2500);}

// ---------------------------------------------------------------------------------------------- parameters (1.1.0)
const PTYPE={string:'Text',text:'Long text',integer:'Number',boolean:'Yes / no',choice:'Choice'};
const paramText=p=>Object.entries(p||{}).map(([k,v])=>`${k}=${v==null?'':String(v).replace(/\n/g,' ').slice(0,40)}`).join(', ');
function paramRow(p={}){
 const name=el('input',{class:'pname',maxlength:32,placeholder:'Name',value:p.name||'',pattern:'[A-Za-z][A-Za-z0-9]{0,31}','aria-label':'Parameter name'});
 const label=el('input',{maxlength:60,placeholder:'Label (optional)',value:p.label||'','aria-label':'Parameter label'});
 const type=el('select',{'aria-label':'Parameter type'},...Object.entries(PTYPE).map(([k,t])=>el('option',{value:k,text:t,selected:k===(p.type||'string')})));
 const req=el('input',{type:'checkbox',checked:!!p.required});
 const def=el('input',{maxlength:1024,placeholder:'Default',value:p.default==null?'':String(p.default),'aria-label':'Default value'});
 const choices=el('input',{maxlength:3000,placeholder:'Choices, comma separated',value:(p.choices||[]).join(', '),'aria-label':'Choices'});
 const min=el('input',{type:'number',placeholder:'Min',value:p.min==null?'':p.min,class:'num','aria-label':'Minimum'}),max=el('input',{type:'number',placeholder:'Max',value:p.max==null?'':p.max,class:'num','aria-label':'Maximum'});
 const desc=el('input',{class:'pdesc',maxlength:200,placeholder:'Help text (optional)',value:p.description||'','aria-label':'Help text'});
 const row=el('div',{class:'prow'},name,label,type,el('label',{class:'inline'},req,'Required'),def,choices,min,max,desc,
  el('button',{type:'button',class:'secondary x',title:'Move up',onclick:()=>{if(row.previousElementSibling){row.parentNode.insertBefore(row,row.previousElementSibling);dirty=true;count();}}},'↑'),
  el('button',{type:'button',class:'danger x',title:'Remove parameter',onclick:()=>{row.remove();dirty=true;paramHelp();count();}},'✕'));
 const show=()=>{choices.hidden=type.value!=='choice';min.hidden=max.hidden=type.value!=='integer';def.placeholder=type.value==='boolean'?'Default: true or false':'Default';};
 type.onchange=show;show();
 row.addEventListener('input',()=>{dirty=true;paramHelp();count();});
 row.get=()=>{const t=type.value,o={name:name.value.trim(),label:label.value.trim(),type:t,required:req.checked,description:desc.value.trim()};
  let v=def.value;
  if(t==='choice')o.choices=choices.value.split(',').map(x=>x.trim()).filter(Boolean);
  if(t==='integer'){o.min=min.value===''?null:+min.value;o.max=max.value===''?null:+max.value;if(v.trim()!==''){if(!/^-?\d+$/.test(v.trim()))throw Error(`Parameter ${o.name||'?'}: the default must be a whole number`);v=+v.trim();}}
  if(t==='boolean'&&v!==''){v=v.trim().toLowerCase();if(!['true','false'].includes(v))throw Error(`Parameter ${o.name||'?'}: the default is true or false`);v=v==='true';}
  if(v!=='')o.default=v;return o;};
 return row;}
function setParams(list){$('p-list').replaceChildren(...(list||[]).map(paramRow));paramHelp();}
function getParams(){return [...$('p-list').children].map(r=>r.get());}
function paramHelp(){const rows=[...$('p-list').children],n=rows.length,first=n?rows[0].querySelector('.pname').value||'Name':'Name';
 $('p-help').textContent=n?`In the script: ${$('s-shell').value==='bash'?'$'+first:'$'+first} (set before the script runs).`:'No parameters: the script runs as written.';
 $('p-add').disabled=n>=20;}
$('p-add').onclick=()=>{$('p-list').append(paramRow({type:'string'}));dirty=true;paramHelp();count();$('p-list').lastChild.querySelector('input').focus();};
$('s-shell').addEventListener('change',paramHelp);

// The run form: one field per parameter of the version chosen to run.
function renderRunParams(def){
 runDef=def;const box=$('r-params');box.replaceChildren();
 const list=(def&&def.params)||[];box.hidden=!list.length;
 for(const p of list){
  let f;
  if(p.type==='boolean')f=el('input',{type:'checkbox',checked:!!p.default});
  else if(p.type==='choice')f=el('select',{},...(p.required?[]:[el('option',{value:'',text:'(none)'})]),...p.choices.map(c=>el('option',{value:c,text:c,selected:c===p.default})));
  else if(p.type==='text')f=el('textarea',{rows:3,spellcheck:'false'},String(p.default??''));
  else f=el('input',{type:p.type==='integer'?'number':'text',value:p.default??'',min:p.min??false,max:p.max??false,step:p.type==='integer'?1:false,required:p.required,placeholder:p.required?'Required':''});
  f.dataset.param=p.name;f.dataset.type=p.type;if(p.type==='text')f.value=String(p.default??'');
  box.append(el('label',{class:p.type==='boolean'?'inline':'',title:p.description||''},p.type==='boolean'?f:null,(p.label||p.name)+(p.required?' *':''),p.type==='boolean'?null:f,p.description?el('small',{class:'muted',text:p.description}):null));}
 count();}
function runValues(){const out={};
 for(const f of $('r-params').querySelectorAll('[data-param]')){const t=f.dataset.type,n=f.dataset.param;
  if(t==='boolean')out[n]=f.checked;
  else if(t==='integer'){const v=f.value.trim();if(v==='')continue;if(!/^-?\d+$/.test(v))throw Error(`${n} must be a whole number`);out[n]=+v;}
  else out[n]=f.value;}
 return out;}

// ---------------------------------------------------------------------------------------------- versions (1.1.0)
async function renderVersionPick(){
 const sel=$('r-version');sel.replaceChildren();versions=[];
 if(!cur){sel.disabled=true;return;}
 try{versions=(await api('versions?id='+encodeURIComponent(cur.id))).versions;}catch(e){versions=[];}
 sel.disabled=false;
 for(const v of versions.filter(v=>v.shell===cur.shell))sel.append(el('option',{value:v.version,text:v.version===cur.version?`Latest (v${v.version})`:`v${v.version} · ${when(v.saved)}`}));
 if(!sel.options.length)sel.append(el('option',{value:cur.version,text:`Latest (v${cur.version})`}));}
$('r-version').onchange=async()=>{const v=+$('r-version').value;
 if(!cur)return;if(v===cur.version){renderRunParams(cur);return;}
 try{renderRunParams(await api(`version?id=${encodeURIComponent(cur.id)}&v=${v}`));msg(`Version ${v} will run, with its own parameters.`);}catch(e){msg(e.message,true);}};
async function showVersions(){
 if(!cur)return;const p=$('ver-panel');
 try{versions=(await api('versions?id='+encodeURIComponent(cur.id))).versions;}catch(e){msg(e.message,true);return;}
 $('ver-title').textContent=`Versions of ${cur.name}`;$('ver-view').hidden=true;
 $('ver-rows').replaceChildren(...versions.map(v=>el('tr',{},el('td',{},el('b',{text:'v'+v.version}),v.version===cur.version?el('span',{class:'st success',text:'current'}):null),el('td',{text:when(v.saved)}),el('td',{text:v.saved_by}),el('td',{class:'why',text:v.note||''}),el('td',{text:String(v.runs)}),
  el('td',{},el('button',{type:'button',class:'secondary',onclick:()=>viewVersion(v.version)},'View and compare'),v.version===cur.version?null:el('button',{type:'button',class:'secondary restore',onclick:()=>restore(v.version)},'Restore')))));
 p.hidden=false;p.scrollIntoView({block:'nearest'});}
async function viewVersion(n){
 let v;try{v=await api(`version?id=${encodeURIComponent(cur.id)}&v=${n}`);}catch(e){msg(e.message,true);return;}
 const box=$('ver-view'),others=versions.filter(x=>x.version!==n),against=el('select',{'aria-label':'Compare with'},el('option',{value:'',text:'Show the script only'}),...others.map(x=>el('option',{value:x.version,text:'Compare with v'+x.version+(x.version===cur.version?' (current)':''),selected:x.version===(n===cur.version?(others[0]||{}).version:cur.version)})));
 const out=el('div');
 const draw=async()=>{
  if(!against.value){out.replaceChildren(el('pre',{class:'code',text:v.body}));return;}
  let w;try{w=await api(`version?id=${encodeURIComponent(cur.id)}&v=${against.value}`);}catch(e){msg(e.message,true);return;}
  const [a,b]=+against.value<n?[w,v]:[v,w];
  const meta=[];for(const k of ['name','description','shell','category'])if(a[k]!==b[k])meta.push(`${k}: “${a[k]}” → “${b[k]}”`);
  if(JSON.stringify(a.params)!==JSON.stringify(b.params))meta.push(`parameters: ${a.params.map(p=>p.name).join(', ')||'none'} → ${b.params.map(p=>p.name).join(', ')||'none'}`);
  out.replaceChildren(el('p',{class:'muted',text:`Changes from v${a.version} to v${b.version}`+(meta.length?' · '+meta.join(' · '):'')}),diffView(a.body,b.body));};
 against.onchange=draw;
 box.replaceChildren(el('div',{class:'row head'},el('h2',{class:'grow',text:`v${v.version} · saved ${when(v.saved)} by ${v.saved_by}`}),against,
  v.version===cur.version?null:el('button',{type:'button',class:'secondary restore',onclick:()=>restore(v.version)},'Restore this version')),v.note?el('p',{class:'muted',text:v.note}):null,out);
 box.hidden=false;await draw();}
function diffView(a,b){
 const A=a.split('\n'),B=b.split('\n'),n=A.length,m=B.length,pre=el('pre',{class:'code diff'});
 if(n*m>4e6){pre.textContent='These versions are too long to compare here.';return pre;}
 const L=new Uint32Array((n+1)*(m+1)),W=m+1;
 for(let i=n-1;i>=0;i--)for(let j=m-1;j>=0;j--)L[i*W+j]=A[i]===B[j]?L[(i+1)*W+j+1]+1:Math.max(L[(i+1)*W+j],L[i*W+j+1]);
 let i=0,j=0,changed=0;const line=(cls,t)=>pre.append(el('span',{class:cls,text:t+'\n'}));
 while(i<n||j<m){
  if(i<n&&j<m&&A[i]===B[j]){line('same','  '+A[i]);i++;j++;}
  else if(i<n&&(j>=m||L[(i+1)*W+j]>=L[i*W+j+1])){line('del','- '+A[i]);i++;changed++;}
  else{line('add','+ '+B[j]);j++;changed++;}}
 if(!changed)pre.replaceChildren(el('span',{class:'same',text:'The scripts are the same.'}));
 return pre;}
async function restore(n){
 if(dirty&&!confirm('Discard unsaved changes to this script?'))return;
 if(!confirm(`Restore version ${n} of "${cur.name}"? It is saved again as the newest version; nothing is lost.`))return;
 try{const d=await api('script/restore',{id:cur.id,version:n});dirty=false;await load(true);await pick(d.id);await showVersions();msg(`Version ${n} restored as version ${cur.version}.`);}catch(x){msg(x.message,true);}}
$('s-versions').onclick=showVersions;$('ver-close').onclick=()=>{$('ver-panel').hidden=true;};

// ---------------------------------------------------------------------------------------------- starter scripts (1.1.0)
function renderStarter(){
 const q=$('st-search').value.trim().toLowerCase(),sh=$('st-shell').value,tb=$('st-rows');tb.replaceChildren();
 const list=(S.starter||[]).filter(e=>(!sh||e.shell===sh)&&(!q||[e.name,e.description,e.category].join(' ').toLowerCase().includes(q)));
 for(const e of list){
  const mine=e.script&&S.scripts.find(s=>s.id===e.script);
  tb.append(el('tr',{class:'clickable',onclick:ev=>{if(ev.target.tagName!=='BUTTON')previewStarter(e.key);}},
   el('td',{},el('span',{class:'badge '+e.shell,text:e.shell==='bash'?'sh':'ps'}),' ',el('b',{text:e.name}),el('div',{class:'muted',text:e.description})),
   el('td',{text:e.category}),el('td',{text:e.params?String(e.params):'—'}),
   el('td',{},mine?el('a',{href:'#',onclick:ev=>{ev.preventDefault();tab('scripts');pick(mine.id);}},mine.name):el('span',{class:'muted',text:'Not added'}),e.update?el('span',{class:'st timeout',text:'update available'}):null),
   el('td',{},!mine?el('button',{type:'button',class:'st-add',onclick:()=>addStarter([e.key])},'Add'):e.update?el('button',{type:'button',class:'st-add secondary',onclick:()=>addStarter([e.key])},'Update'):null)));}
 $('st-empty').hidden=(S.starter||[]).length>0;
 const fresh=(S.starter||[]).filter(e=>!e.script);$('st-add-all').disabled=!fresh.length;$('st-add-all').textContent=fresh.length?`Add all new (${fresh.length})`:'All added';}
async function previewStarter(key){
 let e;try{e=await api('starter/script?key='+encodeURIComponent(key));}catch(x){msg(x.message,true);return;}
 const box=$('st-view');
 box.replaceChildren(el('div',{class:'row head'},el('h2',{class:'grow'},el('span',{class:'badge '+e.shell,text:e.shell==='bash'?'sh':'ps'}),' '+e.name),el('button',{type:'button',class:'secondary',onclick:()=>{box.hidden=true;}},'Close')),
  el('p',{class:'muted',text:`${e.description} · starter version ${e.version}`}),
  e.params.length?el('p',{class:'muted'},el('b',{text:'Parameters: '}),e.params.map(p=>`${p.label||p.name} (${PTYPE[p.type]}${p.default!=null?', default '+p.default:''}${p.required?', required':''})`).join(' · ')):null,
  el('pre',{class:'code',text:e.body}));
 box.hidden=false;box.scrollIntoView({block:'nearest'});}
async function addStarter(keys){
 try{const d=await api('starter/import',{keys});await load(true);
  const bits=[];if(d.added.length)bits.push(`${d.added.length} added`);if(d.updated.length)bits.push(`${d.updated.length} updated`);if(d.skipped.length)bits.push(`${d.skipped.length} skipped (${d.skipped.slice(0,2).map(x=>x.reason).join('; ')})`);
  msg('Starter scripts: '+(bits.join(', ')||'nothing to do')+'.',!d.added.length&&!d.updated.length);}catch(x){msg(x.message,true);}}
$('st-search').oninput=renderStarter;$('st-shell').onchange=renderStarter;
$('st-add-all').onclick=()=>{const keys=(S.starter||[]).filter(e=>!e.script).map(e=>e.key);if(keys.length&&confirm(`Add ${keys.length} starter scripts to your library?`))addStarter(keys);};

// ---------------------------------------------------------------------------------------------- run summary (1.1.0)
function summary(d){
 const box=el('div',{class:'summary'}),hosts=d.hosts.length,done=d.hosts.filter(h=>!['queued','running'].includes(h.state)).length;
 if(done<hosts)box.append(el('p',{class:'muted',text:`${done} of ${hosts} devices finished; the summary fills in as devices finish.`}));
 if(d.results.length){
  const keys=d.results.map(r=>r.key),by={};for(const h of d.hosts)by[h.host]=h.results||{};
  box.append(el('h3',{text:'Results'}),el('div',{class:'chips'},...d.results.map(r=>el('div',{class:'chip'},el('b',{text:r.key+': '}),...r.values.slice(0,6).map(v=>el('span',{class:'val',title:v.hosts.join(', '),text:`${v.value||'(empty)'} ×${v.hosts.length}`})),r.values.length>6?el('span',{class:'muted',text:` +${r.values.length-6} more`}):null))),
   el('div',{class:'tablewrap results'},el('table',{},el('thead',{},el('tr',{},el('th',{text:'Device'}),el('th',{text:'Result'}),...keys.map(k=>el('th',{text:k})))),
    el('tbody',{},...d.hosts.map(h=>el('tr',{},el('td',{class:'hostname',text:h.host}),el('td',{},el('span',{class:'st '+h.state,text:STATE[h.state]||h.state})),...keys.map(k=>el('td',{text:by[h.host][k]??''}))))))));}
 box.append(el('h3',{text:d.groups.length>1?`${d.groups.length} different outcomes`:'Outcome'}));
 for(const g of d.groups){
  const list=g.hosts.length>12?el('details',{},el('summary',{text:`${g.hosts.length} devices: ${g.hosts.slice(0,6).join(', ')} …`}),el('p',{text:g.hosts.join(', ')})):el('p',{class:'hostlist',text:g.hosts.join(', ')});
  box.append(el('div',{class:'group'},el('div',{class:'row'},el('span',{class:'st '+g.state,text:STATE[g.state]||g.state}),g.exit_code!=null?el('span',{class:'muted',text:'exit '+g.exit_code}):null,el('b',{text:g.hosts.length+' device'+(g.hosts.length===1?'':'s')}),g.message?el('span',{class:'muted',text:g.message}):null),
   list,g.sample?el('details',{},el('summary',{text:'Output'+(g.truncated?' (start)':'')}),el('pre',{text:g.sample})):null));}
 if(!d.groups.length&&done===hosts)box.append(el('p',{class:'muted',text:'No device finished.'}));
 return box;}
function csv(d){
 const keys=d.results.map(r=>r.key),q=v=>{v=v==null?'':String(v);if(/^[=+\-@\t\r]/.test(v)&&!/^-?\d+(\.\d+)?$/.test(v))v="'"+v;return /[",\n\r]/.test(v)?'"'+v.replace(/"/g,'""')+'"':v;};
 const rows=[['device','result','exit_code','started','finished','seconds','message',...keys]];
 for(const h of d.hosts)rows.push([h.host,h.state,h.exit_code,h.started?new Date(h.started*1000).toISOString():'',h.finished?new Date(h.finished*1000).toISOString():'',h.started&&h.finished?Math.round(h.finished-h.started):'',h.message,...keys.map(k=>(h.results||{})[k])]);
 const blob=new Blob([rows.map(r=>r.map(q).join(',')).join('\r\n')+'\r\n'],{type:'text/csv'}),a=el('a',{href:URL.createObjectURL(blob),download:`${d.run.script_name.replace(/[^A-Za-z0-9._-]+/g,'-').slice(0,60)}-${d.run.id}.csv`});
 document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(a.href),1000);}

$('refresh').onclick=()=>{load(true);if(!$('tab-history').hidden)loadRuns();if(openRun)showRun(openRun,true);};
window.addEventListener('beforeunload',e=>{if(dirty){e.preventDefault();e.returnValue='';}});
size();load();
