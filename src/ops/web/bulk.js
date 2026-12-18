/* HX BULK ACTIONS 1.0: Devices › All devices. Select devices in the list (a box per row, one in the header for every
 * shown row), then tag them, add them to a static group, open the Script Library or Patch management with them
 * selected, or export the list as CSV. Saved views keep a search, a status filter and the operating system chips under a name, in this browser.
 * Nothing here changes a device: tags and groups go through POST /api/groups (the same checks as the device page),
 * and a script still runs only after it is chosen and confirmed in the Script Library. */
(()=>{'use strict';
const $=id=>document.getElementById(id);
const NAME=/^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/;
const VIEWS='hx-fleet-views',HANDOFF='hx-bulk-hosts';
const sel=new Set();let bar=null,count=null,head=null,views=null,dlg=null,observing=false;
function h(tag,attrs,...kids){const e=document.createElement(tag);for(const [k,v] of Object.entries(attrs||{})){if(v==null||v===false)continue;if(k==='text')e.textContent=v;else if(k.startsWith('on'))e.addEventListener(k.slice(2),v);else if(v===true)e.setAttribute(k,'');else e.setAttribute(k,v);}for(const c of kids)if(c!=null)e.append(c);return e;}
function rowName(tr){const c=tr.querySelector('td.af-host')||tr.querySelector('td:not(.hx-bulk)');const a=c&&c.querySelector('a');const t=((a||c)?.textContent||'').trim().split(/\s/)[0];return NAME.test(t)?t:null;}
function rows(){return [...($('af-rows')?.querySelectorAll('tr')||[])].filter(tr=>tr.querySelector('td.hx-bulk'));}
function shownNames(){return rows().map(tr=>tr.dataset.hxName).filter(Boolean);}
function note(text,bad){const n=$('hx-bulk-note');if(!n)return;n.textContent=text;n.className='hx-bulk-note'+(bad?' bad':'');clearTimeout(note.t);note.t=setTimeout(()=>{n.textContent='';},8000);}
/* ---- checkboxes on the rows the fleet page draws ---- */
function decorate(){
 const body=$('af-rows');if(!body)return;
 for(const tr of body.querySelectorAll('tr')){
  if(tr.querySelector('td.hx-bulk'))continue;
  const name=rowName(tr);const td=h('td',{class:'hx-bulk'});
  if(name){tr.dataset.hxName=name;td.append(h('input',{type:'checkbox','aria-label':'Select '+name,checked:sel.has(name)||null,onchange:e=>{e.target.checked?sel.add(name):sel.delete(name);sync();}}));}
  tr.prepend(td);}
 sync();}
function sync(){
 const names=shownNames();const on=names.filter(n=>sel.has(n)).length;
 if(head){head.checked=names.length>0&&on===names.length;head.indeterminate=on>0&&on<names.length;}
 for(const tr of rows()){const i=tr.querySelector('td.hx-bulk input');if(i)i.checked=sel.has(tr.dataset.hxName);}
 if(count)count.textContent=sel.size?`${sel.size} selected`+(sel.size>on?` (${sel.size-on} not shown)`:''):'None selected';
 if(bar)for(const b of bar.querySelectorAll('[data-needs-sel]'))b.disabled=!sel.size;}
/* ---- groups API ---- */
async function groups(){const r=await fetch('/api/groups',{cache:'no-store',credentials:'same-origin'});if(!r.ok)throw new Error('Groups unavailable ('+r.status+')');return r.json();}
async function change(body){
 const r=await fetch('/api/groups',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-HX-Groups':'1'},body:JSON.stringify(body)});
 let d={};try{d=await r.json();}catch{}
 if(!r.ok||d.error)throw new Error(d.error||('Refused ('+r.status+')'));return d;}
/* ---- dialogs ---- */
function ask(title,field,go){
 dlg?.remove();
 const err=h('p',{class:'hx-bulk-err',role:'alert'});
 const ok=h('button',{type:'submit',class:'button',text:'Apply to '+sel.size+' device'+(sel.size===1?'':'s')});
 const form=h('form',{method:'dialog',class:'hx-bulk-form'},h('h2',{text:title}),field,err,
  h('div',{class:'hx-bulk-buttons'},h('button',{type:'button',class:'button secondary',text:'Cancel',onclick:()=>dlg.close()}),ok));
 form.addEventListener('submit',async e=>{e.preventDefault();ok.disabled=true;err.textContent='';
  try{await go();dlg.close();}catch(x){err.textContent=x.message;ok.disabled=false;}});
 dlg=h('dialog',{class:'hx-bulk-dialog','aria-label':title},form);document.body.append(dlg);dlg.showModal();field.querySelector('input,select')?.focus();}
function tagDialog(){
 const inp=h('input',{type:'text',maxlength:'40',required:true,placeholder:'Production','aria-label':'Tag'});
 ask('Add a tag',h('label',{class:'hx-bulk-field'},h('span',{text:'Tag (created if new)'}),inp),async()=>{
  const hosts=[...sel];await change({action:'tag_add',tag:inp.value.trim(),hosts});note(`Tag "${inp.value.trim()}" added to ${hosts.length} device${hosts.length===1?'':'s'}.`);});}
async function groupDialog(){
 let S;try{S=await groups();}catch(x){note(x.message,true);return;}
 const statics=(S.groups||[]).filter(g=>g.kind==='static');
 if(!statics.length){note('There is no static group yet. Make one on Devices › Groups & tags.',true);return;}
 const s=h('select',{required:true,'aria-label':'Static group'},h('option',{value:'',text:'Choose a static group…'}),...statics.map(g=>h('option',{value:String(g.id),text:g.name})));
 ask('Add to a static group',h('label',{class:'hx-bulk-field'},h('span',{text:'Group'}),s),async()=>{
  const hosts=[...sel];await change({action:'group_add',id:Number(s.value),hosts});note(`${hosts.length} device${hosts.length===1?'':'s'} added to ${s.options[s.selectedIndex].text}.`);});}
/* ---- Script Library hand-over ---- */
function runScript(){
 const hosts=[...sel].slice(0,100);
 try{sessionStorage.setItem(HANDOFF,JSON.stringify({hosts,at:Date.now()}));}catch{note('Could not hand the selection over (browser storage is off).',true);return;}
 if(sel.size>100)note('The Script Library runs on up to 100 devices at once; the first 100 are selected.');
 location.hash='#scripts';
 const f=document.querySelector('#scripts iframe');
 try{if(f&&f.contentWindow&&f.contentWindow.location.href!=='about:blank')f.contentWindow.location.reload();}catch{}}
/* ---- Patch management hand-over (HX BULK ACTIONS 1.1): scan, install approved updates or restart there ---- */
function patchDevices(){
 try{sessionStorage.setItem('hx-bulk-patch',JSON.stringify({hosts:[...sel].slice(0,500),at:Date.now()}));}catch{note('Could not hand the selection over (browser storage is off).',true);return;}
 location.hash='#patches';
 const f=document.querySelector('#patches iframe');
 try{if(f&&f.contentWindow&&f.contentWindow.location.href!=='about:blank')f.contentWindow.location.reload();}catch{}}
/* ---- CSV ---- */
function csvCell(v){v=String(v??'').replace(/\s+/g,' ').trim();if(/^[=+\-@\t\r]/.test(v))v="'"+v;return /[",\n]/.test(v)?'"'+v.replace(/"/g,'""')+'"':v;}
function exportCsv(){
 const table=$('af-rows')?.closest('table');if(!table)return;
 const cols=[...table.querySelectorAll('thead th')].map((th,i)=>[i,th.textContent.trim()]).filter(([,t])=>t);
 const pick=rows().filter(tr=>!sel.size||sel.has(tr.dataset.hxName));
 const lines=[cols.map(([,t])=>csvCell(t)).join(',')].concat(pick.map(tr=>{const c=tr.children;return cols.map(([i])=>csvCell(c[i]?.textContent)).join(',');}));
 const a=h('a',{href:URL.createObjectURL(new Blob(['\ufeff'+lines.join('\r\n')+'\r\n'],{type:'text/csv'})),download:'devices-'+new Date().toISOString().slice(0,10)+'.csv'});
 document.body.append(a);a.click();setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove();},1000);
 note(`Exported ${pick.length} device${pick.length===1?'':'s'}${sel.size?' (selected)':' (as shown)'}.`);}
async function copyNames(){try{await navigator.clipboard.writeText([...sel].join('\n'));note(`Copied ${sel.size} name${sel.size===1?'':'s'}.`);}catch{note('The browser did not allow copying.',true);}}
/* ---- saved views ---- */
function readViews(){try{const v=JSON.parse(localStorage.getItem(VIEWS)||'{}');return v&&typeof v==='object'&&!Array.isArray(v)?v:{};}catch{return {};}}
function writeViews(v){try{localStorage.setItem(VIEWS,JSON.stringify(v));}catch{}}
function fillViews(){if(!views)return;const v=readViews();views.replaceChildren(h('option',{value:'',text:'Saved views…'}),...Object.keys(v).sort().map(k=>h('option',{value:k,text:k})),h('option',{value:'\u0001save',text:'Save this view…'}),...(Object.keys(v).length?[h('option',{value:'\u0001delete',text:'Delete a view…'})]:[]));}
function applyView(name){
 const v=readViews()[name];if(!v)return;
 const s=$('af-search'),f=$('af-filter');
 if(s){s.value=String(v.search||'');s.dispatchEvent(new Event('input'));}
 if(f&&[...f.options].some(o=>o.value===v.filter)){f.value=v.filter;f.dispatchEvent(new Event('change'));}
 if(['#agents','#agents-windows','#agents-linux'].includes(v.os)&&location.hash!==v.os)location.hash=v.os;}
function onView(){
 const k=views.value;views.value='';
 if(k==='\u0001save'){const n=(prompt('Name for this view (search, status filter and operating system):')||'').trim().slice(0,40);if(!n)return;const v=readViews();
  v[n]={search:$('af-search')?.value||'',filter:$('af-filter')?.value||'all',os:location.hash};writeViews(v);fillViews();note(`View "${n}" saved in this browser.`);return;}
 if(k==='\u0001delete'){const n=(prompt('Name of the view to delete:\n'+Object.keys(readViews()).join('\n'))||'').trim();const v=readViews();if(n&&v[n]){delete v[n];writeViews(v);fillViews();note(`View "${n}" deleted.`);}return;}
 if(k)applyView(k);}
/* ---- set-up ---- */
function build(){
 const body=$('af-rows');if(!body||bar)return;
 const table=body.closest('table'),tr=table.querySelector('thead tr');
 head=h('input',{type:'checkbox','aria-label':'Select every device shown',onchange:e=>{for(const n of shownNames())e.target.checked?sel.add(n):sel.delete(n);sync();}});
 tr.prepend(h('th',{class:'hx-bulk'},head));
 count=h('span',{class:'hx-bulk-count',role:'status',text:'None selected'});
 views=h('select',{'aria-label':'Saved views',class:'hx-bulk-views',onchange:onView});fillViews();
 const btn=(text,fn,extra)=>h('button',Object.assign({type:'button',class:'button secondary',text,onclick:fn},extra||{}));
 bar=h('div',{class:'hx-bulk-bar',role:'toolbar','aria-label':'Selected devices'},count,
  btn('Clear',()=>{sel.clear();sync();},{'data-needs-sel':true}),
  btn('Add tag…',tagDialog,{'data-needs-sel':true,'data-hx-change':true}),
  btn('Add to group…',groupDialog,{'data-needs-sel':true,'data-hx-change':true}),
  btn('Run a script…',runScript,{'data-needs-sel':true,'data-hx-change':true}),
  btn('Patch…',patchDevices,{'data-needs-sel':true,'data-hx-change':true,title:'Open Patch management with these devices selected: scan now or install approved updates'}),
  btn('Copy names',copyNames,{'data-needs-sel':true}),
  btn('Export CSV',exportCsv),views,h('span',{id:'hx-bulk-note',class:'hx-bulk-note','aria-live':'polite'}));
 table.closest('.af-table-wrap').before(bar);
 new MutationObserver(decorate).observe(body,{childList:true});decorate();}
function init(){if(!$('af-rows'))return;build();}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();
window.hxBulk={selected:()=>[...sel],csvCell};
})();
