// Administration › Backups: HyperX RMM's own nightly backup. Update Center (root) serves the data and starts backups.
(()=>{'use strict';
const get=id=>document.getElementById(id);
if(!get('backups'))return;
const H={'X-HX-Update':'1'},API='/updates/api/backup';
let data=null,timer=null,editing=null,cert=null;
function el(tag,props,...kids){const e=document.createElement(tag);for(const[k,v]of Object.entries(props||{})){if(k==='text')e.textContent=v;else if(k==='class')e.className=v;else if(k.startsWith('on'))e.addEventListener(k.slice(2),v);else if(v!==undefined&&v!==null&&v!==false)e.setAttribute(k,v===true?'':v);}for(const k of kids)if(k!=null)e.append(k);return e;}
const size=n=>{if(n==null)return '-';const u=['bytes','KB','MB','GB','TB'];let i=0;while(n>=1024&&i<4){n/=1024;i++;}return (i?n.toFixed(1):n)+' '+u[i];};
const when=t=>t?new Date(t*1000).toLocaleString([], {dateStyle:'medium',timeStyle:'short'}):'-';
const ago=t=>{if(!t)return 'never';const h=(Date.now()/1000-t)/3600;return h<1?`${Math.max(1,Math.round(h*60))} min ago`:h<48?`${Math.round(h)} h ago`:`${Math.round(h/24)} days ago`;};
function show(box,text,state){box.textContent=text;box.dataset.state=state||'';box.hidden=!text;}
async function call(body){
  const r=await fetch(API,{method:body?'POST':'GET',headers:body?{...H,'Content-Type':'application/json'}:H,cache:'no-store',credentials:'same-origin',body:body?JSON.stringify(body):undefined});
  const d=await r.json().catch(()=>({}));if(!r.ok){const e=Error(d.error||'Request failed ('+r.status+')');e.data=d;e.status=r.status;throw e;}return d;}
function kpi(label,value,detail,level){return el('div',{class:'card kpi','data-level':level||undefined},el('div',{class:'label',text:label}),el('div',{class:'value',text:value}),el('div',{class:'detail',text:detail||''}));}
function render(d){
  data=d;const s=d.settings,ok=d.last_success,last=d.last_attempt,lev=d.health.level;
  show(get('hx-bk-status'),d.running?'A backup is running now…':d.health.message,d.running?'unknown':lev==='healthy'?'good':lev==='unknown'?'':'warn');
  get('hx-bk-time').textContent=s.enabled?'NIGHTLY':'TURNED OFF';
  const copies=ok&&ok.copies?Object.entries(ok.copies):[];
  get('hx-bk-kpis').replaceChildren(
    kpi('Last backup',ok?ago(ok.finished):'none yet',ok?when(ok.finished):'',ok?lev:'unknown'),
    kpi('Size',ok?size(ok.size):'-',ok?`${ok.files} files, ${ok.databases} databases`:''),
    kpi('Kept on this server',String(d.archives.length),`up to ${s.keep}`),
    kpi('Copies',copies.length?copies.filter(([,v])=>v.ok).length+' of '+copies.length+' sent':Object.keys(s.targets).length?'waiting':'none set up',
        copies.filter(([,v])=>!v.ok).map(([k,v])=>`${(d.kinds.find(x=>x.kind===k)||{}).label||k}: ${v.message}`).join('; '),copies.some(([,v])=>!v.ok)?'warning':undefined));
  if(last&&last.ok===false)get('hx-bk-kpis').append(kpi('Last attempt failed',when(last.finished),last.error,'critical'));
  if(document.activeElement?.closest('#hx-bk-settings')==null){get('hx-bk-enabled').checked=s.enabled;get('hx-bk-keep').value=s.keep;get('hx-bk-age').value=s.max_age_hours;}
  get('hx-bk-run').disabled=d.running;get('hx-bk-keyid').textContent=d.key_id||'not created yet';get('hx-bk-dir').textContent=s.directory;
  const rows=d.archives.map(a=>el('tr',{},el('td',{},el('code',{text:a.name})),el('td',{text:when(a.created)}),el('td',{text:size(a.size)}),el('td',{text:a.damaged?'Damaged header':a.version||'-'})));
  get('hx-bk-list').replaceChildren(rows.length?el('table',{},el('thead',{},el('tr',{},...['File','Made','Size','HyperX RMM'].map(t=>el('th',{text:t})))),el('tbody',{},...rows)):el('div',{class:'empty',text:'No backups yet. Back up now, or wait for the nightly run.'}));
  get('hx-bk-targets').replaceChildren(...d.kinds.map(k=>{
    const t=s.targets[k.kind],c=ok&&ok.copies&&ok.copies[k.kind];
    return el('div',{class:'card hx-bk-target','data-level':t?(c?(c.ok?'healthy':'critical'):'unknown'):undefined},
      el('div',{class:'row'},el('span',{class:'name',text:k.label}),el('span',{class:'status',text:t?'SET UP':'NOT SET UP'})),
      el('p',{class:'detail',text:t?t.where+(t.keep?` · keeps ${t.keep}`:''):({s3:'Amazon S3 or any S3-compatible storage.',synology:'A shared folder on a Synology NAS (File Station).',pbs:'Proxmox Backup Server through proxmox-backup-client.'})[k.kind]}),
      c?el('p',{class:'detail',text:(c.ok?'Last copy: ':'Last copy failed: ')+c.message}):null,
      el('div',{class:'hx-actions'},el('button',{type:'button',class:'button secondary',text:t?'Change':'Set up',onclick:()=>wizard(k)}),
        t?el('button',{type:'button',class:'button secondary',text:'Remove',onclick:()=>remove(k)}):null));}));
  clearTimeout(timer);if(d.running&&location.hash==='#backups')timer=setTimeout(load,4000);}
function wizard(k){
  editing=k;cert=null;const t=data.settings.targets[k.kind]||{};const w=get('hx-bk-wizard');w.hidden=false;
  get('hx-bk-wtitle').textContent=k.label;get('hx-bk-cert').hidden=true;get('hx-bk-trust').checked=false;show(get('hx-bk-wstatus'),'');
  get('hx-bk-whelp').textContent=({s3:'The access key needs to write, list and delete objects in the bucket (or folder). Leave the endpoint blank for Amazon S3.',
    synology:'Use a DSM account without two-factor sign-in that may use File Station and write to this folder only.',
    pbs:'Needs proxmox-backup-client on this server and an API token with the DatastoreBackup role on the datastore. Older backups beyond the number kept are pruned.'})[k.kind];
  get('hx-bk-form').replaceChildren(...k.fields.map(f=>el('label',{class:'hx-bk-field'},el('strong',{text:f.label}),
    el('input',{name:f.name,type:f.secret?'password':'text',spellcheck:'false',autocomplete:'off',placeholder:f.secret&&t.kind?'unchanged':'',value:f.secret?'':(t[f.name]??'')}))));
  w.scrollIntoView({behavior:'smooth',block:'start'});}
async function remove(k){
  if(!confirm(`Stop copying backups to ${k.label}? Copies already made stay there.`))return;
  try{render(await call({action:'remove-target',kind:k.kind}));}catch(e){show(get('hx-bk-status'),e.message,'warn');}}
get('hx-bk-wcancel').addEventListener('click',()=>{get('hx-bk-wizard').hidden=true;editing=null;});
get('hx-bk-wsave').addEventListener('click',async()=>{
  if(!editing)return;const b=get('hx-bk-wsave'),st=get('hx-bk-wstatus');b.disabled=true;show(st,'Testing the connection…','unknown');
  const settings=Object.fromEntries([...get('hx-bk-form').elements].filter(i=>i.name).map(i=>[i.name,i.value.trim()]));
  const body={action:'target',kind:editing.kind,settings};if(cert&&get('hx-bk-trust').checked)body.trust=cert.sha256;
  try{const d=await call(body);get('hx-bk-wizard').hidden=true;editing=null;render(d);show(get('hx-bk-status'),d.saved,'good');}
  catch(e){if(e.status===409&&e.data.certificate){cert=e.data.certificate;get('hx-bk-cert').hidden=false;
      get('hx-bk-certtext').textContent=`${e.message}. SHA-256 fingerprint: ${cert.sha256.match(/../g).join(':').toUpperCase()}${cert.subject?' · '+cert.subject:''}${cert.notafter?' · valid until '+cert.notafter:''}`;}
    show(st,e.message,'warn');}
  finally{b.disabled=false;}});
get('hx-bk-run').addEventListener('click',async()=>{
  get('hx-bk-run').disabled=true;try{render(await call({action:'run'}));}catch(e){show(get('hx-bk-status'),e.message,'warn');get('hx-bk-run').disabled=false;}});
get('hx-bk-save').addEventListener('click',async()=>{
  try{render(await call({action:'settings',enabled:get('hx-bk-enabled').checked,keep:Number(get('hx-bk-keep').value),max_age_hours:Number(get('hx-bk-age').value)}));
    show(get('hx-bk-status'),'Saved.','good');}catch(e){show(get('hx-bk-status'),e.message,'warn');}});
async function load(){try{render(await call());}catch(e){show(get('hx-bk-status'),e.message,'warn');}}
const seen=()=>{if(location.hash==='#backups')load();};
window.addEventListener('hashchange',seen);seen();
})();
