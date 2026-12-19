'use strict';
// HyperX RMM Update Center 2.0: one cumulative release. Text from releases is always set with textContent.
const $=id=>document.getElementById(id);
let state=null,logJob=null,logOffset=0,busy=false,armed=null,armTimer=null;
const STEP={pending:'○',active:'●',done:'✓',failed:'✕',skipped:'–'};
const RESULT={running:'Running',starting:'Starting',succeeded:'Done',rolled_back:'Rolled back',failed:'Failed',interrupted:'Interrupted',agents_failed:'Agents not published'};

function el(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=text;return e}
function message(s){$('message').textContent=s||''}
function when(t){return t?new Intl.DateTimeFormat(undefined,{dateStyle:'medium',timeStyle:'short'}).format(new Date(typeof t==='number'?t*1000:t)):'—'}
function ago(t){if(!t)return 'never';const s=Math.max(0,Date.now()/1000-t);return s<90?'just now':s<5400?Math.round(s/60)+' min ago':s<129600?Math.round(s/3600)+' h ago':Math.round(s/86400)+' days ago'}
function size(b){return b>1048576?(b/1048576).toFixed(1)+' MB':(b/1024).toFixed(0)+' KB'}

async function api(path,data,raw){
  const headers={'X-HX-Update':'1'},opt={headers,cache:'no-store',credentials:'same-origin'};
  if(data!==undefined){opt.method='POST';if(raw){headers['Content-Type']='application/octet-stream';opt.body=data}else{headers['Content-Type']='application/json';opt.body=JSON.stringify(data)}}
  const r=await fetch('/updates/api/'+path,opt);
  if(r.status===401){window.top.location.href='/auth/';throw Error('Session expired')}
  const j=await r.json().catch(()=>({error:'Update Center did not answer (it may be restarting)'}));
  if(!r.ok)throw Error(j.error||'Request failed');return j;
}

// Two-step confirmation on the same button: first click arms it, second click (within 8 s) acts.
function confirmClick(btn,label,armedLabel,action){
  btn.textContent=label;
  btn.onclick=async()=>{
    if(armed!==btn){disarm();armed=btn;btn.textContent=armedLabel;btn.classList.add('armed');armTimer=setTimeout(()=>{disarm();render()},8000);return}
    disarm();await act(action);
  };
}
function disarm(){clearTimeout(armTimer);if(armed)armed.classList.remove('armed');armed=null}
async function act(fn){if(busy)return;busy=true;message('');document.body.classList.add('busy');try{const v=await fn();if(v&&v.installed)state=v}catch(e){message(e.message)}finally{busy=false;document.body.classList.remove('busy');render()}}

// Changelog notes: "- item" lines become a list, other lines paragraphs.
function notes(text){
  const box=el('div','notes');let ul=null;
  for(const line of (text||'').split('\n')){
    const t=line.trim();
    if(!t){ul=null;continue}
    if(/^[-*] /.test(t)){if(!ul){ul=el('ul');box.append(ul)}ul.append(el('li','',t.slice(2).replace(/\*\*/g,'')));continue}
    ul=null;box.append(el('p','',t.replace(/^#+\s*/,'').replace(/\*\*/g,'')));
  }
  return box;
}
function changes(list){
  const box=el('div','changes');
  for(const c of list){const s=el('section','change');s.append(el('h3','',c.version+(c.date?' · '+c.date:'')),notes(c.notes));box.append(s)}
  if(!list.length)box.append(el('p','','No changelog entries.'));
  return box;
}
function components(list,open){
  const d=el('details','components');d.open=!!open;
  const n=list.filter(c=>c.changed).length;
  d.append(el('summary','',`Components (${n} of ${list.length} updated)`));
  const t=el('table'),tb=el('tbody');t.append(el('thead'));t.tHead.append(el('tr'));for(const h of ['Component','Installed','New'])t.tHead.rows[0].append(el('th','',h));
  for(const c of list){const tr=el('tr',c.changed?'changed':'');tr.append(el('td','',c.title),el('td','',c.from||'—'),el('td','',c.changed?c.to:'unchanged'));tb.append(tr)}
  t.append(tb);const s=el('div','scroll');s.append(t);d.append(s);return d;
}
function offerCard(o,pre){
  const card=el('article','offer'+(pre?' pre':''));
  const head=el('div','row');const title=el('div');
  title.append(el('h2','',(pre?'Pre-release ':'HyperX RMM ')+o.version));
  const meta=o.source==='upload'?`Uploaded ${when(o.uploaded)}${o.by?' by '+o.by:''} · ${size(o.bytes)}`:`Published ${when(o.published)} · ${size(o.bytes)}`;
  title.append(el('p','muted',meta));head.append(title);
  const btns=el('div','row');
  if(o.installable!==false){const b=el('button',pre?'secondary':'');confirmClick(b,pre?'Install pre-release':'Install update','Confirm: install '+o.version,()=>api('install',{source:o.source,version:o.version,confirm:'INSTALL '+o.version}));b.disabled=busy||!state.enabled||!!running();btns.append(b)}
  else btns.append(el('span','tag','Not newer than installed'));
  if(o.source==='upload'){const r=el('button','secondary');confirmClick(r,'Remove','Confirm: remove',()=>api('remove-upload',{id:o.upload_id}));btns.append(r)}
  head.append(btns);card.append(head);
  if(!pre)card.append(el('h3','label','What’s new'));
  card.append(changes(o.changes),components(o.components,false));
  const sha=el('p','sha');sha.append('SHA-256 ',el('code','',o.sha256));card.append(sha);
  if(o.url){const a=el('a','', 'Release on GitHub ↗');a.href=o.url;a.target='_blank';a.rel='noopener noreferrer';card.append(a)}
  return card;
}
function running(){const j=state&&state.job;return j&&(j.state==='running'||j.state==='starting')?j:null}

function render(){
  if(!state)return;const s=state,g=s.github;
  $('installed').textContent='HyperX RMM '+(s.installed.version||s.installed.raw||'(version unknown)');
  const status=running()?'Installing '+(s.job.to||'')+'…':s.update?`Update available: ${s.update.version}`:g.error?g.error:g.checked?'Up to date':'Not checked yet';
  $('status').textContent=status+(g.checked&&!running()?` · checked ${ago(g.checked)}`:'')+(s.enabled?'':' · Installs are turned off on this server (hxupdate-center enable --confirm-private)');
  $('status').className=g.error&&!s.update?'warn':'';
  $('check').disabled=busy||g.checking;$('check').textContent=g.checking?'Checking…':'Check for updates';
  $('installed-list').replaceChildren(...Object.entries(s.installed.components).map(([n,c])=>{const tr=el('tr');tr.append(el('td','',c.title||n),el('td','',c.version||'—'));return tr}));
  // Roll back
  const rb=$('rollback');rb.replaceChildren();rb.hidden=!s.rollback;
  if(s.rollback){rb.append(`Backup of HyperX RMM ${s.rollback.version} from ${when(s.rollback.created)}. `);const b=el('button','secondary small');confirmClick(b,'Roll back to '+s.rollback.version,'Confirm: roll back to '+s.rollback.version,()=>api('rollback',{backup:s.rollback.name,confirm:'ROLLBACK '+s.rollback.version}));b.disabled=busy||!s.enabled||!!running();rb.append(b)}
  // Update
  const up=$('update');up.hidden=!s.update;up.replaceChildren();if(s.update)up.append(offerCard(s.update,false));
  // Job
  const j=s.job,show=j&&(running()||(j.ended&&Date.now()/1000-j.ended<86400));
  $('job').hidden=!show;
  if(show){
    $('job-title').textContent=(j.kind==='rollback'?'Roll back to ':'Install ')+(j.to||'');
    $('job-state').textContent=RESULT[j.state]||j.state;$('job-state').dataset.state=j.state;
    $('steps').replaceChildren(...j.steps.map(st=>{const li=el('li',st.state);li.append(el('span','mark',STEP[st.state]||'○'),el('span','',st.label));if(st.detail)li.title=st.detail;return li}));
    $('job-detail').textContent=j.detail||'';
    if(logJob!==j.id){logJob=j.id;logOffset=0;$('log').textContent=''}
  }
  // Pre-release
  $('pre-list').replaceChildren(...(s.prereleases.length?s.prereleases.map(o=>offerCard(o,true)):[el('p','muted','No pre-release builds newer than the installed version.')]));
  $('upload').disabled=busy||!s.enabled;
  // GitHub
  $('gh-summary').textContent=g.repo+(g.token?' · token '+g.token_hint:' · no token');
  $('gh-info').textContent=(g.token?`A read-only token ending ${g.token_hint} is saved${g.token_expires?' (expires '+g.token_expires+')':''}.`:'No token saved: this works once the repository is public.')+(s.feed&&s.feed.url?' HX RMM release feed: '+s.feed.url+(s.feed.error?' ('+s.feed.error+')':'')+'.':'')+(g.note?' GitHub: '+g.note:'')+(g.skipped.length?' Skipped releases: '+g.skipped.map(x=>x.version+' ('+x.why+')').join('; '):'');
  if(document.activeElement!==$('gh-repo'))$('gh-repo').value=g.repo;
  $('gh-forget').disabled=busy||!g.token;
  // History
  $('history-list').replaceChildren(...s.history.map(h=>{const tr=el('tr');tr.append(el('td','',when(h.created)),el('td','',(h.kind==='rollback'?'Roll back to ':'Install ')+(h.to||'')+(h.source==='upload'?' (uploaded build)':'')),el('td','',h.operator||'—'),el('td','',RESULT[h.state]||h.state));return tr}));
}

async function poll(){
  try{state=await api('status');render()}catch(e){message(e.message)}
  const j=state&&state.job;
  if(j&&!$('job').hidden&&$('job-log').open){try{const l=await api('log?job='+j.id+'&offset='+logOffset);if(l.data){const pre=$('log'),end=pre.scrollTop+pre.clientHeight>=pre.scrollHeight-8;pre.textContent+=l.data;logOffset=l.offset;if(end)pre.scrollTop=pre.scrollHeight}}catch{}}
  setTimeout(poll,running()?2000:15000);
}

$('check').onclick=()=>act(()=>api('check',{}));
$('gh-save').onclick=()=>act(async()=>{const v=await api('token',{repo:$('gh-repo').value.trim(),token:$('gh-token').value.trim()});$('gh-token').value='';message('Saved. GitHub answered.');return v});
confirmClick($('gh-forget'),'Remove token','Confirm: remove token',()=>api('forget',{confirm:'FORGET'}));
$('job-log').ontoggle=()=>{if($('job-log').open)poll()};
$('upload').onclick=()=>{
  const f=$('file').files[0];if(!f){message('Choose a hyperx-rmm-<version>.tar.gz file first');return}
  act(()=>new Promise((ok,fail)=>{
    const x=new XMLHttpRequest(),p=$('upload-progress');x.open('POST','/updates/api/upload');x.setRequestHeader('X-HX-Update','1');x.setRequestHeader('Content-Type','application/octet-stream');
    p.hidden=false;p.value=0;x.upload.onprogress=e=>{if(e.lengthComputable)p.value=100*e.loaded/e.total};
    x.onload=()=>{p.hidden=true;let j={};try{j=JSON.parse(x.responseText)}catch{}if(x.status===200){$('file').value='';ok(j)}else fail(Error(j.error||'Upload failed'))};
    x.onerror=()=>{p.hidden=true;fail(Error('Upload failed'))};x.send(f);
  }));
};
poll();
