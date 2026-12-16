/* HyperX RMM Configuration checks 1.0: baseline checks, drift and the compliance view. Every value is rendered as text
   (CSP: no inline script). Nothing here changes a device. The only things saved from this page (through the
   Integrations service) are which checks are on and accepted failures with a reason and an end date. */
(()=>{'use strict';const $=id=>document.getElementById(id);if(!$('checks'))return;
const n=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=String(text);return e;};
const add=(p,...c)=>{p.append(...c.filter(x=>x!==null&&x!==undefined&&x!==false));return p;};
const when=t=>Number.isFinite(t)?new Date(t*1000).toLocaleString([], {month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}):'—';
const day=t=>Number.isFinite(t)?new Date(t*1000).toLocaleDateString([], {year:'numeric',month:'short',day:'numeric'}):'—';
const change=e=>{e.dataset.hxChange='';return e;};
function kpi(label,value,detail,level){const c=n('article','card kpi');if(level)c.dataset.level=level;const v=n('div','value',value);if(level)v.style.color='var(--tone)';return add(c,n('div','label',label),v,n('div','detail',detail));}
function table(head,rows){const w=n('div','tablewrap'),t=n('table'),h=n('thead'),tr=n('tr');for(const x of head)tr.append(n('th','',x));h.append(tr);const b=n('tbody');
 for(const r of rows){const x=n('tr');for(const c of r){const td=n('td');if(c instanceof Node)td.append(c);else td.textContent=c===null||c===undefined||c===''?'—':String(c);x.append(td);}b.append(x);}t.append(h,b);w.append(t);return w;}
async function post(route,body){const r=await fetch('/updates/command/integrations/api/checks/'+route,{method:'POST',cache:'no-store',credentials:'same-origin',
 headers:{'Content-Type':'application/json','X-HX-Integrations':'1'},body:JSON.stringify(body),signal:AbortSignal.timeout(20000)});let d={};try{d=await r.json();}catch(e){}
 if(!r.ok)throw Error(d.error||(r.status===403?'Read-only access: ask a HyperX RMM administrator to make this change':'HTTP '+r.status));return d;}
const SEV={high:'critical',medium:'warning',low:'unknown'};const KIND={linux:'Linux',windows:'Windows'};
const FW={cis8:'CIS Controls v8',nist_csf2:'NIST CSF 2.0',iso27001:'ISO/IEC 27001:2022',cyber_essentials:'Cyber Essentials'};
const STATE={met:['ck-pass','Met'],partial:['ck-warn','Partly met'],not_met:['ck-fail','Not met'],no_data:['ck-none','No data']};
let D=null,busy=false,view='checks',device='';
function pill(cls,text){return n('span','ck-pill '+cls,text);}
function refreshSoon(msg,el){if(el)el.textContent=msg;setTimeout(()=>{busy=false;poll(true);},5000);setTimeout(()=>poll(true),30000);}
function acceptForm(check,host,after){const f=n('form','ck-accept');change(f);const why=n('input');why.required=true;why.minLength=3;why.maxLength=300;why.placeholder='Why, for example: needed by the line-of-business app until it is replaced';
 const days=n('select');for(const [v,t] of [[30,'30 days'],[90,'90 days'],[180,'180 days'],[365,'1 year']]){const o=n('option','',t);o.value=v;days.append(o);}
 const ok=n('button','button','Accept');ok.type='submit';const no=n('button','button secondary','Cancel');no.type='button';const out=n('span','muted small');
 add(f,n('strong','',check+' on '+(host||'every device')),why,days,ok,no,out);no.addEventListener('click',()=>f.remove());
 f.addEventListener('submit',async ev=>{ev.preventDefault();ok.disabled=true;out.textContent='Saving…';try{await post('accept',{check,host,reason:why.value,days:+days.value});refreshSoon('Saved. The page updates after the next collection.',out);}catch(e){out.textContent=e.message;ok.disabled=false;}});
 after.after(f);why.focus();}
function smallButton(text,fn){const b=change(n('button','button secondary ck-small',text));b.type='button';b.addEventListener('click',()=>fn(b));return b;}
function checkCard(c){const d=n('details','ck-check');d.dataset.level=c.disabled?'unknown':c.failed.length?SEV[c.severity]:'healthy';
 const s=n('summary','ck-row');add(s,n('span','ck-id',c.id),add(n('span','ck-tags'),pill('ck-sev-'+c.severity,c.severity),pill('ck-none',KIND[c.kind]),c.disabled?pill('ck-none','Off'):null),
  n('span','ck-title',c.title),n('span','ck-count '+(c.failed.length?'ck-fail-text':'ck-pass-text'),c.disabled?'Not checked':c.failed.length?c.failed.length+' failing':'All pass'),
  n('span','muted small',c.passed+' pass'+(c.accepted.length?' · '+c.accepted.length+' accepted':'')+(c.unknown?' · '+c.unknown+' unknown':'')+(c.na?' · '+c.na+' not applicable':'')));d.append(s);
 d.addEventListener('toggle',()=>{if(!d.open||d.dataset.filled)return;d.dataset.filled='1';const b=n('div','ck-detail');
  add(b,n('p','',c.why),add(n('div','ck-fix'),n('h4','','How to fix it'),n('p','',c.fix),n('p','muted small','Nothing is changed automatically. Apply the fix yourself, or run an approved script from the Script Library.')));
  if(c.failed.length){b.append(n('h4','','Failing devices'));const ul=n('div','ck-hosts');for(const h of c.failed){const row=n('div','ck-host');const a=n('a','',h);a.href='#device/'+encodeURIComponent(h)+'/agents';
   const acc=smallButton('Accept on '+h,()=>acceptForm(c.id,h,row));add(row,a,acc);ul.append(row);}b.append(ul);}
  if(c.accepted.length){b.append(n('h4','','Accepted'));const ex=(D.settings.exceptions||[]).filter(e=>e.check===c.id);
   b.append(table(['Device','Reason','Accepted by','Until',''],ex.map(e=>[e.host||'Every device',e.reason,e.by,day(e.until),smallButton('Remove',async btn=>{btn.disabled=true;try{await post('unaccept',{check:c.id,host:e.host});refreshSoon('Removed',btn);}catch(x){btn.textContent=x.message;}})])));}
  const refs=Object.entries(c.frameworks||{}).map(([k,v])=>FW[k]+': '+v.join(', '));if(refs.length)b.append(n('p','muted small','Maps to '+refs.join(' · ')));
  const acts=n('div','ck-acts');
  if(c.failed.length>1)acts.append(smallButton('Accept on every device',btn=>acceptForm(c.id,'',acts)));
  acts.append(smallButton(c.disabled?'Turn this check on':'Turn this check off',async btn=>{btn.disabled=true;try{await post(c.disabled?'enable':'disable',{check:c.id});refreshSoon('Saved',btn);}catch(x){btn.textContent=x.message;}}));
  b.append(acts);d.append(b);});return d;}
function renderChecks(box){const q=$('ck-search').value.trim().toLowerCase(),k=$('ck-kind').value,show=$('ck-show').value;
 const rows=D.checks.filter(c=>(!k||c.kind===k)&&(show==='all'||(show==='failing'&&c.failed.length&&!c.disabled)||(show==='off'&&c.disabled))&&(!q||c.id.toLowerCase().includes(q)||c.title.toLowerCase().includes(q)||c.failed.some(h=>h.toLowerCase().includes(q))));
 box.replaceChildren(...rows.map(checkCard));if(!rows.length)box.append(n('p','empty',show==='failing'?'No failing checks. Every device passes what it reports.':'No checks match.'));}
function renderDevices(box){const k=$('ck-kind').value,q=$('ck-search').value.trim().toLowerCase();const hs=D.hosts.filter(h=>(!k||h.kind===k)&&(!q||h.name.toLowerCase().includes(q)));
 box.replaceChildren(table(['Device','System','Score','Pass','Fail','Accepted','Unknown','Report'],hs.map(h=>{const b=n('button','linkish',h.name);b.type='button';b.disabled=h.state==='waiting';b.addEventListener('click',()=>{device=h.name;render();});
  return [b,KIND[h.kind],h.score!=null?h.score+'%':'—',h.passed??'—',h.failed??'—',h.accepted??'—',h.unknown??'—',h.state==='waiting'?'Waiting for the agent':(h.state==='stale'?'Stale · ':'')+when(h.received)];})));
 if(device){const h=D.hosts.find(x=>x.name===device);if(h){const p=n('div','panel ck-device');const by=Object.fromEntries(D.checks.map(c=>[c.id,c]));
  const rows=Object.entries(h.checks).filter(([,r])=>r.result!=='na').sort((a,b)=>['fail','unknown','accepted','pass'].indexOf(a[1].result)-['fail','unknown','accepted','pass'].indexOf(b[1].result));
  add(p,n('h3','',device+' · '+(h.score!=null?h.score+'%':'no score')),table(['Check','Result','Severity','Title'],rows.map(([id,r])=>[id,pill(r.result==='pass'?'ck-pass':r.result==='fail'?'ck-fail':r.result==='accepted'?'ck-acc':'ck-none',r.result==='accepted'?'Accepted':r.result[0].toUpperCase()+r.result.slice(1)),by[id]?.severity||'',by[id]?.title||id])));box.append(p);}}}
function renderCompliance(box){const fw=$('ck-fw').value,f=D.compliance[fw];if(!f){box.replaceChildren(n('p','empty','No data yet.'));return;}
 const head=n('div','ck-fwsum');add(head,pill('ck-pass',f.met+' met'),pill('ck-warn',f.partial+' partly met'),pill('ck-fail',f.not_met+' not met'),pill('ck-none',f.no_data+' no data'));
 box.replaceChildren(head,table(['Control','Name','Status','Evidence'],f.controls.map(c=>{const [cls,label]=STATE[c.state];const ev=n('div','ck-evidence');
  const line=(t,bad)=>n('div','small'+(bad?' ck-fail-text':''),t);
  for(const e of c.evidence.filter(e=>e.source!=='check'))ev.append(line(e.title+': '+e.passed+' pass, '+e.failed+' fail',e.failed));
  const ck=c.evidence.filter(e=>e.source==='check');if(ck.length){const bad=ck.filter(e=>e.failed);ev.append(line('Configuration checks: '+(ck.length-bad.length)+' of '+ck.length+' pass on every device',bad.length));
   if(bad.length){const det=n('details','ck-ev-more');det.append(n('summary','small',bad.length+' failing'));for(const e of bad)det.append(line(e.id+' '+e.title+': '+e.failed+' device'+(e.failed>1?'s':''),true));ev.append(det);}}
  if(!c.evidence.length)ev.append(n('span','muted small','Not measured by HyperX RMM: keep evidence elsewhere.'));return [c.id,c.name===c.id?'':c.name,pill(cls,label),ev];})),n('p','muted small',D.note||''));}
function renderDrift(box){const by=Object.fromEntries(D.checks.map(c=>[c.id,c]));const rows=D.drift||[];
 box.replaceChildren(rows.length?table(['When','Device','Check','Title'],rows.map(d=>[when(d.at),d.host,d.check,by[d.check]?.title||''])):n('p','empty','No drift in the last 30 days: no check that passed has started failing.'),
  add(n('div','ck-acts'),smallButton(D.settings.drift_alerts?'Turn drift alerts off':'Turn drift alerts on',async b=>{b.disabled=true;try{await post('drift',{on:!D.settings.drift_alerts});refreshSoon('Saved',b);}catch(x){b.textContent=x.message;}})));}
function render(){const st=$('ck-state');if(!D||D.waiting){st.textContent='Waiting for the collector';$('ck-body').hidden=true;$('ck-empty').hidden=false;return;}
 $('ck-body').hidden=false;$('ck-empty').hidden=!(D.summary.reporting===0);st.textContent='Checked '+when(D.sampled);
 const s=D.summary;$('ck-kpis').replaceChildren(kpi('Average score',s.score!=null?s.score+'%':'—','Checks passed on reporting devices',s.score==null?null:s.score>=90?'healthy':s.score>=70?'warning':'critical'),
  kpi('High-severity checks failing',s.failing_high,'Fix these first',s.failing_high?'critical':'healthy'),kpi('Failures',s.failures,'Device and check pairs',s.failures?'warning':'healthy'),
  kpi('Devices reporting',s.reporting+' / '+s.devices,s.waiting?s.waiting+' waiting for an agent update':'Every hour from the agent'),kpi('Accepted',s.accepted,'With a reason and an end date'),
  kpi('Drift, 30 days',(D.drift||[]).length,'Checks that started failing',(D.drift||[]).length?'warning':'healthy'));
 for(const b of document.querySelectorAll('#checks [data-ck-view]'))b.setAttribute('aria-pressed',String(b.dataset.ckView===view));
 $('ck-fw').hidden=view!=='compliance';$('ck-show').hidden=view!=='checks';$('ck-search').hidden=view==='compliance'||view==='drift';$('ck-kind').hidden=view==='compliance'||view==='drift';
 const box=$('ck-list');if(view==='checks')renderChecks(box);else if(view==='devices')renderDevices(box);else if(view==='compliance')renderCompliance(box);else renderDrift(box);}
async function poll(force){if(busy||(!force&&(location.hash!=='#checks'||document.hidden)))return;if(location.hash!=='#checks')return;busy=true;
 try{const r=await fetch('/api/checks',{cache:'no-store',credentials:'same-origin',signal:AbortSignal.timeout(20000)});if(!r.ok)throw Error('HTTP '+r.status);D=await r.json();render();}
 catch(e){$('ck-state').textContent='Unavailable: '+e.message;}finally{busy=false;}}
for(const b of document.querySelectorAll('#checks [data-ck-view]'))b.addEventListener('click',()=>{view=b.dataset.ckView;device='';if(D)render();});
for(const id of ['ck-search','ck-kind','ck-show','ck-fw'])$(id).addEventListener(id==='ck-search'?'input':'change',()=>{if(D)render();});
window.addEventListener('hashchange',()=>poll());document.addEventListener('visibilitychange',()=>poll());setInterval(poll,60000);poll();})();
